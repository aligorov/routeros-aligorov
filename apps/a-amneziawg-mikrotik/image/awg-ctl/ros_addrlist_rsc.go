package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	rosAddrListSyncRSC    = "rsc"
	rosAddrListSyncPaused = "paused"
	rosAddrListSyncAPI    = "api"

	rosAddrListRSCInterval  = 5 * time.Minute
	rosAddrListRSCLimit     = 32
	rosAddrListRSCMaxBytes  = 48 << 10
	rosAddrListRSCMarker    = "AWG address-list import complete"
	rosAddrListRSCLease     = "AWG address-list lease "
	rosAddrListRSCFailure   = "AWG address-list import failed: "
	rosAddrListRSCReplyWait = 25 * time.Second
	rosAddrListRSCReadWait  = 25 * time.Second
)

var (
	rscFileName = regexp.MustCompile(`^awg-address-list-[0-9a-f]{24}\.rsc$`)
	rscFileID   = regexp.MustCompile(`^\*{1,2}[0-9A-Za-z]+$`)
	rscRowID    = regexp.MustCompile(`^\*[0-9A-Fa-f]+$`)
)

// The journal is committed before upload. A stopped process leaves enough
// information to wait out an uncertain operation and clean up its exact file.
type addressListRSCJournal struct {
	Next time.Time `json:"next"`
	File string    `json:"file,omitempty"`
}

func (c *ROSClient) rscJournalKey(baseURL string) string {
	return fmt.Sprintf("ros_address_list_rsc_%x", sha256.Sum256([]byte(baseURL)))
}

func (c *ROSClient) readRSCJournal(baseURL string) (addressListRSCJournal, error) {
	var state addressListRSCJournal
	if c.domainsFile == "" {
		return state, errors.New("RSC journal requires the AWG configuration database")
	}
	raw, exists, err := readConfigRecord(filepath.Dir(c.domainsFile), c.rscJournalKey(baseURL))
	if err == nil && exists {
		err = json.Unmarshal(raw, &state)
		if err == nil && state.File != "" && (state.Next.IsZero() || !rscFileName.MatchString(state.File)) {
			err = errors.New("invalid RSC journal")
		}
	}
	return state, err
}

func (c *ROSClient) saveRSCJournal(baseURL string, state addressListRSCJournal) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return writeConfigRecord(filepath.Dir(c.domainsFile), c.rscJournalKey(baseURL), raw)
}

// Caller holds both syncMu and mu.
func (c *ROSClient) restoreRSCWindow(baseURL string) {
	c.rscNext, c.rscBlockedUntil, c.rscJournalError = time.Time{}, time.Time{}, nil
	c.status.AddressListNext = ""
	if baseURL == "" || c.domainsFile == "" {
		return
	}
	state, err := c.readRSCJournal(baseURL)
	c.rscJournalError = err
	c.rscNext = state.Next
	if state.File != "" {
		c.rscBlockedUntil = state.Next
	}
	if state.Next.After(time.Now()) {
		c.status.AddressListNext = state.Next.UTC().Format(time.RFC3339)
	}
}

type addressListRSCChange struct {
	row  addrListRow
	want addrListDesired
}

func planAddressListRSC(list string, plan addrListPlan, existing []addrListRow, now time.Time, acknowledge func(addrListDesired, time.Time)) (addrListSyncResult, []addressListRSCChange, error) {
	result := addrListSyncResult{
		staticExcluded: plan.excludedCount, staticDeduped: plan.dedupedCount,
		droppedByLimit: plan.droppedByLimit, skippedRules: plan.skippedRules,
	}
	for _, row := range existing {
		if row.List != list || row.Address == "" || !rscRowID.MatchString(row.ID) {
			return result, nil, errors.New("incomplete or unfiltered RouterOS address-list snapshot")
		}
	}

	// Leave native DNS rows and manually configured addresses in place, including
	// disabled conflicts. Prefer the enabled application row when there are duplicates.
	sort.Slice(existing, func(i, j int) bool {
		a, b := existing[i], existing[j]
		if a.Disabled != b.Disabled {
			return !a.Disabled
		}
		return a.ID < b.ID
	})
	manual, managed := make(map[string]addrListRow), make(map[string]addrListRow)
	var obsolete, duplicates, static, dynamic []addressListRSCChange
	for _, row := range existing {
		if !isManagedROSComment(row.Comment) {
			key := normalizeAddrListKey(row.Address)
			if _, found := manual[key]; !found {
				manual[key] = row
			}
		}
	}
	for _, row := range existing {
		if !isManagedROSComment(row.Comment) {
			continue
		}
		key := normalizeAddrListKey(row.Address)
		if _, requested := plan.desired[key]; !requested {
			obsolete = append(obsolete, addressListRSCChange{row: row})
		} else if m, found := manual[key]; found && !m.Disabled && !m.Dynamic {
			// Manual coverage can disappear between the read and the import.
			// Leave this duplicate to its existing lease.
			continue
		} else if _, found := managed[key]; found {
			duplicates = append(duplicates, addressListRSCChange{row: row})
		} else {
			managed[key] = row
		}
	}
	keys := make([]string, 0, len(plan.desired))
	for key := range plan.desired {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		want := plan.desired[key]
		row, have := managed[key]
		if want.IsDyn && !want.Pending {
			want.TTL = want.ExpiresAt.Sub(now)
			if want.TTL <= 0 {
				continue
			}
		}
		if m, found := manual[key]; found && (!m.Disabled || !have) {
			switch {
			case m.Disabled:
				result.disabledConflicts++
			case !want.IsDyn:
				result.staticManualCovered++
			case !want.Pending && acknowledge != nil:
				expiry := want.ExpiresAt
				if m.Dynamic {
					ttl, _ := parseROSDuration(m.Timeout)
					expiry = earlierDNSExpiry(expiry, now.Add(ttl))
				}
				acknowledge(want, expiry)
			}
			continue
		}
		if have && !row.Disabled && row.Comment == want.Comment {
			if want.Pending && row.Dynamic {
				// An unconfirmed earlier import can already have written this row.
				if ttl, ok := parseROSDuration(row.Timeout); ok {
					if acknowledge != nil {
						acknowledge(want, now.Add(min(ttl, want.LeaseDuration)))
					}
					result.dynSynced++
					continue
				}
			}
			if !want.Pending && !shouldRefreshTimeout(row.Timeout, want.TTL, row.Dynamic) {
				if want.IsDyn {
					result.dynSynced++
					if acknowledge != nil {
						ttl, _ := parseROSDuration(row.Timeout)
						acknowledge(want, earlierDNSExpiry(want.ExpiresAt, now.Add(ttl)))
					}
				} else {
					result.staticSynced++
				}
				continue
			}
		}
		change := addressListRSCChange{row: row, want: want}
		if want.IsDyn {
			dynamic = append(dynamic, change)
		} else {
			static = append(static, change)
		}
	}
	changes := append(obsolete, dynamic...)
	changes = append(changes, static...)
	return result, append(changes, duplicates...), nil
}

func (c *ROSClient) acknowledgeRSCLease(ctx context.Context, want addrListDesired, expiry time.Time) {
	addr, err := netip.ParseAddr(want.Key)
	if err != nil || !expiry.After(time.Now()) {
		return
	}
	if want.Pending {
		c.confirmDynamicRoute(ctx, addr, want.Generation, expiry)
	} else if c.dynStore != nil {
		c.dynStore.acknowledge(addr, expiry)
	}
}

// Quote the byte string for RouterOS, including interpolation characters and
// control bytes. Go and RouterOS use different string escape syntax.
func quoteRSC(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, ch := range []byte(value) {
		if ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '$' || ch == '\\' {
			fmt.Fprintf(&b, "\\%02X", ch)
		} else {
			b.WriteByte(ch)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func buildAddressListRSC(list string, changes []addressListRSCChange, now time.Time) (string, int) {
	var script strings.Builder
	script.WriteString("{\n")
	batch := changes[:min(len(changes), rosAddrListRSCLimit)]
	// Relative DNS timeouts are calculated at execution time. Abort stale files
	// and avoid extending DNS leases if the router clock is behind AWG's clock.
	hasDNS, hasAdds := false, false
	for _, change := range batch {
		hasDNS = hasDNS || change.want.IsDyn
		hasAdds = hasAdds || (change.row.ID == "" && change.want.Key != "")
	}
	if hasDNS {
		fmt.Fprintf(&script, ":if (([:timestamp] < [:totime \"%ds\"]) || ([:timestamp] > [:totime \"%ds\"])) do={ :error \"AWG RSC outside validity window\" }\n", now.Unix()-2, now.Unix()+25)
	}
	listFilter := "list=" + quoteRSC(list)
	if hasAdds {
		// A disabled row does not prevent RouterOS from adding an enabled
		// duplicate. Read only disabled IDs here and let RouterOS reject
		// duplicates of enabled rows. The read has its own time budget.
		script.WriteString(":local blocked [:toarray \"\"]; :local readUntil ([:timestamp] + 12s)\n")
		fmt.Fprintf(&script, ":foreach row in=[/ip/firewall/address-list/find where disabled=yes and %s] do={ :if ([:timestamp] > $readUntil) do={ :error \"AWG RSC disabled-row lookup timed out\" }; :local key [:tostr [/ip/firewall/address-list/get $row address]]; :set ($blocked->$key) true }\n", listFilter)
		script.WriteString(":if ([:timestamp] > $readUntil) do={ :error \"AWG RSC disabled-row lookup timed out\" }\n")
	}
	script.WriteString(":local stopAt ([:timestamp] + 7s)\n")
	for i, change := range batch {
		var line strings.Builder
		line.WriteString(":if ([:timestamp] > $stopAt) do={ :error \"AWG RSC execution budget exceeded\" }\n")
		want := change.want
		var cmd string
		if change.row.ID == "" {
			fmt.Fprintf(&line, ":if (($blocked->%s) != true) do={ ", quoteRSC(want.Key))
			cmd = "/ip/firewall/address-list/add " + listFilter + " address=" + quoteRSC(want.Key)
		} else {
			// Resolve the exact ID directly and recheck ownership and the address
			// before changing it. Do not rescan the whole RouterOS table per row.
			fmt.Fprintf(&line, "{ :local row [:toid %s]; :local item; :onerror err in={ :set item [/ip/firewall/address-list/get $row] } do={}; :if ((($item->\"list\") = %s) && ([:tostr ($item->\"address\")] = %s) && (($item->\"comment\") = %s)) do={ ",
				quoteRSC(change.row.ID), quoteRSC(list), quoteRSC(change.row.Address), quoteRSC(change.row.Comment))
			cmd = "/ip/firewall/address-list/set $row"
		}
		if want.Key == "" {
			line.WriteString("/ip/firewall/address-list/remove $row")
		} else {
			timeout := quoteRSC(want.Timeout)
			switch {
			case want.Pending:
				cutoff := earlierDNSExpiry(want.DNSExpiresAt, want.ExpiresAt).Add(-2 * time.Second)
				fmt.Fprintf(&line, ":if ([:timestamp] < [:totime \"%dns\"]) do={ ", cutoff.UnixNano())
				timeout = quoteRSC(formatROSLease(want.LeaseDuration))
			case want.IsDyn:
				// The two second allowance matches the minimum clock in the guard.
				fmt.Fprintf(&line, ":local ttl ([:totime \"%ds\"] - [:timestamp]); :if ($ttl >= 1s) do={ ", want.ExpiresAt.Unix()-2)
				timeout = "$ttl"
			}
			isAdd := change.row.ID == ""
			if isAdd {
				line.WriteString(":onerror err in={ ")
			}
			line.WriteString(cmd + " comment=" + quoteRSC(want.Comment) + " timeout=" + timeout + " disabled=no")
			if want.Pending {
				fmt.Fprintf(&line, "; :put (%s . [:tonsec ([:timestamp] + [:totime %s])])", quoteRSC(rosAddrListRSCLease+strconv.Itoa(i)+" "), timeout)
			}
			if isAdd {
				line.WriteString(" } do={ :if (!($err~\"^failure: already have such entry\")) do={ :error $err } }")
			}
			if want.IsDyn {
				line.WriteString(" }")
			}
		}
		line.WriteString(" }")
		if change.row.ID != "" {
			line.WriteString(" }")
		}
		line.WriteString("\n:delay 50ms\n")
		if script.Len()+line.Len()+2 > rosAddrListRSCMaxBytes {
			return script.String() + "}\n", i
		}
		script.WriteString(line.String())
	}
	return script.String() + "}\n", len(batch)
}

func (c *ROSClient) syncAddressListRSC(ctx context.Context, conn rosConnConfig, mgr *TunnelManager) (addrListSyncResult, error) {
	var result addrListSyncResult
	state, err := c.readRSCJournal(conn.baseURL)
	c.rscJournalError = err
	if err != nil {
		return result, fmt.Errorf("read address-list RSC journal: %w", err)
	}
	// Admit at most one snapshot per window, including across process restarts.
	state.Next = c.rscNext
	if err := c.saveRSCJournal(conn.baseURL, state); err != nil {
		return result, fmt.Errorf("save address-list RSC schedule: %w", err)
	}
	list := strings.TrimSpace(conn.addrList)
	if list == "" {
		list = "AmneziaWGRoS"
	}
	plan := c.buildDesiredAddressList(conn, mgr)
	c.mu.Lock()
	c.status.StaticDesired = plan.staticCount
	c.mu.Unlock()
	existing, transport, err := c.listAddressListWithTimeout(ctx, conn, c.binSync, list, rosAddrListRSCReadWait, true)
	result.transport = transport
	if err != nil {
		return result, fmt.Errorf("read address-list via %s: %w", transport, err)
	}
	now := time.Now()
	result, changes, err := planAddressListRSC(list, plan, existing, now, func(want addrListDesired, expiry time.Time) {
		c.acknowledgeRSCLease(ctx, want, expiry)
	})
	result.transport = transport
	if err != nil {
		return result, err
	}
	if state.File != "" {
		if err := c.removeRSCFile(ctx, conn, transport, state.File); err != nil {
			return result, fmt.Errorf("clean up previous address-list RSC: %w", err)
		}
		state.File = ""
		if err := c.saveRSCJournal(conn.baseURL, state); err != nil {
			return result, fmt.Errorf("save address-list RSC cleanup: %w", err)
		}
	}
	c.rscBlockedUntil = time.Time{}
	c.mu.Lock()
	c.status.AddressListPending = len(changes)
	c.mu.Unlock()
	pending := len(changes)
	if pending == 0 {
		return result, nil
	}
	changes = c.prepareAddressListChanges(ctx, changes)
	if len(changes) == 0 {
		return result, nil
	}
	now = time.Now()
	script, count := buildAddressListRSC(list, changes, now)
	if count == 0 {
		return result, errors.New("address-list RSC entry exceeds the batch size limit")
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return result, err
	}
	file := "awg-address-list-" + hex.EncodeToString(id[:]) + ".rsc"
	state.File = file
	if err := c.saveRSCJournal(conn.baseURL, state); err != nil {
		return result, fmt.Errorf("save address-list RSC journal: %w", err)
	}
	c.rscNext, c.rscBlockedUntil = state.Next, state.Next
	c.mu.Lock()
	c.status.AddressListNext = state.Next.UTC().Format(time.RFC3339)
	c.mu.Unlock()
	if c.logger != nil {
		c.logger.Logf("ROS address-list RSC %s: starting %d operations (%d pending)", file, count, pending)
	}
	if err := c.uploadRSCFile(ctx, conn, transport, file, script); err != nil {
		return result, fmt.Errorf("upload address-list RSC: %w", err)
	}
	receipts, runErr := c.runRSCFile(ctx, conn, transport, file)
	receivedAt := time.Now()
	for i, expiry := range receipts {
		if i >= count {
			continue
		}
		want := changes[i].want
		if !want.Pending || expiry.Add(-want.LeaseDuration).Before(now.Add(-2*time.Second)) {
			continue
		}
		// A fast router clock must not make our local lease outlive the timeout.
		c.acknowledgeRSCLease(ctx, want, earlierDNSExpiry(expiry, receivedAt.Add(want.LeaseDuration)))
	}
	if runErr != nil {
		return result, fmt.Errorf("address-list RSC import unconfirmed: %w", runErr)
	}
	c.rscBlockedUntil = time.Time{}
	if c.logger != nil {
		c.logger.Logf("ROS address-list RSC %s: import completed, rows will be checked at next sync", file)
	}
	if err := c.removeRSCFile(ctx, conn, transport, file); err != nil {
		return result, fmt.Errorf("clean up address-list RSC: %w", err)
	}
	state.File = ""
	if err := c.saveRSCJournal(conn.baseURL, state); err != nil {
		return result, fmt.Errorf("save address-list RSC result: %w", err)
	}
	return result, nil
}

func (c *ROSClient) uploadRSCFile(ctx context.Context, conn rosConnConfig, transport, file, script string) error {
	if transport == "binapi" {
		_, err := c.binSync.Exec(ctx, conn.binCfg, "/file/add", "=name="+file, "=type=file", "=contents="+script)
		return err
	}
	_, _, err := c.doWithConnContext(ctx, conn, http.MethodPost, "/file/add", map[string]string{
		"name": file, "type": "file", "contents": script,
	})
	return err
}

func (c *ROSClient) runRSCFile(ctx context.Context, conn rosConnConfig, transport, file string) (_ map[int]time.Time, runErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() { recordROSRequest(ctx, transport+" RSC import", true, runErr == nil) }()
	// The API can acknowledge /execute even when the script reports an error.
	requestCtx := context.WithValue(ctx, rosSyncTraceKey{}, struct{}{})
	requestCtx, cancel := context.WithTimeout(requestCtx, rosAddrListRSCReplyWait)
	defer cancel()
	// An explicit marker separates a completed import from a command accepted by
	// the transport or a script that stopped after applying only some lines.
	script := ":onerror err in={ /import file-name=" + quoteRSC(file) + "; :put " + quoteRSC(rosAddrListRSCMarker) +
		" } do={ :put (" + quoteRSC(rosAddrListRSCFailure) + " . $err) }"
	var output string
	if transport == "binapi" {
		rows, err := c.binSync.execWithReplyTimeout(requestCtx, conn.binCfg, rosAddrListRSCReplyWait, "/execute", "=script="+script, "=as-string=")
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			output += row["ret"] + "\n"
		}
	} else {
		client := *conn.client
		client.Timeout = rosAddrListRSCReplyWait
		conn.client = &client
		raw, _, err := c.doWithConnContext(requestCtx, conn, http.MethodPost, "/execute", map[string]string{"script": script, "as-string": ""})
		if err != nil {
			return nil, err
		}
		var reply struct {
			Ret string `json:"ret"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil {
			return nil, fmt.Errorf("decode RouterOS script result: %w", err)
		}
		output = reply.Ret
	}
	return parseAddressListRSCOutput(output)
}

func parseAddressListRSCOutput(output string) (map[int]time.Time, error) {
	receipts := make(map[int]time.Time)
	complete := false
	var failure string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == rosAddrListRSCMarker {
			complete = true
		}
		if message, ok := strings.CutPrefix(line, rosAddrListRSCFailure); ok {
			failure = message
		}
		rest, ok := strings.CutPrefix(line, rosAddrListRSCLease)
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) != 2 {
			continue
		}
		i, indexErr := strconv.Atoi(fields[0])
		ns, stampErr := strconv.ParseInt(fields[1], 10, 64)
		if indexErr == nil && i >= 0 && i < rosAddrListRSCLimit && stampErr == nil && ns > 0 {
			receipts[i] = time.Unix(0, ns)
		}
	}
	if failure != "" {
		return receipts, fmt.Errorf("RouterOS import failed: %s", truncateUTF8(failure, 200))
	}
	if complete {
		return receipts, nil
	}
	return receipts, fmt.Errorf("RouterOS did not acknowledge the end of import (%q)", truncateUTF8(strings.TrimSpace(output), 200))
}

func (c *ROSClient) removeRSCFile(ctx context.Context, conn rosConnConfig, transport, file string) error {
	if !rscFileName.MatchString(file) {
		return errors.New("invalid address-list RSC file name")
	}
	if transport == "binapi" {
		rows, err := c.binSync.Exec(ctx, conn.binCfg, "/file/print", "?name="+file, "=.proplist=.id,name")
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row["name"] == file {
				if !rscFileID.MatchString(row[".id"]) {
					return errors.New("invalid RouterOS file ID")
				}
				_, err = c.binSync.Exec(ctx, conn.binCfg, "/file/remove", "=.id="+row[".id"])
				return err
			}
		}
		return nil
	}
	_, status, err := c.doWithConnContext(ctx, conn, http.MethodDelete, "/file/"+file, nil)
	if status == http.StatusNotFound {
		return nil
	}
	return err
}
