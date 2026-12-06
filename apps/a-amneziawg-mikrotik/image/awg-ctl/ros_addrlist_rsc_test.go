package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAddressListRSCStaticProjectionMatchesPolicy(t *testing.T) {
	p := &PolicyEngine{
		rules: []PolicyRule{
			{Action: ActionDirect, Kind: RuleGeoIP, Value: "direct"},
			{Action: ActionProxy, Kind: RuleGeoIP, Value: "proxy"},
		},
		geo: &GeoStore{ips: map[string]*GeoIPCategory{
			"direct": {Prefixes: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}},
			"proxy": {Prefixes: []netip.Prefix{
				netip.MustParsePrefix("8.8.8.0/24"),
				netip.MustParsePrefix("149.154.160.0/20"),
				netip.MustParsePrefix("91.108.4.0/22"),
			}},
		}},
	}
	c := &ROSClient{policy: p}
	plan := c.buildDesiredAddressList(rosConnConfig{syncPolicyCIDRs: true, staticPrefixLimit: 2500}, nil)
	_, changes, err := planAddressListRSC("vpn", plan, nil, time.Now(), nil)
	if err != nil || plan.staticCount != 2 || len(changes) != 2 {
		t.Fatalf("incorrect policy delta: %+v, %v", changes, err)
	}
	script, _ := buildAddressListRSC("vpn", changes, time.Now())
	for _, want := range []string{"149.154.160.0/20", "91.108.4.0/22"} {
		if !strings.Contains(script, want) {
			t.Errorf("import omitted policy prefix %s", want)
		}
	}
	if strings.Contains(script, "8.8.8.0/24") {
		t.Error("import included DIRECT prefix")
	}
}

func TestAddressListRSCSnapshotHasItsOwnDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/ip/firewall/address-list/print" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `[{".id":"*1","list":"vpn","address":"149.154.160.0/20"}]`)
	}))
	defer srv.Close()
	const baseTimeout = 5 * time.Millisecond
	conn := rosConnConfig{baseURL: srv.URL, user: "fixture", client: &http.Client{Timeout: baseTimeout}}
	c := &ROSClient{}
	rows, transport, err := c.listAddressListWithTimeout(context.Background(), conn, nil, "vpn", time.Second, true)
	if err != nil || transport != "rest" || len(rows) != 1 || rows[0].Address != "149.154.160.0/20" {
		t.Fatalf("RSC snapshot failed: %s %+v %v", transport, rows, err)
	}
	if conn.client.Timeout != baseTimeout {
		t.Fatal("RSC timeout leaked into other RouterOS requests")
	}
}

func TestAddressListRSCDeltaAndCap(t *testing.T) {
	const list = "vpn"
	now := time.Now()
	desired := map[string]addrListDesired{}
	for i := 1; i <= 40; i++ {
		addr := fmt.Sprintf("198.51.100.%d", i)
		desired[addr] = addrListDesired{Key: addr, Comment: rosStaticComment, Timeout: rosStaticAddrTimeout, TTL: 24 * time.Hour}
	}
	existing := []addrListRow{
		{ID: "*1", List: list, Address: "198.51.100.1", Comment: "manual"},
		{ID: "*2", List: list, Address: "198.51.100.2", Comment: "manual disabled", Disabled: true},
		{ID: "*3", List: list, Address: "198.51.100.3", Comment: rosStaticComment, Timeout: "23h", Dynamic: true},
		{ID: "*4", List: list, Address: "198.51.100.4", Comment: "awg-ctl", Timeout: "23h", Dynamic: true},
		{ID: "*5", List: list, Address: "198.51.100.101", Comment: "ordinary"},
		{ID: "*6", List: list, Address: "198.51.100.102", Comment: "awg-ctl:static | rule=\n\"$test"},
	}
	result, changes, err := planAddressListRSC(list, addrListPlan{desired: desired}, existing, now, nil)
	if err != nil || result.staticManualCovered != 1 || result.disabledConflicts != 1 || result.staticSynced != 1 {
		t.Fatalf("unexpected reconciliation result: %+v, %v", result, err)
	}
	if len(changes) != 38 || changes[0].row.ID != "*6" || changes[0].want.Key != "" {
		t.Fatalf("unexpected delta: %+v", changes)
	}
	script, count := buildAddressListRSC(list, changes, now)
	if count != rosAddrListRSCLimit || strings.Count(script, ":delay 50ms\n") != count {
		t.Fatalf("incorrect batch limit: %d", count)
	}
	if !strings.Contains(script, `\0A\22\24test`) ||
		!strings.Contains(script, `[:toid "*4"]`) ||
		strings.Contains(script, "/ip/firewall/address-list/print") ||
		strings.Count(script, "/ip/firewall/address-list/find where disabled=yes") != 1 ||
		!strings.Contains(script, "^failure: already have such entry") ||
		strings.Contains(script, "manual") || strings.Contains(script, "ordinary") {
		t.Fatalf("unsafe or incomplete delta: %q", script)
	}
}

func TestAddressListRSCPendingLeaseUsesFullTimeout(t *testing.T) {
	now := time.Date(2026, time.December, 6, 8, 0, 0, 0, time.UTC)
	want := addrListDesired{
		Key:           "192.0.2.8",
		Comment:       rosDynCommentPrefix + "example.test",
		IsDyn:         true,
		Pending:       true,
		LeaseDuration: 30 * time.Minute,
		Generation:    now.Add(-5 * time.Minute),
		DNSExpiresAt:  now.Add(30 * time.Second),
	}
	_, changes, err := planAddressListRSC("vpn", addrListPlan{desired: map[string]addrListDesired{want.Key: want}}, nil, now, nil)
	if err != nil || len(changes) != 1 {
		t.Fatalf("unpublished DNS lease missing from batch: %+v, %v", changes, err)
	}
	script, count := buildAddressListRSC("vpn", changes, now)
	dnsCutoff := fmt.Sprintf(`[:totime "%dns"]`, want.DNSExpiresAt.Add(-2*time.Second).UnixNano())
	if count != 1 || !strings.Contains(script, dnsCutoff) ||
		!strings.Contains(script, `timeout="1800s" disabled=no; :put ("AWG address-list lease 0 " . [:tonsec`) {
		t.Fatalf("first import must check DNS freshness and publish the full timeout: %s", script)
	}
	want.Pending, want.ExpiresAt = false, now.Add(want.LeaseDuration-time.Minute)
	replay, _ := buildAddressListRSC("vpn", []addressListRSCChange{{want: want}}, now)
	if !strings.Contains(replay, fmt.Sprintf(`[:totime "%ds"] - [:timestamp]`, want.ExpiresAt.Unix()-2)) ||
		strings.Contains(replay, rosAddrListRSCLease) {
		t.Fatalf("replay must use the committed absolute deadline: %s", replay)
	}
}

func TestAddressListRSCRecoversPendingLeaseFromManagedRow(t *testing.T) {
	now := time.Date(2026, time.December, 6, 8, 0, 0, 0, time.UTC)
	want := addrListDesired{
		Key: "192.0.2.8", Comment: rosDynCommentPrefix + "example.test", IsDyn: true, Pending: true,
		Generation: now.Add(-5 * time.Minute), LeaseDuration: 30 * time.Minute,
	}
	plan := addrListPlan{desired: map[string]addrListDesired{want.Key: want}}
	row := addrListRow{ID: "*1", List: "vpn", Address: want.Key, Comment: want.Comment, Dynamic: true, Timeout: "23m"}
	var expiry time.Time
	ack := func(got addrListDesired, acknowledged time.Time) {
		if got != want {
			t.Fatalf("wrong lease acknowledged: %+v", got)
		}
		expiry = acknowledged
	}
	result, changes, err := planAddressListRSC("vpn", plan, []addrListRow{row}, now, ack)
	if err != nil || len(changes) != 0 || result.dynSynced != 1 || !expiry.Equal(now.Add(23*time.Minute)) {
		t.Fatalf("expected to adopt the observed deadline without a rewrite: %+v, %s, %v", changes, expiry, err)
	}
	row.Comment = "manual"
	expiry = time.Time{}
	if _, changes, err := planAddressListRSC("vpn", plan, []addrListRow{row}, now, ack); err != nil || len(changes) != 0 || !expiry.IsZero() {
		t.Fatalf("manual row was adopted or rewritten: %+v, %s, %v", changes, expiry, err)
	}
}

func TestAddressListRSCReportsPartialLeaseReceipts(t *testing.T) {
	expiry := time.Date(2026, time.December, 6, 8, 30, 0, 1234, time.UTC)
	output := fmt.Sprintf("%s0 %d\r\n%s32 %d\r\n%s1 invalid\r\n",
		rosAddrListRSCLease, expiry.UnixNano(), rosAddrListRSCLease, expiry.UnixNano(), rosAddrListRSCLease)
	receipts, err := parseAddressListRSCOutput(output + rosAddrListRSCFailure + "execution budget exceeded")
	if err == nil || !strings.Contains(err.Error(), "execution budget exceeded") || len(receipts) != 1 || !receipts[0].Equal(expiry) {
		t.Fatalf("partial receipt or import failure lost: %+v, %v", receipts, err)
	}
	receipts, err = parseAddressListRSCOutput(output + rosAddrListRSCMarker)
	if err != nil || len(receipts) != 1 || !receipts[0].Equal(expiry) {
		t.Fatalf("complete import not acknowledged: %+v, %v", receipts, err)
	}
}

func TestAddressListRSCRevalidatesQueuedDNSBeforeFirstInstall(t *testing.T) {
	const domain = "example.test"
	const list = "vpn"
	const lifetime = 30 * time.Minute
	valid := netip.MustParseAddr("8.8.8.8")
	stale := netip.MustParseAddr("9.9.9.9")
	receipt := make(chan time.Time, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/ip/firewall/address-list/print":
			_, _ = fmt.Fprint(w, "[]")
		case "/rest/file/add":
			var file map[string]string
			if err := json.NewDecoder(r.Body).Decode(&file); err != nil {
				t.Error(err)
			}
			script := file["contents"]
			if !strings.Contains(script, valid.String()) || strings.Contains(script, stale.String()) ||
				!strings.Contains(script, `timeout="1800s"`) {
				t.Errorf("wrong first import after DNS verification: %s", script)
			}
			_, _ = fmt.Fprint(w, `{"ret":"file"}`)
		case "/rest/execute":
			expiry := time.Now().Add(lifetime)
			receipt <- expiry
			output := fmt.Sprintf("%s0 %d\r\n%s", rosAddrListRSCLease, expiry.UnixNano(), rosAddrListRSCMarker)
			_ = json.NewEncoder(w).Encode(map[string]string{"ret": output})
		default:
			if r.Method != http.MethodDelete || !strings.HasPrefix(r.URL.Path, "/rest/file/") {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := NewROSClient(dir, nil)
	defer c.Close()
	c.Configure(AppSettings{ROSMode: ROSModeAddressList, ROSAddressList: list, ROSAddressListSync: rosAddrListSyncRSC,
		ROSURL: srv.URL, ROSUser: "fixture", ROSDynamicRouteLifetime: "30m"})
	policy := NewPolicyEngine(dir, nil, nil, nil, nil)
	policy.rules = []PolicyRule{{Action: ActionProxy, Kind: RuleFull, Value: domain}}
	c.SetPolicy(policy)
	var resolved bool
	c.resolveSeedFn = func(_ context.Context, host string) []netip.Addr {
		if host != domain || resolved {
			t.Errorf("unexpected DNS revalidation: host=%q repeated=%v", host, resolved)
		}
		resolved = true
		return []netip.Addr{valid}
	}
	now := time.Now()
	c.dynStore.mu.Lock()
	for _, addr := range []netip.Addr{valid, stale} {
		c.dynStore.entries[addr.String()] = DynEntry{
			Domain: domain, Rule: "full:" + domain, UpdatedAt: now.Add(-5 * time.Minute),
			DNSExpiresAt: now.Add(-5*time.Minute + 30*time.Second), ExpiresAt: now.Add(55 * time.Minute),
		}
	}
	c.dynStore.mu.Unlock()
	c.rscNext = now.Add(rosAddrListRSCInterval)
	if _, err := c.syncAddressListRSC(context.Background(), c.connSnapshot(), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case expiry := <-receipt:
		entries := c.dynStore.Snapshot()
		policy.mu.RLock()
		applied := policy.learned[valid]
		policy.mu.RUnlock()
		_, staleQueued := entries[stale]
		if !resolved || !entries[valid].DNSExpiresAt.IsZero() || !entries[valid].ExpiresAt.Equal(expiry) ||
			staleQueued || !applied.ExpiresAt.Equal(expiry) {
			t.Fatalf("only the acknowledged route should hold the full lease: entries=%+v local=%+v", entries, applied)
		}
	default:
		t.Fatal("freshly verified route was not imported")
	}
}

func TestAddressListRSCUnconfirmedImportReadsBeforeRetry(t *testing.T) {
	const list = "vpn"
	var requestCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		steps := requestCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch steps {
		case 1, 4:
			if r.URL.Path != "/rest/ip/firewall/address-list/print" {
				t.Errorf("step %d: expected fresh snapshot, got %s", steps, r.URL.Path)
			}
			rows := []map[string]string{}
			if steps == 4 {
				rows = append(rows, map[string]string{".id": "*1", "list": list, "address": "8.8.8.8", "comment": "awg-ctl:dyn:example.test | rule=full:example.test", "timeout": "4m", "dynamic": "true"})
			}
			_ = json.NewEncoder(w).Encode(rows)
		case 2, 6:
			if r.URL.Path != "/rest/file/add" || r.Method != http.MethodPost {
				t.Errorf("step %d: expected file upload, got %s %s", steps, r.Method, r.URL.Path)
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if !rscFileName.MatchString(body["name"]) ||
				!strings.Contains(body["contents"], "9.9.9.9") ||
				strings.Contains(body["contents"], "8.8.8.8") != (steps == 2) {
				t.Errorf("step %d: incorrect delta body: %+v", steps, body)
			}
			_, _ = fmt.Fprint(w, `{"ret":"file"}`)
		case 3, 7:
			if r.URL.Path != "/rest/execute" {
				t.Errorf("step %d: expected import, got %s", steps, r.URL.Path)
			}
			if steps == 3 {
				// A transport interruption can happen after RouterOS has changed rows.
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
				} else {
					_ = conn.Close()
				}
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"ret": rosAddrListRSCMarker})
		case 5, 8:
			if r.Method != http.MethodDelete || !rscFileName.MatchString(strings.TrimPrefix(r.URL.Path, "/rest/file/")) {
				t.Errorf("step %d: expected cleanup of the batch file, got %s %s", steps, r.Method, r.URL.Path)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected router request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	newClient := func() *ROSClient {
		c := NewROSClient(dir, nil)
		c.Configure(AppSettings{ROSMode: ROSModeAddressList, ROSAddressList: list, ROSAddressListSync: rosAddrListSyncRSC, ROSURL: srv.URL, ROSUser: "fixture"})
		c.dynStore.Record([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")}, "example.test", "full:example.test", 5*time.Minute)
		return c
	}
	c := newClient()
	if err := c.SyncAll(nil); err == nil || !strings.Contains(err.Error(), "import unconfirmed") {
		t.Fatalf("expected unconfirmed import, got %v", err)
	}
	state, err := c.readRSCJournal(srv.URL)
	if err != nil || state.File == "" || time.Until(state.Next) < 4*time.Minute {
		t.Fatalf("missing durable retry state: %+v, %v", state, err)
	}
	c.Close()

	c = newClient()
	if err := c.SyncAll(nil); err != nil || requestCount.Load() != 3 {
		t.Fatalf("manual sync after restart bypassed the window: steps=%d, %v", requestCount.Load(), err)
	}
	c.Close()
	state.Next = time.Now().Add(-time.Second)
	if err := c.saveRSCJournal(srv.URL, state); err != nil {
		t.Fatal(err)
	}
	c = newClient()
	defer c.Close()
	if err := c.SyncAll(nil); err != nil || requestCount.Load() != 8 {
		t.Fatalf("no recovery from a fresh snapshot: steps=%d, %v", requestCount.Load(), err)
	}
	state, err = c.readRSCJournal(srv.URL)
	if err != nil || state.File != "" {
		t.Fatalf("completed batch was left pending: %+v, %v", state, err)
	}
}
