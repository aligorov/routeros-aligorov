package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	rosStaticComment     = "awg-ctl:static"
	rosDynCommentPrefix  = "awg-ctl:dyn:"
	rosStaticAddrTimeout = "1d 00:00:00"
	maxDynStoreEntries   = 4096
	livePushTimeout      = 1500 * time.Millisecond
	liveBreakerCooldown  = 15 * time.Second
)

// DynEntry represents one DNS-learned IPv4 host persisted in ros-dynamic.json.
type DynEntry struct {
	Domain    string    `json:"domain"`
	Domains   []string  `json:"domains,omitempty"`
	Rule      string    `json:"rule"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// While DNSExpiresAt is set, ExpiresAt bounds the time this entry can wait for publication.
	DNSExpiresAt time.Time `json:"dns_expires_at,omitzero"`
	MissCount    int       `json:"miss_count,omitempty"`
}

// DynIPStore persists dynamic DNS-learned IPv4 -> domain/rule entries for
// reboot recovery across address_list and bgp RouterOS modes.
type DynIPStore struct {
	path   string
	logger *RingLogger

	mu               sync.Mutex
	entries          map[string]DynEntry
	appliedUntil     map[string]time.Time
	staleSeedDomains []string
	dirty            bool
	saveTimer        *time.Timer
	expiryTimer      *time.Timer
	onExpiry         func()
	closed           bool
}

func NewDynIPStore(path string, logger *RingLogger) *DynIPStore {
	s := &DynIPStore{
		path:    path,
		logger:  logger,
		entries: make(map[string]DynEntry),
	}
	s.load()
	return s
}

func (s *DynIPStore) load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var loaded map[string]DynEntry
	if err := json.Unmarshal(raw, &loaded); err != nil {
		if s.logger != nil {
			s.logger.Logf("WARN load %s: %v", filepath.Base(s.path), err)
		}
		return
	}
	now := time.Now().UTC()
	staleSeen := make(map[string]struct{})
	for k, v := range loaded {
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(k))
		if parseErr != nil || !isSyncableIPv4Addr(addr) {
			continue
		}
		if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
			for _, dom := range mergeDynDomains(v.Domains, v.Domain) {
				if _, seen := staleSeen[dom]; !seen && len(s.staleSeedDomains) < 1024 {
					staleSeen[dom] = struct{}{}
					s.staleSeedDomains = append(s.staleSeedDomains, dom)
				}
			}
			continue
		}
		v.Domain = normalizeDomain(v.Domain)
		v.Domains = mergeDynDomains(v.Domains, v.Domain)
		s.entries[addr.String()] = v
	}
}

func (s *DynIPStore) consumeStaleSeedDomains() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.staleSeedDomains) == 0 {
		return nil
	}
	out := append([]string(nil), s.staleSeedDomains...)
	s.staleSeedDomains = nil
	return out
}

func (s *DynIPStore) saveLocked() error {
	if s.path == "" {
		s.dirty = false
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.dirty = false
	return nil
}

func (s *DynIPStore) scheduleSaveLocked() {
	s.dirty = true
	if s.path == "" || s.closed {
		return
	}
	if s.saveTimer != nil {
		return
	}
	s.saveTimer = time.AfterFunc(2*time.Second, func() {
		s.mu.Lock()
		s.saveTimer = nil
		if s.dirty && !s.closed {
			if err := s.saveLocked(); err != nil && s.logger != nil {
				s.logger.Logf("WARN save %s: %v", filepath.Base(s.path), err)
			}
		}
		s.mu.Unlock()
	})
}

func (s *DynIPStore) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
	if s.dirty {
		if err := s.saveLocked(); err != nil && s.logger != nil {
			s.logger.Logf("WARN flush %s: %v", filepath.Base(s.path), err)
		}
	}
}

func (s *DynIPStore) Close() {
	s.mu.Lock()
	s.closed = true
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	if s.dirty {
		_ = s.saveLocked()
	}
	s.mu.Unlock()
}

func (s *DynIPStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return
	}
	s.entries = make(map[string]DynEntry)
	s.appliedUntil = nil
	s.scheduleExpiryLocked()
	_ = s.saveLocked()
}

// Reload discards unsaved timer state and reloads entries from disk (used after backup restore).
func (s *DynIPStore) Reload() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.saveTimer != nil {
		s.saveTimer.Stop()
		s.saveTimer = nil
	}
	s.dirty = false
	s.entries = make(map[string]DynEntry)
	s.appliedUntil = nil
	s.load()
	s.scheduleExpiryLocked()
	s.mu.Unlock()
}

func (s *DynIPStore) Record(ips []netip.Addr, domain, rule string, ttl time.Duration) (toPush []netip.Addr, storeChanged bool) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	observations := make([]DNSAddress, 0, len(ips))
	for _, addr := range ips {
		observations = append(observations, DNSAddress{Addr: addr, ExpiresAt: time.Now().Add(ttl)})
	}
	desired, storeChanged := s.recordObservations(observations, domain, rule, ttl)
	for addr := range desired {
		toPush = append(toPush, addr)
	}
	return toPush, storeChanged
}

// recordObservations preserves DNS expiry. A RouterOS failure does not acknowledge the lease.
func (s *DynIPStore) recordObservations(observations []DNSAddress, domain, rule string, ttl time.Duration) (map[netip.Addr]DynEntry, bool) {
	now := time.Now().UTC()
	toPush := make(map[netip.Addr]DynEntry)
	storeChanged := false

	s.mu.Lock()
	defer s.mu.Unlock()

	for k, e := range s.entries {
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			delete(s.entries, k)
			delete(s.appliedUntil, k)
			s.dirty = true
			storeChanged = true
		}
	}

	for _, item := range observations {
		addr := item.Addr
		exp := earlierDNSExpiry(item.ExpiresAt, now.Add(ttl))
		if !isSyncableIPv4Addr(addr) || !exp.After(now) {
			continue
		}
		key := addr.String()
		cur, exists := s.entries[key]
		changedRule := !exists || cur.Rule != rule || cur.Domain != domain

		if !exists {
			if len(s.entries) >= maxDynStoreEntries {
				s.evictOldestLocked()
			}
			storeChanged = true
		}
		if changedRule || exp.Sub(cur.ExpiresAt).Abs() >= time.Second {
			var nextDomains []string
			if exists && cur.Rule == rule {
				nextDomains = mergeDynDomains(cur.Domains, cur.Domain, domain)
			} else {
				nextDomains = mergeDynDomains(nil, domain)
			}
			cur = DynEntry{
				Domain:    domain,
				Domains:   nextDomains,
				Rule:      rule,
				ExpiresAt: exp,
				UpdatedAt: now,
			}
			s.entries[key] = cur
			storeChanged = true
		}
		if changedRule {
			delete(s.appliedUntil, key)
		}
		applied := s.appliedUntil[key]
		if applied.Before(now.Add(exp.Sub(now)/2)) || applied.After(exp.Add(time.Second)) {
			toPush[addr] = cur
		}
	}

	if storeChanged || s.dirty {
		s.scheduleSaveLocked()
	}
	if storeChanged {
		s.scheduleExpiryLocked()
	}
	return toPush, storeChanged
}

func (s *DynIPStore) setExpiryHandler(onExpiry func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onExpiry = onExpiry
	s.scheduleExpiryLocked()
}

func (s *DynIPStore) scheduleExpiryLocked() {
	if s.expiryTimer != nil {
		s.expiryTimer.Stop()
		s.expiryTimer = nil
	}
	if s.closed || s.onExpiry == nil {
		return
	}
	var next time.Time
	now := time.Now()
	for _, entry := range s.entries {
		next = earlierDNSExpiry(next, entry.ExpiresAt)
		if entry.DNSExpiresAt.After(now) {
			next = earlierDNSExpiry(next, entry.DNSExpiresAt)
		}
	}
	if !next.IsZero() {
		s.expiryTimer = time.AfterFunc(time.Until(next), s.expireObservations)
	}
}

func (s *DynIPStore) expireObservations() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	now := time.Now()
	pruned := false
	for addr, entry := range s.entries {
		if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			delete(s.entries, addr)
			delete(s.appliedUntil, addr)
			pruned = true
		}
	}
	if pruned {
		s.scheduleSaveLocked()
	}
	s.scheduleExpiryLocked()
	onExpiry := s.onExpiry
	s.mu.Unlock()
	if onExpiry != nil {
		onExpiry()
	}
}

func (s *DynIPStore) resetAcknowledgements() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appliedUntil = nil
}

func (s *DynIPStore) acknowledge(addr netip.Addr, expiresAt time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := addr.String()
	if entry, ok := s.entries[key]; ok && !expiresAt.IsZero() && !expiresAt.After(entry.ExpiresAt) {
		if s.appliedUntil == nil {
			s.appliedUntil = make(map[string]time.Time)
		}
		s.appliedUntil[key] = expiresAt
	}
}

func (s *DynIPStore) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range s.entries {
		if oldestKey == "" || v.UpdatedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.UpdatedAt
		}
	}
	if oldestKey != "" {
		delete(s.entries, oldestKey)
		delete(s.appliedUntil, oldestKey)
	}
}

// lookupDNSRoute reads one live entry without triggering expiration or writes.
func (s *DynIPStore) lookupDNSRoute(addr netip.Addr) (DynEntry, bool) {
	if s == nil {
		return DynEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[addr.String()]
	return cloneDynEntry(entry), ok && (entry.ExpiresAt.IsZero() || entry.ExpiresAt.After(time.Now()))
}

func (s *DynIPStore) Snapshot() map[netip.Addr]DynEntry {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make(map[netip.Addr]DynEntry, len(s.entries))
	pruned := false
	for k, v := range s.entries {
		if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
			delete(s.entries, k)
			delete(s.appliedUntil, k)
			pruned = true
			continue
		}
		if addr, err := netip.ParseAddr(k); err == nil && isSyncableIPv4Addr(addr) {
			out[addr] = cloneDynEntry(v)
		}
	}
	if pruned {
		s.scheduleSaveLocked()
	}
	return out
}

// Revalidate prunes expired entries and asks fn whether each entry's hostnames still match current rules.
func (s *DynIPStore) Revalidate(fn func(domain string, ip netip.Addr) (keep bool, newRule string)) (removed int) {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for k, v := range s.entries {
		if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
			delete(s.entries, k)
			delete(s.appliedUntil, k)
			removed++
			changed = true
			continue
		}
		addr, err := netip.ParseAddr(k)
		if err != nil || !isSyncableIPv4Addr(addr) {
			delete(s.entries, k)
			delete(s.appliedUntil, k)
			removed++
			changed = true
			continue
		}
		if fn != nil {
			allHosts := mergeDynDomains(nil, v.Domain)
			allHosts = mergeDynDomains(allHosts, v.Domains...)
			var keptHosts []string
			var primary, primaryRule string
			for _, h := range allHosts {
				keep, rName := fn(h, addr)
				if !keep {
					continue
				}
				if primary == "" {
					primary = h
					primaryRule = rName
				}
				if rName == primaryRule {
					keptHosts = append(keptHosts, h)
				}
			}
			if primary == "" {
				delete(s.entries, k)
				delete(s.appliedUntil, k)
				removed++
				changed = true
				continue
			}
			ruleChanged := primaryRule != "" && primaryRule != v.Rule
			domainChanged := primary != v.Domain || !dynDomainsEqual(v.Domains, keptHosts)
			if ruleChanged || domainChanged {
				if primary != v.Domain || ruleChanged {
					v.UpdatedAt = now
					delete(s.appliedUntil, k)
				}
				v.Domain = primary
				v.Domains = keptHosts
				if ruleChanged {
					v.Rule = primaryRule
				}
				s.entries[k] = v
				changed = true
			}
		}
	}
	if changed {
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
	return removed
}

func (s *DynIPStore) Prefixes() []netip.Prefix {
	snap := s.Snapshot()
	out := make([]netip.Prefix, 0, len(snap))
	for addr := range snap {
		out = append(out, netip.PrefixFrom(addr, 32))
	}
	sortPrefixes(out)
	return out
}

func (s *DynIPStore) Count() int {
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	cnt := 0
	for _, v := range s.entries {
		if v.ExpiresAt.IsZero() || !now.After(v.ExpiresAt) {
			cnt++
		}
	}
	return cnt
}

// --- Address-List helpers & Binary/REST reconciliation ---

type addrListRow struct {
	ID       string
	List     string
	Address  string
	Comment  string
	Timeout  string
	Dynamic  bool
	Disabled bool
}

func isManagedROSComment(comment string) bool {
	c := strings.TrimSpace(comment)
	return c == "awg-ctl" || c == rosStaticComment || strings.HasPrefix(c, "awg-ctl:")
}

func formatCommentRule(rule string) string {
	r := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(rule))
	if r == "" {
		r = "unknown"
	}
	if len(r) > 128 {
		end := 128
		for end > 0 && !utf8.RuneStart(r[end]) {
			end--
		}
		r = r[:end] + "..."
	}
	return r
}

func formatDynComment(domain, rule string, labels ...string) string {
	d := normalizeDomain(domain)
	d = strings.ReplaceAll(d, "\r", "")
	d = strings.ReplaceAll(d, "\n", "")
	if len(d) > 64 {
		d = d[:64]
	}
	base := rosDynCommentPrefix + d + " | rule=" + formatCommentRule(rule)
	if len(labels) == 0 {
		return base
	}
	return appendROSRuleComment(base, rule, labels[0])
}

// normalizeAddrListKey converts prefixes to RouterOS canonical form:
// /32 hosts become bare IP strings ("1.2.3.4"), broader CIDRs stay masked ("1.2.3.0/24").
func normalizeAddrListKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		m := pfx.Masked()
		if m.Addr().Is4() && m.Bits() == 32 {
			return m.Addr().String()
		}
		return m.String()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String()
	}
	return s
}

func normalizeAddrListPrefixKey(pfx netip.Prefix) string {
	m := pfx.Masked()
	if m.Addr().Is4() && m.Bits() == 32 {
		return m.Addr().String()
	}
	return m.String()
}

func rosExcludedHostAddrs(conn rosConnConfig, mgr *TunnelManager) []netip.Addr {
	var out []netip.Addr
	addStr := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			out = append(out, a)
		}
	}

	addStr(conn.gatewayIP)
	if conn.baseURL != "" {
		if u, err := url.Parse(conn.baseURL); err == nil && u.Hostname() != "" {
			addStr(u.Hostname())
		}
	}
	if conn.bgpPeerIP != "" {
		addStr(conn.bgpPeerIP)
	}
	if mgr != nil {
		for _, ep := range mgr.AllEndpoints() {
			addStr(ep)
		}
	}
	return out
}

func canUseBinAPI(conn rosConnConfig) (rosBinConfig, bool) {
	if !conn.useBinAPI || conn.binCfg.Addr == "" || conn.urlErr != "" {
		return rosBinConfig{}, false
	}
	return conn.binCfg, true
}

func isBinTransportFallbackErr(err error) bool {
	if err == nil || isROSBinOutcomeUnknown(err) {
		return false
	}
	var trap *rosBinTrapError
	if errors.As(err, &trap) {
		return false
	}
	return true
}

func (c *ROSClient) listAddressList(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, listName string) ([]addrListRow, string, error) {
	return c.listAddressListWithTimeout(ctx, conn, bin, listName, 8*time.Second, false)
}

func (c *ROSClient) listAddressListWithTimeout(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, listName string, replyTimeout time.Duration, avoidTimeoutFallback bool) ([]addrListRow, string, error) {
	if binCfg, ok := canUseBinAPI(conn); ok && bin != nil {
		readCtx, cancel := context.WithTimeout(ctx, replyTimeout)
		rawRows, err := bin.execWithReplyTimeout(
			readCtx,
			binCfg,
			replyTimeout,
			"/ip/firewall/address-list/print",
			"?list="+listName,
			"=.proplist=.id,list,address,comment,timeout,dynamic,disabled",
		)
		cancel()
		if err == nil {
			out := make([]addrListRow, 0, len(rawRows))
			for _, r := range rawRows {
				out = append(out, addrListRow{
					ID:       r[".id"],
					List:     r["list"],
					Address:  r["address"],
					Comment:  r["comment"],
					Timeout:  r["timeout"],
					Dynamic:  isTruthyROS(r["dynamic"]),
					Disabled: isTruthyROS(r["disabled"]),
				})
			}
			return out, "binapi", nil
		}
		if !isBinTransportFallbackErr(err) || conn.baseURL == "" {
			return nil, "binapi", err
		}
		var netErr net.Error
		if avoidTimeoutFallback && (errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())) {
			return nil, "binapi", err
		}
		if c.logger != nil {
			c.logger.Logf("ROS Binary API (%s) unavailable, using REST fallback: %v", binCfg.Addr, err)
		}
	}

	if conn.baseURL == "" {
		return nil, "", errors.New("RouterOS REST URL is not configured")
	}
	if avoidTimeoutFallback {
		client := *conn.client
		client.Timeout = replyTimeout
		conn.client = &client
	}
	rawRows, err := c.listResourcesWithContext(
		ctx,
		conn,
		"/ip/firewall/address-list",
		[]string{".id", "list", "address", "comment", "timeout", "dynamic", "disabled"},
		[]string{"list=" + listName},
	)
	if err != nil {
		return nil, "rest", err
	}
	out := make([]addrListRow, 0, len(rawRows))
	for _, r := range rawRows {
		rowList := strField(r, "list")
		if rowList != "" && rowList != listName {
			continue
		}
		out = append(out, addrListRow{
			ID:       strField(r, ".id"),
			List:     rowList,
			Address:  strField(r, "address"),
			Comment:  strField(r, "comment"),
			Timeout:  strField(r, "timeout"),
			Dynamic:  isTruthyROS(r["dynamic"]),
			Disabled: isTruthyROS(r["disabled"]),
		})
	}
	return out, "rest", nil
}

func (c *ROSClient) findSingleAddressListRow(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, listName, addrKey string, useBin bool) (*addrListRow, error) {
	if useBin {
		if binCfg, ok := canUseBinAPI(conn); ok && bin != nil {
			rows, err := bin.Exec(
				ctx,
				binCfg,
				"/ip/firewall/address-list/print",
				"?list="+listName,
				"?address="+addrKey,
				"?#&",
				"=.proplist=.id,list,address,comment,timeout,dynamic,disabled",
			)
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				if rowList := r["list"]; rowList != "" && rowList != listName {
					continue
				}
				if normalizeAddrListKey(r["address"]) == addrKey {
					return &addrListRow{
						ID:       r[".id"],
						List:     r["list"],
						Address:  r["address"],
						Comment:  r["comment"],
						Timeout:  r["timeout"],
						Dynamic:  isTruthyROS(r["dynamic"]),
						Disabled: isTruthyROS(r["disabled"]),
					}, nil
				}
			}
			return nil, nil
		}
	}

	if conn.baseURL == "" {
		return nil, nil
	}
	rows, err := c.listResourcesWithContext(
		ctx,
		conn,
		"/ip/firewall/address-list",
		[]string{".id", "list", "address", "comment", "timeout", "dynamic", "disabled"},
		[]string{"list=" + listName, "address=" + addrKey},
	)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		rowList := strField(r, "list")
		if rowList != "" && rowList != listName {
			continue
		}
		if normalizeAddrListKey(strField(r, "address")) == addrKey {
			return &addrListRow{
				ID:       strField(r, ".id"),
				List:     rowList,
				Address:  strField(r, "address"),
				Comment:  strField(r, "comment"),
				Timeout:  strField(r, "timeout"),
				Dynamic:  isTruthyROS(r["dynamic"]),
				Disabled: isTruthyROS(r["disabled"]),
			}, nil
		}
	}
	return nil, nil
}

func (c *ROSClient) upsertAddressListEntry(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, listName, addrKey, comment, timeout string) (string, bool, error) {
	if binCfg, ok := canUseBinAPI(conn); ok && bin != nil {
		args := []string{
			"=list=" + listName,
			"=address=" + addrKey,
			"=comment=" + comment,
		}
		if timeout != "" {
			args = append(args, "=timeout="+timeout)
		}
		_, err := bin.Exec(ctx, binCfg, "/ip/firewall/address-list/add", args...)
		if err == nil {
			return "binapi", false, nil
		}
		if isROSAlreadyExistsErr(err) {
			blocked, err := c.resolveExistingAddressListEntry(ctx, conn, bin, listName, addrKey, comment, timeout, true)
			return "binapi", blocked, err
		}
		if !isBinTransportFallbackErr(err) || conn.baseURL == "" {
			return "binapi", false, err
		}
	}

	if conn.baseURL == "" {
		return "", false, errors.New("RouterOS REST URL is not configured")
	}
	payload := map[string]any{
		"list":    listName,
		"address": addrKey,
		"comment": comment,
	}
	if timeout != "" {
		payload["timeout"] = timeout
	}
	_, status, err := c.doWithConnContext(ctx, conn, http.MethodPut, "/ip/firewall/address-list", payload)
	if err == nil {
		return "rest", false, nil
	}
	if status == http.StatusBadRequest && isROSAlreadyExistsErr(err) {
		blocked, err := c.resolveExistingAddressListEntry(ctx, conn, nil, listName, addrKey, comment, timeout, false)
		return "rest", blocked, err
	}
	return "rest", false, err
}

func (c *ROSClient) resolveExistingAddressListEntry(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, listName, addrKey, comment, timeout string, viaBinary bool) (bool, error) {
	existing, err := c.findSingleAddressListRow(ctx, conn, bin, listName, addrKey, viaBinary)
	if err != nil {
		return false, fmt.Errorf("read existing address-list entry: %w", err)
	}
	if existing == nil || existing.ID == "" {
		return false, errors.New("address-list add reported a duplicate but its row could not be identified")
	}
	if !isManagedROSComment(existing.Comment) {
		if !existing.Disabled && existing.Dynamic && strings.HasPrefix(comment, rosDynCommentPrefix) {
			current, currentOK := parseROSDuration(existing.Timeout)
			requested, requestedOK := parseROSDuration(timeout)
			if !currentOK || (requestedOK && current+time.Second < requested) {
				return false, errors.New("manual or native RouterOS address-list entry expires before the requested lease")
			}
		}
		return existing.Disabled, nil
	}
	if !existing.Disabled && strings.HasPrefix(existing.Comment, rosStaticComment) && strings.HasPrefix(comment, rosDynCommentPrefix) {
		return false, nil
	}
	if err := c.updateAddressListEntry(ctx, conn, bin, existing.ID, comment, timeout, viaBinary); err != nil {
		return false, fmt.Errorf("update existing address-list entry: %w", err)
	}
	return false, nil
}

func (c *ROSClient) updateAddressListEntry(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, id, comment, timeout string, preferBin bool) error {
	if preferBin {
		if binCfg, ok := canUseBinAPI(conn); ok && bin != nil {
			args := []string{
				"=.id=" + id,
				"=comment=" + comment,
				"=disabled=no",
			}
			if timeout != "" {
				args = append(args, "=timeout="+timeout)
			}
			_, err := bin.Exec(ctx, binCfg, "/ip/firewall/address-list/set", args...)
			if err == nil || !isBinTransportFallbackErr(err) || conn.baseURL == "" {
				return err
			}
		}
	}

	if conn.baseURL == "" {
		return errors.New("RouterOS REST URL is not configured")
	}
	patch := map[string]any{
		"comment":  comment,
		"disabled": "false",
	}
	if timeout != "" {
		patch["timeout"] = timeout
	}
	_, _, err := c.doWithConnContext(ctx, conn, http.MethodPatch, "/ip/firewall/address-list/"+id, patch)
	return err
}

func (c *ROSClient) removeAddressListEntry(ctx context.Context, conn rosConnConfig, bin *ROSBinClient, id string) error {
	if binCfg, ok := canUseBinAPI(conn); ok && bin != nil {
		_, err := bin.Exec(ctx, binCfg, "/ip/firewall/address-list/remove", "=.id="+id)
		if err == nil || !isBinTransportFallbackErr(err) || conn.baseURL == "" {
			return err
		}
	}
	if conn.baseURL == "" {
		return errors.New("RouterOS REST URL is not configured")
	}
	_, _, err := c.doWithConnContext(ctx, conn, http.MethodDelete, "/ip/firewall/address-list/"+id, nil)
	return err
}

func shouldRefreshTimeout(curTimeoutStr string, targetTTL time.Duration, hasDynamic bool) bool {
	if targetTTL <= 0 {
		return false
	}
	if !hasDynamic || strings.TrimSpace(curTimeoutStr) == "" {
		return true
	}
	rem, ok := parseROSDuration(curTimeoutStr)
	if !ok {
		return true
	}
	return rem < targetTTL/2 || rem > targetTTL+time.Second
}

func formatROSLease(ttl time.Duration) string {
	return fmt.Sprintf("%ds", max(1, (ttl+time.Second-1)/time.Second))
}

type addrListDesired struct {
	Pending       bool
	DNSExpiresAt  time.Time
	LeaseDuration time.Duration
	Generation    time.Time
	Key           string
	Comment       string
	Timeout       string
	TTL           time.Duration
	IsDyn         bool
	ExpiresAt     time.Time
}

type addrListPlan struct {
	desired        map[string]addrListDesired
	staticCount    int
	dynCount       int
	excludedCount  int
	dedupedCount   int
	droppedByLimit int
	skippedRules   []string
}

func (want addrListDesired) lifetimeForWrite(now time.Time) time.Duration {
	if want.Pending {
		if want.DNSExpiresAt.After(now) && want.ExpiresAt.After(now) {
			return want.LeaseDuration
		}
		return 0
	}
	return want.ExpiresAt.Sub(now)
}

type addrListSyncResult struct {
	staticSynced        int
	dynSynced           int
	staticManualCovered int
	staticExcluded      int
	staticDeduped       int
	droppedByLimit      int
	skippedRules        []string
	disabledConflicts   int
	transport           string
}

func (c *ROSClient) buildDesiredAddressList(conn rosConnConfig, mgr *TunnelManager) addrListPlan {
	planOut := addrListPlan{
		desired: make(map[string]addrListDesired),
	}

	c.mu.Lock()
	pol := c.policy
	dynStore := c.dynStore
	c.mu.Unlock()
	comments := rosProxyRuleComments(pol.RulesSnapshot())

	var exclude []netip.Addr
	if pol != nil {
		exclude = rosExcludedHostAddrs(conn, mgr)
	}

	if pol != nil && conn.syncPolicyCIDRs {
		plan := pol.ComputeRouterOSPrefixes(conn.staticPrefixLimit, exclude...)
		planOut.excludedCount = plan.ExcludedCount
		planOut.dedupedCount = plan.DedupedCount
		planOut.droppedByLimit = plan.DroppedByLimit
		planOut.skippedRules = plan.SkippedRules
		staticTTL, _ := parseROSDuration(rosStaticAddrTimeout)
		for _, pfx := range plan.Prefixes {
			key := normalizeAddrListPrefixKey(pfx)
			if _, exists := planOut.desired[key]; exists {
				continue
			}
			rule := plan.PrefixRules[pfx]
			planOut.desired[key] = addrListDesired{
				Key:     key,
				Comment: appendROSRuleComment(rosStaticComment+" | rule="+formatCommentRule(rule), rule, comments[rule]),
				Timeout: rosStaticAddrTimeout,
				TTL:     staticTTL,
			}
			planOut.staticCount++
		}
	}

	if dynStore != nil {
		if pol != nil {
			dynStore.Revalidate(func(domain string, ip netip.Addr) (bool, string) {
				return pol.RevalidateDynamicHostIP(domain, ip, exclude...)
			})
		}
		snap := dynStore.Snapshot()
		now := time.Now()
		for addr, entry := range snap {
			key := addr.String()
			if _, exists := planOut.desired[key]; exists {
				continue
			}
			remaining := entry.ExpiresAt.Sub(now)
			if remaining <= 0 {
				continue
			}
			pending := !entry.DNSExpiresAt.IsZero()
			leaseDuration := conn.dynamicLifetime
			if leaseDuration <= 0 {
				leaseDuration = dynamicRouteLifetime("")
			}
			if pending {
				remaining = leaseDuration
			}
			planOut.desired[key] = addrListDesired{
				Pending:       pending,
				DNSExpiresAt:  entry.DNSExpiresAt,
				Generation:    entry.UpdatedAt,
				LeaseDuration: leaseDuration,
				Key:           key,
				Comment:       formatDynComment(entry.Domain, entry.Rule, comments[entry.Rule]),
				Timeout:       formatROSLease(remaining),
				TTL:           remaining,
				IsDyn:         true,
				ExpiresAt:     entry.ExpiresAt,
			}
			planOut.dynCount++
		}
	}

	return planOut
}

func (c *ROSClient) syncPolicyAddressListWithConn(parent context.Context, conn rosConnConfig, mgr *TunnelManager) (addrListSyncResult, error) {
	listName := strings.TrimSpace(conn.addrList)
	if listName == "" {
		listName = "AmneziaWGRoS"
	}

	c.mu.Lock()
	dynStore := c.dynStore
	c.mu.Unlock()
	if dynStore != nil {
		c.recheckPendingDNS(parent, dynStore.Snapshot())
	}
	plan := c.buildDesiredAddressList(conn, mgr)
	desired := plan.desired
	res := addrListSyncResult{
		staticExcluded: plan.excludedCount,
		staticDeduped:  plan.dedupedCount,
		droppedByLimit: plan.droppedByLimit,
		skippedRules:   plan.skippedRules,
	}

	syncTimeout := max(30*time.Second, min(5*time.Minute, 15*time.Second+time.Duration(len(desired))*30*time.Millisecond))
	ctx, cancel := context.WithTimeout(parent, syncTimeout)
	defer cancel()

	existing, transport, err := c.listAddressList(ctx, conn, c.binSync, listName)
	res.transport = transport
	if err != nil {
		return res, fmt.Errorf("read address-list via %s: %w", transport, err)
	}
	if transport == "rest" {
		conn.useBinAPI = false
	}

	manualCovered := make(map[string]bool)
	kept := make(map[string]addrListDesired)
	var obsolete []string
	if dynStore != nil {
		leases := dynStore.Snapshot()
		for addr, entry := range leases {
			want, included := desired[addr.String()]
			if !included || !want.IsDyn || !entry.UpdatedAt.Equal(want.Generation) || want.lifetimeForWrite(time.Now()) <= 0 {
				delete(leases, addr)
			}
		}
		if err := c.primeDynamicRoutes(ctx, leases, conn.dynamicLifetime); err != nil {
			return res, fmt.Errorf("prepare container policy for address-list: %w", err)
		}
	}
	acknowledge := func(want addrListDesired, expiry time.Time) {
		if dynStore != nil && want.IsDyn && expiry.After(time.Now()) {
			if addr, err := netip.ParseAddr(want.Key); err == nil {
				if want.Pending {
					c.confirmDynamicRoute(ctx, addr, want.Generation, expiry)
				} else {
					dynStore.acknowledge(addr, expiry)
				}
			}
		}
	}
	confirm := func(key string, want addrListDesired, expiry time.Time) {
		kept[key] = want
		if want.IsDyn {
			res.dynSynced++
			acknowledge(want, expiry)
		} else {
			res.staticSynced++
		}
	}
	snapshotTime := time.Now()
	for _, row := range existing {
		key := normalizeAddrListKey(row.Address)
		want, requested := desired[key]
		if !requested || row.Disabled || isManagedROSComment(row.Comment) || manualCovered[key] {
			continue
		}
		manualCovered[key] = true
		if !want.IsDyn {
			res.staticManualCovered++
		} else if !row.Dynamic {
			if want.Pending {
				acknowledge(want, snapshotTime.Add(want.LeaseDuration))
			} else {
				acknowledge(want, want.ExpiresAt)
			}
		} else if ttl, ok := parseROSDuration(row.Timeout); ok {
			acknowledge(want, earlierDNSExpiry(want.ExpiresAt, snapshotTime.Add(ttl)))
		}
	}

	for _, row := range existing {
		key := normalizeAddrListKey(row.Address)
		if key == "" {
			continue
		}
		if !isManagedROSComment(row.Comment) {
			continue
		}

		want, ok := desired[key]
		if want.IsDyn {
			want.TTL = want.lifetimeForWrite(time.Now())
			want.Timeout = formatROSLease(want.TTL)
		}
		if ok && !manualCovered[key] {
			if _, alreadyKept := kept[key]; !alreadyKept {
				if want.Pending && !row.Disabled && row.Dynamic && row.Comment == want.Comment {
					if remaining, valid := parseROSDuration(row.Timeout); valid && remaining > 0 && remaining <= want.LeaseDuration+time.Second {
						confirm(key, want, snapshotTime.Add(min(remaining, want.LeaseDuration)))
						continue
					}
				}
				if want.IsDyn && want.TTL <= 0 {
					kept[key] = want
					continue
				}
				needsUpdate := row.Disabled || row.Comment != want.Comment || shouldRefreshTimeout(row.Timeout, want.TTL, row.Dynamic)
				if !needsUpdate {
					expiry := want.ExpiresAt
					if ttl, ok := parseROSDuration(row.Timeout); ok {
						expiry = earlierDNSExpiry(expiry, snapshotTime.Add(ttl))
					}
					confirm(key, want, expiry)
					continue
				}
				if row.ID == "" {
					return res, errors.New("managed address-list row has no RouterOS ID")
				}
				publishedAt := time.Now()
				if err := c.updateAddressListEntry(ctx, conn, c.binSync, row.ID, want.Comment, want.Timeout, transport == "binapi"); err != nil {
					return res, fmt.Errorf("update managed address-list row %s: %w", row.ID, err)
				}
				if want.Pending {
					want.ExpiresAt = publishedAt.Add(want.LeaseDuration)
				}
				confirm(key, want, want.ExpiresAt)
				continue
			}
		}

		if row.ID == "" {
			return res, errors.New("obsolete managed address-list row has no RouterOS ID")
		}
		obsolete = append(obsolete, row.ID)
	}

	keys := make([]string, 0, len(desired))
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		if manualCovered[key] {
			continue
		}
		if _, ok := kept[key]; ok {
			continue
		}
		want := desired[key]
		publishedAt := time.Now()
		if want.IsDyn {
			want.TTL = want.lifetimeForWrite(publishedAt)
			if want.TTL <= 0 {
				continue
			}
			want.Timeout = formatROSLease(want.TTL)
		}
		usedTr, blockedDisabled, uErr := c.upsertAddressListEntry(ctx, conn, c.binSync, listName, want.Key, want.Comment, want.Timeout)
		if uErr != nil {
			return res, uErr
		}
		if usedTr != "" {
			transport = usedTr
			res.transport = usedTr
			if usedTr == "rest" {
				conn.useBinAPI = false
			}
		}
		if blockedDisabled {
			res.disabledConflicts++
			continue
		}
		if want.Pending {
			want.ExpiresAt = publishedAt.Add(want.LeaseDuration)
		}
		confirm(key, want, want.ExpiresAt)
	}

	for _, id := range obsolete {
		if err := c.removeAddressListEntry(ctx, conn, c.binSync, id); err != nil {
			return res, fmt.Errorf("remove obsolete managed address-list row %s: %w", id, err)
		}
	}
	return res, nil
}

func (c *ROSClient) EnsureDynamicIPs(domain, matchedRule string, ips []netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), livePushTimeout)
	defer cancel()
	_ = c.ensureDNSObservations(ctx, domain, matchedRule, legacyDNSObservations(ips), true)
}

func (c *ROSClient) ensureDNSObservations(ctx context.Context, domain, matchedRule string, observations []DNSAddress, pushLiveNow bool) error {
	if c == nil || len(observations) == 0 {
		return nil
	}
	c.mu.Lock()
	mode := c.rosMode
	enabled := c.baseURL != "" && c.user != "" && c.urlErr == ""
	dynStore := c.dynStore
	lifetime := c.dynamicLifetime
	policy := c.policy
	listName := strings.TrimSpace(c.addrList)
	bgp := c.bgpSpeaker
	c.mu.Unlock()

	if mode != ROSModeAddressList && mode != ROSModeBGP {
		return nil
	}
	if dynStore == nil {
		return errors.New("RouterOS DNS observation store unavailable")
	}
	if listName == "" {
		listName = "AmneziaWGRoS"
	}

	toPush, storeChanged := dynStore.queueDNSRoutes(observations, domain, matchedRule)
	if lifetime <= 0 {
		lifetime = dynamicRouteLifetime("")
	}
	if dynStore.touchActiveRoutes(observations, domain, matchedRule, time.Now().Add(lifetime)) {
		storeChanged = true
	}
	if mode == ROSModeBGP {
		if storeChanged {
			c.refreshBGPDesiredPrefixes()
		}
		if pushLiveNow && bgp != nil {
			return bgp.waitForDNSAnnouncements(ctx, observations)
		}
		return nil
	}
	if !pushLiveNow || len(toPush) == 0 {
		return nil
	}
	if !enabled {
		return errors.New("RouterOS address-list integration unavailable")
	}

	c.liveBreakerMu.Lock()
	brokenUntil := c.liveBreakerUntil
	c.liveBreakerMu.Unlock()
	if time.Now().Before(brokenUntil) {
		return errors.New("RouterOS DNS update paused after a previous failure")
	}
	if !c.syncMu.TryLock() {
		return errors.New("RouterOS reconciliation still in progress")
	}
	defer c.syncMu.Unlock()
	pushCtx, cancel := context.WithTimeout(ctx, livePushTimeout)
	defer cancel()
	conn := c.connSnapshot()
	if conn.mode != mode || (strings.TrimSpace(conn.addrList) != "" && conn.addrList != listName) {
		return errors.New("RouterOS settings changed during DNS update")
	}
	if conn.addrListSync == rosAddrListSyncPaused {
		return errors.New("RouterOS address-list updates paused in settings")
	}
	if c.rscJournalError != nil || time.Now().Before(c.rscBlockedUntil) {
		return errors.New("RouterOS address-list waiting for reconciliation after an unconfirmed import")
	}

	if err := c.primeDynamicRoutes(pushCtx, toPush, lifetime); err != nil {
		return err
	}
	var routeComment string
	if policy != nil {
		routeComment = rosProxyRuleComments(policy.RulesSnapshot())[matchedRule]
	}
	var transport string
	for addr, entry := range toPush {
		if err := pushCtx.Err(); err != nil {
			return err
		}
		if !dynStore.needsPublish(addr, entry) {
			continue
		}
		remaining := time.Until(entry.ExpiresAt)
		pending := !entry.DNSExpiresAt.IsZero()
		if pending {
			if !entry.DNSExpiresAt.After(time.Now()) {
				return errors.New("DNS observation expired before address-list publication")
			}
			remaining = lifetime
		}
		if remaining <= 0 {
			return errors.New("DNS observation expired before RouterOS acknowledgement")
		}
		publishedAt := time.Now()
		tr, blocked, err := c.upsertAddressListEntry(pushCtx, conn, c.binLive, listName, addr.String(), formatDynComment(domain, matchedRule, routeComment), formatROSLease(remaining))
		if blocked {
			return errors.New("RouterOS address-list entry is disabled")
		}
		if err != nil {
			c.liveBreakerMu.Lock()
			c.liveBreakerUntil = time.Now().Add(liveBreakerCooldown)
			c.liveBreakerMu.Unlock()
			if c.logger != nil {
				c.logger.Logf("WARN ROS live dynamic push: %v", err)
			}
			return err
		}
		if tr != "" {
			transport = tr
		}
		if pending {
			c.confirmDynamicRoute(ctx, addr, entry.UpdatedAt, publishedAt.Add(remaining))
		} else {
			dynStore.acknowledge(addr, entry.ExpiresAt)
		}
	}
	if transport != "" {
		c.mu.Lock()
		c.status.Transport = transport
		c.mu.Unlock()
	}
	return nil
}

func (c *ROSClient) PushDynamicFromDNS(domain string, ips []netip.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), livePushTimeout)
	defer cancel()
	_ = c.pushDNSObservations(ctx, domain, legacyDNSObservations(ips))
}

func (c *ROSClient) pushDNSObservations(ctx context.Context, domain string, observations []DNSAddress) error {
	if c == nil || len(observations) == 0 {
		return nil
	}
	c.mu.Lock()
	mode := c.rosMode
	pol := c.policy
	mgr := c.mgr
	disc := c.discoverer
	c.mu.Unlock()
	if (mode != ROSModeAddressList && mode != ROSModeBGP) || pol == nil {
		return nil
	}
	conn := c.connSnapshot()
	rule, filtered := pol.routerOSDNSObservations(domain, observations, time.Now(), rosExcludedHostAddrs(conn, mgr)...)
	if len(filtered) == 0 {
		return nil
	}
	if disc != nil {
		disc.RecordLiveDiscovery(domain)
	}
	return c.ensureDNSObservations(ctx, domain, rule, filtered, true)
}

func (c *ROSClient) harvestROSDNSCache(ctx context.Context, conn rosConnConfig, mgr *TunnelManager) (matchedHosts, pushedIPs int) {
	if c == nil {
		return 0, 0
	}
	c.mu.Lock()
	mode := c.rosMode
	pol := c.policy
	disc := c.discoverer
	c.mu.Unlock()

	if pol == nil || (mode != ROSModeAddressList && mode != ROSModeBGP) {
		return 0, 0
	}
	if conn.baseURL == "" {
		if _, ok := canUseBinAPI(conn); !ok {
			return 0, 0
		}
	}

	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	rows, err := c.rosPrint(qCtx, conn, "/ip/dns/cache", []string{"name", "type", "data", "ttl"})
	cancel()
	if err != nil {
		if c.logger != nil {
			c.logger.Logf("WARN ROS DNS cache read: %v", err)
		}
		return 0, 0
	}

	now := time.Now()
	records := make(map[string][]dnsRouteRecord)
	for _, row := range rows {
		host := normalizeDomain(strField(row, "name"))
		ttl, validTTL := parseROSDuration(strField(row, "ttl"))
		if !strings.Contains(host, ".") || !validTTL || ttl <= 0 {
			continue
		}
		data := strings.TrimSpace(strField(row, "data"))
		record := dnsRouteRecord{expiresAt: now.Add(ttl)}
		switch strings.ToUpper(strings.TrimSpace(strField(row, "type"))) {
		case "A", "AAAA":
			record.address, _ = netip.ParseAddr(data)
		case "CNAME":
			record.alias = normalizeDomain(data)
		}
		if record.address.IsValid() || record.alias != "" {
			records[host] = append(records[host], record)
		}
	}

	exclude := rosExcludedHostAddrs(conn, mgr)
	for _, domain := range keysSorted(records) {
		var addresses []DNSAddress
		for _, rrType := range []uint16{1, 28} {
			resolved, _, _ := dnsAddressChain(records, domain, rrType)
			addresses = append(addresses, resolved...)
		}
		if len(addresses) == 0 {
			continue
		}
		pol.recordRecentDNSObservations(domain, addresses)
		action, rule, target := pol.MatchDomainTarget(domain)
		if action != ActionProxy || rule == "default" {
			continue
		}
		_ = pol.recordDNSRoutes(ctx, domain, action, rule, target, addresses)
		_, filtered := pol.routerOSDNSObservations(domain, addresses, now, exclude...)
		if len(filtered) > 0 {
			_ = c.ensureDNSObservations(ctx, domain, rule, filtered, false)
			pushedIPs += len(filtered)
		}
		if disc != nil {
			disc.RecordLiveDiscovery(domain)
		}
		matchedHosts++
	}

	return matchedHosts, pushedIPs
}

func (c *ROSClient) syncBackfillAndSeedDomains(ctx context.Context, mgr *TunnelManager, forceExternal bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	mode := c.rosMode
	pol := c.policy
	if mgr == nil {
		mgr = c.mgr
	}
	dnsFwd := c.dns
	resolveFn := c.resolveSeedFn
	disc := c.discoverer
	dynStore := c.dynStore
	c.mu.Unlock()

	if pol == nil || (mode != ROSModeAddressList && mode != ROSModeBGP) {
		return
	}
	var resolveDNS func(context.Context, string) []DNSAddress
	if resolveFn != nil {
		resolveDNS = func(ctx context.Context, domain string) []DNSAddress {
			return legacyDNSObservations(resolveFn(ctx, domain))
		}
	} else if dnsFwd != nil {
		resolveDNS = dnsFwd.resolveSeedDNS
	}

	conn := c.connSnapshot()
	exclude := rosExcludedHostAddrs(conn, mgr)

	// 1. Instantly backfill any matching domains recently seen on the container DNS resolver
	//    (including domains previously routed under DIRECT / default before rule edits).
	backfilled := pol.ReevaluateRecentDNSForRouterOS(12*time.Hour, exclude...)
	alreadySeen := make(map[string]struct{}, len(backfilled))
	extraSeedHosts := make([]string, 0, len(backfilled)+64)
	if dynStore != nil {
		extraSeedHosts = append(extraSeedHosts, dynStore.consumeStaleSeedDomains()...)
	}
	backfilledIPs := 0
	var bgpTouched bool
	dynLifetime := c.dynamicLifetime
	if dynLifetime <= 0 {
		dynLifetime = dynamicRouteLifetime("")
	}
	for _, bf := range backfilled {
		alreadySeen[bf.Domain] = struct{}{}
		if !strings.HasPrefix(bf.Rule, "geosite:") {
			extraSeedHosts = append(extraSeedHosts, bf.Domain)
		}
		if dynStore != nil && len(bf.Addresses) > 0 {
			_, chg := dynStore.queueDNSRoutes(bf.Addresses, bf.Domain, bf.Rule)
			if dynStore.touchActiveRoutes(bf.Addresses, bf.Domain, bf.Rule, time.Now().Add(dynLifetime)) {
				chg = true
			}
			if chg {
				bgpTouched = true
			}
		}
		backfilledIPs += len(bf.Addresses)
	}
	if len(backfilled) > 0 {
		bCtx, bCancel := context.WithTimeout(ctx, 3*time.Second)
		_ = pol.recordDNSRoutesBatch(bCtx, backfilled)
		bCancel()
	}

	// 2. Harvest any matching A / CNAME entries currently cached in RouterOS /ip/dns/cache.
	cacheHosts, cacheIPs := c.harvestROSDNSCache(ctx, conn, mgr)

	if dynStore != nil {
		for _, ent := range dynStore.Snapshot() {
			for _, dom := range mergeDynDomains(ent.Domains, ent.Domain) {
				alreadySeen[dom] = struct{}{}
				if !strings.HasPrefix(ent.Rule, "geosite:") {
					extraSeedHosts = append(extraSeedHosts, dom)
				}
			}
		}
	}

	// 3. Discover explicit wildcard/domain/keyword/regexp subdomains (GeoSite + CT + DNS probes)
	//    and combine with representative GeoSite seeds so RouterOS gets rich immediate coverage.
	seededDomains := 0
	seededIPs := 0
	var ruleSources map[string][]string
	var verifiedCounts map[string]int

	var explicitTodo []string
	if disc != nil {
		dCtx, dCancel := context.WithTimeout(ctx, 12*time.Second)
		explicitTodo, ruleSources, verifiedCounts = disc.DiscoverExplicitSeedCandidates(dCtx, forceExternal, extraSeedHosts)
		dCancel()
	} else {
		// Lightweight fallback when DomainDiscoverer is not attached: seed explicit domain/wildcard rules directly
		for _, r := range pol.RulesSnapshot() {
			if r.Action != ActionProxy {
				continue
			}
			switch r.Kind {
			case RuleFull, RuleDomain:
				explicitTodo = append(explicitTodo, r.Value)
			case RuleWildcard:
				if _, _, _, _, root, ok := compileWildcardRule(r.Value); ok && root != "" {
					explicitTodo = append(explicitTodo, root)
				}
			}
		}
	}

	geoTodo := pol.RouterOSSeedDomains(160, alreadySeen)

	todoSeen := make(map[string]struct{}, len(explicitTodo)+len(geoTodo))
	unseededTodo := make([]string, 0, len(explicitTodo)+len(geoTodo))
	refreshTodo := make([]string, 0, len(alreadySeen))
	nowNeg := time.Now()
	c.mu.Lock()
	if c.seedNegativeAt == nil {
		c.seedNegativeAt = make(map[string]time.Time)
	} else {
		for k, exp := range c.seedNegativeAt {
			if !nowNeg.Before(exp) {
				delete(c.seedNegativeAt, k)
			}
		}
	}
	skipNeg := !forceExternal
	isNegLocked := func(dom string) bool {
		if !skipNeg {
			return false
		}
		exp, ok := c.seedNegativeAt[dom]
		return ok && nowNeg.Before(exp)
	}
	appendTodo := func(d string) {
		nd := normalizeDomain(d)
		if nd == "" {
			return
		}
		if _, dup := todoSeen[nd]; dup {
			return
		}
		todoSeen[nd] = struct{}{}
		if isNegLocked(nd) {
			return
		}
		if _, known := alreadySeen[nd]; known {
			refreshTodo = append(refreshTodo, nd)
			return
		}
		unseededTodo = append(unseededTodo, nd)
	}
	for _, d := range explicitTodo {
		appendTodo(d)
	}
	for _, d := range geoTodo {
		appendTodo(d)
	}
	c.mu.Unlock()

	todo := make([]string, 0, len(unseededTodo)+len(refreshTodo))
	todo = append(todo, unseededTodo...)
	todo = append(todo, refreshTodo...)

	unseededLeft := false
	if resolveDNS != nil && len(todo) > 0 {
		type seedRes struct {
			domain    string
			addresses []DNSAddress
			timedOut  bool
		}
		ch := make(chan seedRes, len(todo))
		sem := make(chan struct{}, 16)
		var wg sync.WaitGroup
		dispatchedUnseeded := 0
		for _, dom := range todo {
			if ctx.Err() != nil {
				break
			}
			if _, known := alreadySeen[dom]; !known {
				dispatchedUnseeded++
			}
			wg.Add(1)
			go func(d string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					ch <- seedRes{domain: d, timedOut: true}
					return
				}
				rCtx, rCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				addresses := resolveDNS(rCtx, d)
				timedOut := len(addresses) == 0 && rCtx.Err() != nil
				rCancel()
				ch <- seedRes{domain: d, addresses: addresses, timedOut: timedOut}
			}(dom)
		}
		wg.Wait()
		close(ch)
		if res := ctx.Err(); res != nil || dispatchedUnseeded < len(unseededTodo) {
			unseededLeft = true
		}

		var seedBatch []BackfillDomainIPs
		now := time.Now()
		negUpdates := make(map[string]time.Time)
		for res := range ch {
			if len(res.addresses) == 0 {
				if res.timedOut {
					if ctx.Err() == nil {
						// Transient single-host lookup timeout: retry sooner on next periodic window.
						negUpdates[res.domain] = now.Add(2 * time.Minute)
					} else if _, known := alreadySeen[res.domain]; !known {
						unseededLeft = true
					}
				} else {
					negUpdates[res.domain] = now.Add(15 * time.Minute)
				}
				continue
			}
			delete(negUpdates, res.domain)
			pol.recordRecentDNSObservations(res.domain, res.addresses)
			action, rule, _ := pol.MatchDomainTarget(res.domain)
			if action != ActionProxy || rule == "default" {
				continue
			}
			_, filtered := pol.routerOSDNSObservations(res.domain, res.addresses, now, exclude...)
			if len(filtered) > 0 {
				seedBatch = append(seedBatch, BackfillDomainIPs{Domain: res.domain, Rule: rule, Addresses: filtered})
			}
			if dynStore != nil && len(filtered) > 0 {
				_, chg := dynStore.queueDNSRoutes(filtered, res.domain, rule)
				if dynStore.touchActiveRoutes(filtered, res.domain, rule, now.Add(dynLifetime)) {
					chg = true
				}
				if chg {
					bgpTouched = true
				}
			}
			if disc != nil {
				disc.RecordLiveDiscovery(res.domain)
			}
			seededDomains++
			seededIPs += len(filtered)
		}
		c.mu.Lock()
		if c.seedNegativeAt == nil || len(c.seedNegativeAt) > 8192 {
			c.seedNegativeAt = make(map[string]time.Time)
		}
		for dom, exp := range negUpdates {
			c.seedNegativeAt[dom] = exp
		}
		for _, res := range seedBatch {
			delete(c.seedNegativeAt, res.Domain)
		}
		c.mu.Unlock()
		if len(seedBatch) > 0 {
			// Use a short detached commit deadline so already-resolved domains are never
			// discarded even if the upstream DNS scan hit the end of its budget.
			cCtx, cCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = pol.recordDNSRoutesBatch(cCtx, seedBatch)
			cCancel()
		}
	}
	c.mu.Lock()
	c.seedPending = unseededLeft
	if disc != nil {
		c.lastSeedDiscRev = disc.Revision()
	}
	c.mu.Unlock()
	if bgpTouched && mode == ROSModeBGP {
		c.refreshBGPDesiredPrefixes()
	}

	if disc != nil {
		disc.UpdateStats(pol, dynStore, ruleSources, verifiedCounts)
	}

	if c.logger != nil && (backfilledIPs > 0 || seededIPs > 0 || cacheIPs > 0) {
		c.logger.Logf("ROS dynamic backfill/seed: %d/%d cached (%d IPs), %d ros-cache (%d IPs), %d seeded (%d IPs)",
			len(backfilled), len(alreadySeen), backfilledIPs, cacheHosts, cacheIPs, seededDomains, seededIPs)
	}
}
