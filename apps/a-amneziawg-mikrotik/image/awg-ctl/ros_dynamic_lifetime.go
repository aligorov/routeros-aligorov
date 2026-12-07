package main

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

const dynamicRouteQueueLifetime = time.Hour

func dynamicRouteLifetime(raw string) time.Duration {
	if ttl, ok := parseROSDynamicRouteLifetime(raw); ok {
		return ttl
	}
	return 30 * time.Minute
}

func (c *ROSClient) SetDynamicRouteLifetime(raw string) {
	c.mu.Lock()
	c.dynamicLifetime = dynamicRouteLifetime(raw)
	c.mu.Unlock()
}

func mergeDynDomains(existing []string, add ...string) []string {
	const maxDynDomainsPerIP = 24
	seen := make(map[string]struct{}, len(existing)+len(add))
	out := make([]string, 0, len(existing)+len(add))
	for _, list := range [][]string{existing, add} {
		for _, raw := range list {
			h := normalizeDomain(raw)
			if h == "" {
				continue
			}
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
			if len(out) >= maxDynDomainsPerIP {
				return out
			}
		}
	}
	return out
}

func dynDomainsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (e DynEntry) same(other DynEntry) bool {
	return e.Domain == other.Domain &&
		e.Rule == other.Rule &&
		e.ExpiresAt.Equal(other.ExpiresAt) &&
		e.UpdatedAt.Equal(other.UpdatedAt) &&
		e.DNSExpiresAt.Equal(other.DNSExpiresAt) &&
		e.MissCount == other.MissCount &&
		dynDomainsEqual(e.Domains, other.Domains)
}

func cloneDynEntry(e DynEntry) DynEntry {
	if len(e.Domains) > 0 {
		e.Domains = append([]string(nil), e.Domains...)
	}
	return e
}

func (s *DynIPStore) queueDNSRoutes(observations []DNSAddress, domain, rule string) (map[netip.Addr]DynEntry, bool) {
	now := time.Now()
	domain = normalizeDomain(domain)
	selected := make(map[netip.Addr]DynEntry)
	changed := false
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range observations {
		if !isSyncableIPv4Addr(item.Addr) || !item.ExpiresAt.After(now) {
			continue
		}
		key := item.Addr.String()
		entry, exists := s.entries[key]
		switch {
		case !exists || !entry.ExpiresAt.After(now):
			if !exists && len(s.entries) >= maxDynStoreEntries {
				s.evictOldestLocked()
			}
			delete(s.appliedUntil, key)
			entry = DynEntry{
				Domain: domain, Domains: mergeDynDomains(nil, domain), Rule: rule, UpdatedAt: now,
				ExpiresAt: now.Add(dynamicRouteQueueLifetime), DNSExpiresAt: item.ExpiresAt,
			}
			changed = true
		case entry.Rule != rule:
			entry.Domain, entry.Rule, entry.UpdatedAt = domain, rule, now
			entry.Domains = mergeDynDomains(nil, domain)
			entry.MissCount = 0
			if !entry.DNSExpiresAt.IsZero() {
				entry.DNSExpiresAt = item.ExpiresAt
			}
			delete(s.appliedUntil, key)
			changed = true
		default:
			if entry.Domain == "" {
				entry.Domain = domain
				changed = true
			}
			merged := mergeDynDomains(entry.Domains, entry.Domain, domain)
			if !dynDomainsEqual(entry.Domains, merged) {
				entry.Domains = merged
				changed = true
			}
			if !entry.DNSExpiresAt.IsZero() && (!entry.DNSExpiresAt.After(now) || item.ExpiresAt.After(entry.DNSExpiresAt.Add(time.Second))) {
				entry.DNSExpiresAt = item.ExpiresAt
				changed = true
			}
		}
		s.entries[key] = entry
		selected[item.Addr] = cloneDynEntry(entry)
	}
	if changed {
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
	return selected, changed
}

// touchActiveRoutes refreshes active confirmed leases when live DNS or seeding
// re-confirms an already-installed IP under its active rule.
func (s *DynIPStore) touchActiveRoutes(observations []DNSAddress, domain, rule string, newExpiry time.Time) bool {
	if s == nil || len(observations) == 0 || newExpiry.IsZero() {
		return false
	}
	now := time.Now()
	domain = normalizeDomain(domain)
	if !newExpiry.After(now) {
		return false
	}
	changed := false
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, item := range observations {
		if !isSyncableIPv4Addr(item.Addr) {
			continue
		}
		key := item.Addr.String()
		entry, exists := s.entries[key]
		if !exists || !entry.DNSExpiresAt.IsZero() || entry.Rule != rule || !entry.ExpiresAt.After(now) {
			continue
		}
		merged := mergeDynDomains(entry.Domains, entry.Domain, domain)
		if !dynDomainsEqual(entry.Domains, merged) {
			entry.Domains = merged
			changed = true
		}
		if entry.MissCount != 0 {
			entry.MissCount = 0
			changed = true
		}
		if newExpiry.After(entry.ExpiresAt.Add(time.Minute)) {
			entry.ExpiresAt = newExpiry
			changed = true
		}
		s.entries[key] = entry
	}
	if changed {
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
	return changed
}

func (s *DynIPStore) renewActiveRoute(addr netip.Addr, newExpiry time.Time) (DynEntry, bool) {
	if s == nil || !addr.IsValid() || !newExpiry.After(time.Now()) {
		return DynEntry{}, false
	}
	key := addr.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !entry.DNSExpiresAt.IsZero() {
		return DynEntry{}, false
	}
	changed := false
	if newExpiry.After(entry.ExpiresAt) {
		entry.ExpiresAt = newExpiry
		changed = true
	}
	if entry.MissCount != 0 {
		entry.MissCount = 0
		changed = true
	}
	if changed {
		s.entries[key] = entry
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
	return cloneDynEntry(entry), changed
}

func (s *DynIPStore) extendGraceRoute(addr netip.Addr, graceExpiry time.Time) (DynEntry, bool) {
	if s == nil || !addr.IsValid() || !graceExpiry.After(time.Now()) {
		return DynEntry{}, false
	}
	key := addr.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !entry.DNSExpiresAt.IsZero() {
		return DynEntry{}, false
	}
	if graceExpiry.After(entry.ExpiresAt) {
		entry.ExpiresAt = graceExpiry
		s.entries[key] = entry
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
		return cloneDynEntry(entry), true
	}
	return DynEntry{}, false
}

// recordDNSMiss increments the miss counter when DNS returned valid alternate IPs without addr;
// returns true if addr was retired cleanly after maxMisses consecutive misses.
func (s *DynIPStore) recordDNSMiss(addr netip.Addr, graceExpiry time.Time, maxMisses int) (retired bool) {
	if s == nil || !addr.IsValid() {
		return false
	}
	if maxMisses <= 0 {
		maxMisses = 2
	}
	key := addr.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok || !entry.DNSExpiresAt.IsZero() {
		return false
	}
	entry.MissCount++
	if entry.MissCount >= maxMisses {
		delete(s.entries, key)
		delete(s.appliedUntil, key)
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
		return true
	}
	if graceExpiry.After(entry.ExpiresAt) {
		entry.ExpiresAt = graceExpiry
	}
	s.entries[key] = entry
	s.scheduleSaveLocked()
	s.scheduleExpiryLocked()
	return false
}

// activate records the first successful publication of a pending DNS route.
func (s *DynIPStore) activate(addr netip.Addr, generation, expiresAt time.Time) (DynEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := addr.String()
	entry, ok := s.entries[key]
	if !ok || entry.DNSExpiresAt.IsZero() || !entry.UpdatedAt.Equal(generation) || !expiresAt.After(time.Now()) {
		return DynEntry{}, false
	}
	entry.DNSExpiresAt = time.Time{}
	entry.ExpiresAt = expiresAt
	s.entries[key] = entry
	if s.appliedUntil == nil {
		s.appliedUntil = make(map[string]time.Time)
	}
	s.appliedUntil[key] = expiresAt
	s.scheduleSaveLocked()
	s.scheduleExpiryLocked()
	return entry, true
}

func (s *DynIPStore) needsPublish(addr netip.Addr, entry DynEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := addr.String()
	current, ok := s.entries[key]
	if !ok || !current.same(entry) || !entry.ExpiresAt.After(time.Now()) {
		return false
	}
	return !entry.DNSExpiresAt.IsZero() || time.Until(s.appliedUntil[key]) < time.Until(entry.ExpiresAt)/2
}

func (s *DynIPStore) discardPending(addr netip.Addr, candidate DynEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := addr.String()
	if entry, ok := s.entries[key]; ok && entry.same(candidate) {
		delete(s.entries, key)
		delete(s.appliedUntil, key)
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
}

// recheckPendingDNS verifies expired observations before a new publication.
func (c *ROSClient) recheckPendingDNS(ctx context.Context, candidates map[netip.Addr]DynEntry) {
	c.mu.Lock()
	store, policy, resolver, dns, mgr := c.dynStore, c.policy, c.resolveSeedFn, c.dns, c.mgr
	c.mu.Unlock()
	if store == nil || policy == nil || (resolver == nil && dns == nil) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	hosts := make(map[string]struct{})
	conn := c.connSnapshot()
	exclude := rosExcludedHostAddrs(conn, mgr)
	for _, entry := range candidates {
		if entry.DNSExpiresAt.IsZero() || entry.DNSExpiresAt.After(time.Now()) || ctx.Err() != nil {
			continue
		}
		if _, checked := hosts[entry.Domain]; checked {
			continue
		}
		if len(hosts) >= rosAddrListRSCLimit {
			break
		}
		hosts[entry.Domain] = struct{}{}
		qCtx, qCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		var addresses []DNSAddress
		if resolver != nil {
			addresses = legacyDNSObservations(resolver(qCtx, entry.Domain))
		} else {
			addresses = dns.resolveSeedDNS(qCtx, entry.Domain)
		}
		qCancel()
		now := time.Now()
		if len(addresses) > 0 {
			present := make(map[netip.Addr]struct{}, len(addresses))
			for _, answer := range addresses {
				if answer.Addr.Is4() && answer.ExpiresAt.After(now) {
					present[answer.Addr] = struct{}{}
				}
			}
			// An IPv4 result proves the former address has disappeared. A resolver
			// failure or an IPv6-only result cannot provide that confirmation.
			if len(present) > 0 {
				for addr, candidate := range candidates {
					if candidate.Domain != entry.Domain || candidate.DNSExpiresAt.IsZero() || candidate.DNSExpiresAt.After(now) {
						continue
					}
					if _, found := present[addr]; !found {
						store.discardPending(addr, candidate)
					}
				}
			}
		}
		rule, eligible := policy.routerOSDNSObservations(entry.Domain, addresses, now, exclude...)
		store.queueDNSRoutes(eligible, entry.Domain, rule)
	}
}

func (c *ROSClient) recheckPendingBGP(ctx context.Context) {
	if c.dynStore != nil {
		c.recheckPendingDNS(ctx, c.dynStore.Snapshot())
	}
}

func (c *ROSClient) restoreAddressListPolicy() {
	c.mu.Lock()
	mode, store, policy, mgr := c.rosMode, c.dynStore, c.policy, c.mgr
	c.mu.Unlock()
	if mode != ROSModeAddressList || store == nil || policy == nil {
		return
	}
	exclude := rosExcludedHostAddrs(c.connSnapshot(), mgr)
	store.Revalidate(func(domain string, addr netip.Addr) (bool, string) {
		return policy.RevalidateDynamicHostIP(domain, addr, exclude...)
	})
	active := store.Snapshot()
	for addr, entry := range active {
		if !entry.DNSExpiresAt.IsZero() {
			delete(active, addr)
		}
	}
	c.applyConfirmedDynamicRoutes(context.Background(), active)
}

func (c *ROSClient) primeDynamicRoutes(ctx context.Context, entries map[netip.Addr]DynEntry, lifetime time.Duration) error {
	c.mu.Lock()
	policy := c.policy
	c.mu.Unlock()
	if policy == nil || len(entries) == 0 {
		return nil
	}
	if lifetime <= 0 {
		lifetime = dynamicRouteLifetime("")
	}
	return policy.installRouterOSDNSRoutes(ctx, entries, lifetime)
}

func (c *ROSClient) bgpDynamicLeases(store *DynIPStore) map[netip.Addr]DynEntry {
	leases := store.Snapshot()
	now := time.Now()
	for addr, entry := range leases {
		if !entry.DNSExpiresAt.IsZero() && !entry.DNSExpiresAt.After(now) {
			delete(leases, addr)
		}
	}
	c.mu.Lock()
	lifetime := c.dynamicLifetime
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), livePushTimeout)
	defer cancel()
	if err := c.primeDynamicRoutes(ctx, leases, lifetime); err != nil {
		if c.logger != nil {
			c.logger.Logf("WARN BGP DNS policy not ready: %v", err)
		}
		return nil
	}
	return leases
}

func (c *ROSClient) confirmBGPAnnouncements(prefixes []netip.Prefix) {
	c.mu.Lock()
	mode, store, lifetime := c.rosMode, c.dynStore, c.dynamicLifetime
	c.mu.Unlock()
	if mode != ROSModeBGP || store == nil {
		return
	}
	now := time.Now()
	leases := store.Snapshot()
	activated := make(map[netip.Addr]DynEntry)
	for _, prefix := range prefixes {
		addr := prefix.Addr()
		entry, found := leases[addr]
		if !found || prefix.Bits() != 32 || !entry.DNSExpiresAt.After(now) {
			continue
		}
		if active, ok := store.activate(addr, entry.UpdatedAt, now.Add(lifetime)); ok {
			activated[addr] = active
		}
	}
	c.applyConfirmedDynamicRoutes(context.Background(), activated)
}

func (c *ROSClient) confirmDynamicRoute(ctx context.Context, addr netip.Addr, generation, expiresAt time.Time) {
	if entry, ok := c.dynStore.activate(addr, generation, expiresAt); ok {
		c.applyConfirmedDynamicRoutes(ctx, map[netip.Addr]DynEntry{addr: entry})
	}
}

func (c *ROSClient) applyConfirmedDynamicRoutes(ctx context.Context, entries map[netip.Addr]DynEntry) {
	if len(entries) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, livePushTimeout)
	defer cancel()
	if err := c.primeDynamicRoutes(ctx, entries, 0); err != nil && c.logger != nil {
		c.logger.Logf("WARN RouterOS DNS route installed, container policy update pending: %v", err)
	}
}

// prepareAddressListChanges checks and primes only the batch we can import in this window.
func (c *ROSClient) prepareAddressListChanges(ctx context.Context, changes []addressListRSCChange) []addressListRSCChange {
	changes = changes[:min(len(changes), rosAddrListRSCLimit)]
	if c.dynStore == nil {
		return filterStaticRSCChanges(changes)
	}
	candidates := make(map[netip.Addr]DynEntry)
	snapshot := c.dynStore.Snapshot()
	for _, change := range changes {
		if change.want.Pending {
			if addr, err := netip.ParseAddr(change.want.Key); err == nil {
				if entry, ok := snapshot[addr]; ok && entry.UpdatedAt.Equal(change.want.Generation) {
					candidates[addr] = entry
				}
			}
		}
	}
	c.recheckPendingDNS(ctx, candidates)
	entries := c.dynStore.Snapshot()
	var ready []addressListRSCChange
	prime := make(map[netip.Addr]DynEntry)
	now := time.Now()
	var lifetime time.Duration
	for _, change := range changes {
		if change.want.IsDyn {
			addr, _ := netip.ParseAddr(change.want.Key)
			if entry, ok := entries[addr]; ok && entry.UpdatedAt.Equal(change.want.Generation) {
				if !entry.DNSExpiresAt.IsZero() && !entry.DNSExpiresAt.After(now) {
					continue
				}
				change.want.DNSExpiresAt = entry.DNSExpiresAt
				prime[addr] = entry
				lifetime = change.want.LeaseDuration
			} else {
				continue
			}
		}
		ready = append(ready, change)
	}
	if err := c.primeDynamicRoutes(ctx, prime, lifetime); err != nil {
		if c.logger != nil {
			c.logger.Logf("WARN address-list DNS policy not ready: %v", err)
		}
		// Static routes do not depend on a DNS policy lease.
		return filterStaticRSCChanges(ready)
	}
	return ready
}

func filterStaticRSCChanges(changes []addressListRSCChange) []addressListRSCChange {
	kept := changes[:0]
	for _, change := range changes {
		if !change.want.IsDyn {
			kept = append(kept, change)
		}
	}
	return kept
}

// renewExpiringDynamicRoutes re-verifies active confirmed routes approaching expiry
// so routes for active PROXY rules never disappear on an idle timeout unless DNS
// genuinely removes the IP or the rule is modified/deleted.
func (c *ROSClient) renewExpiringDynamicRoutes(ctx context.Context, mgr *TunnelManager) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	store, policy, resolver, dns, lifetime := c.dynStore, c.policy, c.resolveSeedFn, c.dns, c.dynamicLifetime
	if mgr == nil {
		mgr = c.mgr
	}
	c.mu.Unlock()

	if store == nil || policy == nil {
		return false
	}
	if lifetime <= 0 {
		lifetime = dynamicRouteLifetime("")
	}

	now := time.Now()
	renewWindow := max(2*time.Minute, min(15*time.Minute, lifetime/2))
	probeCooldown := min(3*time.Minute, max(30*time.Second, lifetime/4))

	snap := store.Snapshot()
	if len(snap) == 0 {
		return false
	}
	conn := c.connSnapshot()
	exclude := rosExcludedHostAddrs(conn, mgr)

	type expItem struct {
		addr  netip.Addr
		entry DynEntry
		hosts []string
	}
	var expiring []expItem
	uniqueHosts := make([]string, 0, 64)
	hostSeen := make(map[string]struct{}, 64)
	if c.lastRenewProbe == nil {
		c.lastRenewProbe = make(map[string]time.Time)
	}
	canProbe := resolver != nil || (dns != nil && policy.activeTunnelIface() != "")

	for addr, entry := range snap {
		if !entry.DNSExpiresAt.IsZero() || entry.ExpiresAt.After(now.Add(renewWindow)) {
			continue
		}
		hosts := mergeDynDomains(nil, entry.Domain)
		hosts = mergeDynDomains(hosts, entry.Domains...)
		if len(hosts) > 5 {
			hosts = hosts[:5]
		}
		var validHosts []string
		for _, h := range hosts {
			if ok, _ := policy.RevalidateDynamicHostIP(h, addr, exclude...); ok {
				validHosts = append(validHosts, h)
			}
		}
		if len(validHosts) == 0 {
			continue
		}
		expiring = append(expiring, expItem{addr: addr, entry: entry, hosts: validHosts})
		if canProbe {
			for _, h := range validHosts {
				if last, ok := c.lastRenewProbe[h]; ok && now.Sub(last) < probeCooldown {
					continue
				}
				if _, dup := hostSeen[h]; !dup && len(uniqueHosts) < 128 {
					hostSeen[h] = struct{}{}
					uniqueHosts = append(uniqueHosts, h)
				}
			}
		}
	}
	if len(expiring) == 0 {
		return false
	}

	resolved := make(map[string][]DNSAddress, len(uniqueHosts))
	if canProbe && len(uniqueHosts) > 0 {
		pCtx, pCancel := context.WithTimeout(ctx, 8*time.Second)
		type res struct {
			host  string
			addrs []DNSAddress
		}
		ch := make(chan res, len(uniqueHosts))
		sem := make(chan struct{}, 16)
		var wg sync.WaitGroup
		for _, h := range uniqueHosts {
			c.lastRenewProbe[h] = now
			if pCtx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(dom string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-pCtx.Done():
					return
				}
				qCtx, qCancel := context.WithTimeout(pCtx, 2*time.Second)
				var addresses []DNSAddress
				if resolver != nil {
					addresses = legacyDNSObservations(resolver(qCtx, dom))
				} else {
					addresses = dns.resolveSeedDNS(qCtx, dom)
				}
				qCancel()
				ch <- res{host: dom, addrs: addresses}
			}(h)
		}
		wg.Wait()
		close(ch)
		pCancel()
		for r := range ch {
			resolved[r.host] = r.addrs
		}
	}

	var changed bool
	var newBatch []BackfillDomainIPs
	renewedLeases := make(map[netip.Addr]DynEntry)
	newExpiry := now.Add(lifetime)
	graceExpiry := now.Add(min(15*time.Minute, max(5*time.Minute, lifetime/2)))
	missGraceExpiry := now.Add(min(5*time.Minute, max(2*time.Minute, lifetime/3)))

	for dom, addrs := range resolved {
		if len(addrs) == 0 {
			continue
		}
		policy.recordRecentDNSObservations(dom, addrs)
		rule, eligible := policy.routerOSDNSObservations(dom, addrs, now, exclude...)
		if len(eligible) == 0 {
			continue
		}
		_, chg := store.queueDNSRoutes(eligible, dom, rule)
		if store.touchActiveRoutes(eligible, dom, rule, newExpiry) {
			chg = true
		}
		if chg {
			changed = true
		}
		newBatch = append(newBatch, BackfillDomainIPs{Domain: dom, Rule: rule, Addresses: eligible})
	}

	for _, item := range expiring {
		probedAny := false
		hadNonEmpty := false
		foundAddr := false
		for _, h := range item.hosts {
			addrs, ok := resolved[h]
			if !ok {
				continue
			}
			probedAny = true
			if len(addrs) > 0 {
				hadNonEmpty = true
				for _, ans := range addrs {
					if ans.Addr == item.addr {
						foundAddr = true
						break
					}
				}
			}
		}
		if !probedAny {
			// When tunnels are temporarily down or batch-limited near expiry, keep valid routes alive
			// with grace instead of letting them vanish before the next DNS check completes.
			if !canProbe || !item.entry.ExpiresAt.After(now.Add(max(2*time.Minute, lifetime/6))) {
				if graced, chg := store.extendGraceRoute(item.addr, graceExpiry); chg {
					changed = true
					renewedLeases[item.addr] = graced
				}
			}
			continue
		}
		switch {
		case foundAddr:
			if renewed, chg := store.renewActiveRoute(item.addr, newExpiry); chg {
				changed = true
				renewedLeases[item.addr] = renewed
			}
		case hadNonEmpty:
			if store.recordDNSMiss(item.addr, missGraceExpiry, 2) {
				changed = true
			}
		default:
			if graced, chg := store.extendGraceRoute(item.addr, graceExpiry); chg {
				changed = true
				renewedLeases[item.addr] = graced
			}
		}
	}

	if len(newBatch) > 0 {
		bCtx, bCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = policy.recordDNSRoutesBatch(bCtx, newBatch)
		bCancel()
	}
	if len(renewedLeases) > 0 {
		_ = c.primeDynamicRoutes(ctx, renewedLeases, lifetime)
	}
	return changed
}
