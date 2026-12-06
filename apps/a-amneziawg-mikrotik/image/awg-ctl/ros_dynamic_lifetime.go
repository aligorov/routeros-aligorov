package main

import (
	"context"
	"net/netip"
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

func (s *DynIPStore) queueDNSRoutes(observations []DNSAddress, domain, rule string) (map[netip.Addr]DynEntry, bool) {
	now := time.Now()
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
				Domain: domain, Rule: rule, UpdatedAt: now,
				ExpiresAt: now.Add(dynamicRouteQueueLifetime), DNSExpiresAt: item.ExpiresAt,
			}
			changed = true
		case entry.Domain != domain || entry.Rule != rule:
			entry.Domain, entry.Rule, entry.UpdatedAt = domain, rule, now
			if !entry.DNSExpiresAt.IsZero() {
				entry.DNSExpiresAt = item.ExpiresAt
			}
			delete(s.appliedUntil, key)
			changed = true
		case !entry.DNSExpiresAt.IsZero() && (!entry.DNSExpiresAt.After(now) || item.ExpiresAt.After(entry.DNSExpiresAt.Add(time.Second))):
			entry.DNSExpiresAt = item.ExpiresAt
			changed = true
		}
		s.entries[key] = entry
		selected[item.Addr] = entry
	}
	if changed {
		s.scheduleSaveLocked()
		s.scheduleExpiryLocked()
	}
	return selected, changed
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
	if !ok || current != entry || !entry.ExpiresAt.After(time.Now()) {
		return false
	}
	return !entry.DNSExpiresAt.IsZero() || time.Until(s.appliedUntil[key]) < time.Until(entry.ExpiresAt)/2
}

func (s *DynIPStore) discardPending(addr netip.Addr, candidate DynEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := addr.String()
	if entry, ok := s.entries[key]; ok && entry == candidate {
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
