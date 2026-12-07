package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingDNSRouteGetsFullLifetimeAfterRSCWait(t *testing.T) {
	const domain = "cdn.example.test"
	const rule = "full:" + domain
	addr := netip.MustParseAddr("192.0.2.10")
	lifetime := 30 * time.Minute
	storePath := filepath.Join(t.TempDir(), "ros-dynamic.json")
	store := NewDynIPStore(storePath, nil)
	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, NewRingLogger(20))
	if _, err := policy.SaveRules("PROXY," + rule); err != nil {
		t.Fatal(err)
	}
	client := &ROSClient{
		rosMode: ROSModeAddressList, dynamicLifetime: lifetime, policy: policy, dynStore: store,
		resolveSeedFn: func(_ context.Context, _ string) []netip.Addr { return []netip.Addr{addr} },
	}
	firstAnswer := DNSAddress{Addr: addr, ExpiresAt: time.Now().Add(30 * time.Second)}
	initial, _ := store.queueDNSRoutes([]DNSAddress{firstAnswer}, domain, rule)
	// Simulate reaching the scheduled import window after the original answer expired.
	store.mu.Lock()
	pending := store.entries[addr.String()]
	pending.DNSExpiresAt = pending.DNSExpiresAt.Add(-5 * time.Minute)
	store.entries[addr.String()] = pending
	store.mu.Unlock()

	plan := client.buildDesiredAddressList(rosConnConfig{mode: ROSModeAddressList, dynamicLifetime: lifetime}, nil)
	want := plan.desired[addr.String()]
	if !want.Pending || !want.Generation.Equal(initial[addr].UpdatedAt) || want.lifetimeForWrite(time.Now()) != 0 {
		t.Fatalf("expired DNS answer did not remain in the pending queue: %+v", want)
	}
	changes := client.prepareAddressListChanges(context.Background(), []addressListRSCChange{{want: want}})
	if len(changes) != 1 || changes[0].want.lifetimeForWrite(time.Now()) != lifetime {
		t.Fatalf("reconfirmed pending address did not get the entire lifetime: %+v", changes)
	}
	if got := policy.TestQuery(addr.String()); got.Action != ActionProxy || got.MatchedBy != rule+" (dns:"+domain+")" {
		t.Fatalf("container policy was not installed before publication: %+v", got)
	}
	expiry := time.Now().Add(lifetime)
	client.confirmDynamicRoute(context.Background(), addr, want.Generation, expiry)
	client.confirmDynamicRoute(context.Background(), addr, want.Generation, expiry.Add(4*time.Minute))
	store.Close()

	restored := NewDynIPStore(storePath, nil)
	defer restored.Close()
	entry := restored.Snapshot()[addr]
	if !entry.ExpiresAt.Equal(expiry) || !entry.DNSExpiresAt.IsZero() {
		t.Fatalf("confirmed route lifetime did not survive repeated confirmation and restore: %+v", entry)
	}
	if err := policy.recordDNSRoutes(context.Background(), domain, ActionProxy, rule, "", []DNSAddress{firstAnswer}); err != nil {
		t.Fatal(err)
	}
	policy.mu.Lock()
	local := policy.learned[addr]
	policy.mu.Unlock()
	if !local.ExpiresAt.Equal(expiry) {
		t.Fatalf("a short DNS response shortened the active container lease: %+v", local)
	}
}

func TestBGPFirstWriteStartsDNSRouteLifetime(t *testing.T) {
	store := NewDynIPStore("", nil)
	defer store.Close()
	const duration = 45 * time.Minute
	client := &ROSClient{rosMode: ROSModeBGP, dynStore: store, dynamicLifetime: duration}
	addr := netip.MustParseAddr("192.0.2.20")
	prefix := netip.PrefixFrom(addr, 32)
	obs := DNSAddress{Addr: addr, ExpiresAt: time.Now().Add(30 * time.Second)}
	store.queueDNSRoutes([]DNSAddress{obs}, "cdn.example.test", "full:cdn.example.test")
	before := time.Now()
	client.confirmBGPAnnouncements([]netip.Prefix{prefix})
	entry := store.Snapshot()[addr]
	if !entry.DNSExpiresAt.IsZero() || entry.ExpiresAt.Before(before.Add(duration)) || entry.ExpiresAt.After(time.Now().Add(duration)) {
		t.Fatalf("BGP announcement did not start a separate active lease: %+v", entry)
	}
	client.confirmBGPAnnouncements([]netip.Prefix{prefix})
	if replay := store.Snapshot()[addr]; !replay.ExpiresAt.Equal(entry.ExpiresAt) {
		t.Fatalf("BGP reannouncement extended the active lease: %+v", replay)
	}
}

func TestActiveRoutesNeverDropOnIdleOrTransientDNSFailureAndOnlyPruneOnChangeOrDelete(t *testing.T) {
	store := NewDynIPStore("", nil)
	defer store.Close()
	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, NewRingLogger(20))
	if _, err := policy.SaveRules("PROXY,*.pionex.com\n"); err != nil {
		t.Fatal(err)
	}

	const lifetime = 30 * time.Minute
	now := time.Now()
	nearExpiry := now.Add(2 * time.Minute)
	keepIP := netip.MustParseAddr("104.18.2.190")
	tempFailIP := netip.MustParseAddr("198.51.100.77")
	oldIP := netip.MustParseAddr("198.51.100.55")
	newIP := netip.MustParseAddr("198.51.100.88")

	store.mu.Lock()
	store.entries[keepIP.String()] = DynEntry{
		Domain: "api.pionex.com", Domains: []string{"api.pionex.com", "ws.pionex.com"},
		Rule: "wildcard:*.pionex.com", UpdatedAt: now.Add(-28 * time.Minute), ExpiresAt: nearExpiry,
	}
	store.entries[tempFailIP.String()] = DynEntry{
		Domain: "tempfail.pionex.com", Domains: []string{"tempfail.pionex.com"},
		Rule: "wildcard:*.pionex.com", UpdatedAt: now.Add(-28 * time.Minute), ExpiresAt: nearExpiry,
	}
	store.entries[oldIP.String()] = DynEntry{
		Domain: "old.pionex.com", Domains: []string{"old.pionex.com"},
		Rule: "wildcard:*.pionex.com", UpdatedAt: now.Add(-28 * time.Minute), ExpiresAt: nearExpiry,
	}
	store.mu.Unlock()

	var failDNS = true
	client := &ROSClient{
		rosMode:         ROSModeBGP,
		dynStore:        store,
		policy:          policy,
		dynamicLifetime: lifetime,
		resolveSeedFn: func(_ context.Context, domain string) []netip.Addr {
			switch domain {
			case "api.pionex.com", "ws.pionex.com":
				return []netip.Addr{keepIP}
			case "tempfail.pionex.com":
				if failDNS {
					return nil
				}
				return []netip.Addr{tempFailIP}
			case "old.pionex.com":
				return []netip.Addr{newIP}
			default:
				return nil
			}
		},
	}

	if !client.renewExpiringDynamicRoutes(context.Background(), nil) {
		t.Fatal("expected expiring active routes to be processed")
	}

	snap := store.Snapshot()
	// 1. Valid IP seamlessly extended without dropping
	if got := snap[keepIP]; !got.ExpiresAt.After(nearExpiry.Add(20 * time.Minute)) || got.MissCount != 0 {
		t.Fatalf("valid active route was not extended cleanly: %+v", got)
	}
	// 2. Transient DNS failure got grace instead of dropping
	if got, ok := snap[tempFailIP]; !ok || !got.ExpiresAt.After(nearExpiry.Add(3*time.Minute)) || got.MissCount != 0 {
		t.Fatalf("transient DNS failure dropped or harmed valid route: ok=%v entry=%+v", ok, got)
	}
	// 3. New IP added immediately; old IP preserved on 1st miss (anti-flap)
	if _, ok := snap[newIP]; !ok {
		t.Fatal("new IP from DNS change was not queued immediately")
	}
	if got, ok := snap[oldIP]; !ok || got.MissCount != 1 {
		t.Fatalf("expected 1st-miss grace on oldIP, got ok=%v entry=%+v", ok, got)
	}

	// Simulate 2nd DNS check after cooldown where oldIP is still missing from old.pionex.com
	client.lastRenewProbe["old.pionex.com"] = now.Add(-10 * time.Minute)
	client.renewExpiringDynamicRoutes(context.Background(), nil)
	snap = store.Snapshot()
	if _, stillOld := snap[oldIP]; stillOld {
		t.Fatal("old IP should retire after 2nd consecutive DNS check omitting it")
	}
	if _, hasNew := snap[newIP]; !hasNew {
		t.Fatal("replacement IP missing after retirement of old IP")
	}

	// 4. Deleting/changing the rule immediately removes its learned entries
	if _, err := policy.SaveRules("DIRECT,*.pionex.com\n"); err != nil {
		t.Fatal(err)
	}
	store.Revalidate(func(domain string, ip netip.Addr) (bool, string) {
		return policy.RevalidateDynamicHostIP(domain, ip)
	})
	if rem := len(store.Snapshot()); rem != 0 {
		t.Fatalf("expected immediate removal after rule switched to DIRECT, still have %d entries", rem)
	}
}

func TestRenewExpiringDynamicRoutesPreservesRoutesWhileTunnelOffline(t *testing.T) {
	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, NewRingLogger(20))
	if _, err := policy.SaveRules("PROXY,*.pionex.com\n"); err != nil {
		t.Fatal(err)
	}
	// Deliberately leave tunnel inactive (activeTunnelIface() == "") and resolver nil.
	store := NewDynIPStore("", nil)
	defer store.Close()

	now := time.Now()
	nearExpiry := now.Add(2 * time.Minute)
	ip := netip.MustParseAddr("104.18.2.190")
	store.mu.Lock()
	store.entries[ip.String()] = DynEntry{
		Domain: "api.pionex.com", Domains: []string{"api.pionex.com", "ws.pionex.com"},
		Rule: "wildcard:*.pionex.com", UpdatedAt: now.Add(-28 * time.Minute), ExpiresAt: nearExpiry,
	}
	store.mu.Unlock()

	client := &ROSClient{
		rosMode:         ROSModeBGP,
		dynStore:        store,
		policy:          policy,
		dynamicLifetime: 30 * time.Minute,
	}
	if !client.renewExpiringDynamicRoutes(context.Background(), nil) {
		t.Fatal("expected offline-tunnel expiring route to receive grace extension")
	}
	got, ok := store.Snapshot()[ip]
	if !ok || !got.ExpiresAt.After(nearExpiry.Add(5*time.Minute)) {
		t.Fatalf("expected active route preserved with grace while tunnel offline, got ok=%v entry=%+v", ok, got)
	}
}
