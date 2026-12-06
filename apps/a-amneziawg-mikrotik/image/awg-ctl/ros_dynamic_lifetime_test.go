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
