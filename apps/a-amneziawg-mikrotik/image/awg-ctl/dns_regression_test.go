package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNSForwarderRetriesSERVFAIL(t *testing.T) {
	server := func(rcode byte) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildDNSReplyError(q, len(q), rcode))
		}))
	}
	failed := server(2)
	defer failed.Close()
	working := server(0)
	defer working.Close()
	forwarder := NewDNSForwarder(":0", failed.URL+","+working.URL, NewRingLogger(20))
	q := buildBootstrapAQuery("example.test")
	resp, err := forwarder.handleDNSQuery(q, "udp")
	if err != nil || len(resp) < 12 || resp[3]&15 != 0 {
		t.Fatalf("want successful fallback, got %x, %v", resp, err)
	}
}

func TestDNSAddressLearningUsesCNAMEAndAddressTTL(t *testing.T) {
	now := time.Now()
	q := buildDNSQuery("alias.example.test", 28)
	response := buildDNSReplyError(q, len(q), 0)
	wireName := func(name string) []byte {
		pkt := buildDNSQuery(name, 1)
		return pkt[12 : len(pkt)-4]
	}
	appendAnswer := func(owner []byte, rrType uint16, ttl uint32, data []byte) {
		count := binary.BigEndian.Uint16(response[6:8])
		binary.BigEndian.PutUint16(response[6:8], count+1)
		response = append(response, owner...)
		response = binary.BigEndian.AppendUint16(response, rrType)
		response = binary.BigEndian.AppendUint16(response, 1)
		response = binary.BigEndian.AppendUint32(response, ttl)
		response = binary.BigEndian.AppendUint16(response, uint16(len(data)))
		response = append(response, data...)
	}
	correct := netip.MustParseAddr("2001:db8::1")
	unrelated := netip.MustParseAddr("2001:db8::2")
	appendAnswer([]byte{0xc0, 0x0c}, 5, 30, wireName("cdn.example.test"))
	appendAnswer(wireName("other.example.test"), 28, 5, unrelated.AsSlice())
	appendAnswer(wireName("cdn.example.test"), 28, 120, correct.AsSlice())
	got := dnsAnswerAddresses(response, "alias.example.test", 28, now)
	if len(got) != 1 || got[0].Addr != correct || !got[0].ExpiresAt.Equal(now.Add(30*time.Second)) {
		t.Fatalf("want alias address with 30s effective TTL, got %+v", got)
	}

	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, NewRingLogger(20))
	if err := policy.recordDNSRoutes(context.Background(), "alias.example.test", ActionProxy, "full:alias.example.test", "awg1", got); err != nil {
		t.Fatal(err)
	}
	if hit := policy.TestQuery(correct.String()); hit.Target != "awg1" {
		t.Fatalf("IPv6 route was not learned with the configured target: %+v", hit)
	}
	policy.mu.Lock()
	removed := policy.pruneLearnedLocked(now.Add(31 * time.Second))
	policy.scheduleLearnedExpiryLocked(time.Now())
	policy.mu.Unlock()
	if !removed || policy.TestQuery(correct.String()).MatchedBy != "default" {
		t.Fatal("learned IPv6 route did not expire with the CNAME TTL")
	}
}

func TestDNSProxyAAAAAvailabilityByRoutingMode(t *testing.T) {
	const proxyHost = "proxy.example.test"
	const directHost = "direct.example.test"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := buildDNSReplyError(q, len(q), 0)
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16)
		resp = append(resp, netip.MustParseAddr("2001:db8::1").AsSlice()...)
		_, _ = w.Write(resp)
	}))
	defer server.Close()
	logger := NewRingLogger(20)
	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, logger)
	if _, err := policy.SaveRules("PROXY,full:" + proxyHost + "\nDIRECT,full:" + directHost); err != nil {
		t.Fatal(err)
	}
	forwarder := NewDNSForwarder(":0", server.URL, logger)
	forwarder.ConfigureFromSettings(AppSettings{DirectDNS: server.URL})
	forwarder.SetPolicy(policy, &SettingsStore{})
	client := &ROSClient{}
	forwarder.SetROS(client)
	for _, tc := range []struct {
		name string
		host string
		mode string
		ipv6 bool
		want uint16
	}{
		{"IPv4 gateway proxy", proxyHost, ROSModeGateway, false, 0},
		{"dual-stack gateway proxy", proxyHost, ROSModeGateway, true, 1},
		{"BGP proxy", proxyHost, ROSModeBGP, true, 0},
		{"address-list proxy", proxyHost, ROSModeAddressList, true, 0},
		{"address-list direct", directHost, ROSModeAddressList, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client.rosMode = tc.mode
			policy.ipv6PolicyFn = func() bool { return tc.ipv6 }
			resp, err := forwarder.handleDNSQuery(buildDNSQuery(tc.host, 28), "udp")
			if err != nil || len(resp) < 12 || resp[3]&15 != 0 || binary.BigEndian.Uint16(resp[6:8]) != tc.want {
				t.Fatalf("wanted %d AAAA answers, got %x, %v", tc.want, resp, err)
			}
		})
	}
}

func TestDNSBindingPreventsDirectFallbackWhenTunnelIsUnavailable(t *testing.T) {
	var queries atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		queries.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	logger := NewRingLogger(20)
	settings := &SettingsStore{val: AppSettings{DNSBindTunnel: true, KillSwitch: false}}
	policy := NewPolicyEngine(t.TempDir(), settings, nil, nil, logger)
	fwd := NewDNSForwarder(":0", server.URL, logger)
	fwd.SetPolicy(policy, settings)
	resp, err := fwd.handleDNSQuery(buildDNSQuery("example.test", 1), "udp")
	if err != nil || len(resp) < 12 || resp[3]&15 != 2 || queries.Load() != 0 {
		t.Fatalf("strict proxy DNS attempted direct resolution: packet=%x requests=%d error=%v", resp, queries.Load(), err)
	}
}

func TestDNSLeaseRetriesAndRestoresWithoutExtendingTTL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ros-dynamic.json")
	store := NewDynIPStore(path, nil)
	observation := DNSAddress{Addr: netip.MustParseAddr("198.51.100.40"), ExpiresAt: time.Now().Add(20 * time.Second)}
	write := func() map[netip.Addr]DynEntry {
		desired, _ := store.recordObservations([]DNSAddress{observation}, "example.test", "full:example.test", time.Hour)
		return desired
	}
	if len(write()) != 1 || len(write()) != 1 {
		t.Fatal("RouterOS write must be retried until acknowledged")
	}
	store.acknowledge(observation.Addr, observation.ExpiresAt)
	if len(write()) != 0 {
		t.Fatal("acknowledged DNS observation was written again")
	}
	store.Close()
	client := &ROSClient{dynStore: NewDynIPStore(path, nil)}
	defer client.dynStore.Close()
	plan := client.buildDesiredAddressList(rosConnConfig{dynamicTimeout: "01:00:00"}, nil)
	want, ok := plan.desired[observation.Addr.String()]
	if !ok || !want.ExpiresAt.Equal(observation.ExpiresAt) || want.TTL <= 0 || want.TTL > 20*time.Second {
		t.Fatalf("restored observation extended its original TTL: %+v", want)
	}
}

func TestDNSLivePushReturnsWithinContextAndRetriesUnacknowledgedAddress(t *testing.T) {
	var working atomic.Bool
	var writes atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/rest/ip/firewall/address-list" {
			http.NotFound(w, r)
			return
		}
		writes.Add(1)
		if !working.Load() {
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	client := NewROSClient(t.TempDir(), NewRingLogger(20))
	defer client.Close()
	client.Configure(AppSettings{ROSURL: server.URL, ROSUser: "test", ROSMode: ROSModeAddressList})
	observations := []DNSAddress{{Addr: netip.MustParseAddr("198.51.100.40"), ExpiresAt: time.Now().Add(time.Minute)}}
	push := func(ctx context.Context) error {
		return client.ensureDNSObservations(ctx, "example.test", "full:example.test", observations, true)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	started := time.Now()
	firstErr := push(ctx)
	cancel()
	if !errors.Is(firstErr, context.DeadlineExceeded) || time.Since(started) >= 500*time.Millisecond {
		t.Fatalf("live REST request outlasted DNS deadline: %v, %s", firstErr, time.Since(started))
	}
	if client.dynStore.Count() != 1 {
		t.Fatal("desired lease was lost after RouterOS failure")
	}
	working.Store(true)
	client.liveBreakerMu.Lock()
	client.liveBreakerUntil = time.Time{}
	client.liveBreakerMu.Unlock()
	if err := push(context.Background()); err != nil {
		t.Fatalf("same DNS observation did not retry: %v", err)
	}
	if err := push(context.Background()); err != nil || writes.Load() != 2 {
		t.Fatalf("acknowledged lease unexpectedly replayed: writes=%d error=%v", writes.Load(), err)
	}
}

func TestDNSLeaseExpiryNotifiesBGPRefresh(t *testing.T) {
	store := NewDynIPStore("", nil)
	defer store.Close()
	expired := make(chan struct{}, 1)
	store.setExpiryHandler(func() { expired <- struct{}{} })
	lease := DNSAddress{Addr: netip.MustParseAddr("198.51.100.40"), ExpiresAt: time.Now().Add(25 * time.Millisecond)}
	store.recordObservations([]DNSAddress{lease}, "example.test", "full:example.test", time.Hour)
	select {
	case <-expired:
	case <-time.After(time.Second):
		t.Fatal("BGP refresh was not notified when the DNS lease expired")
	}
	if len(store.Prefixes()) != 0 {
		t.Fatal("expired DNS lease was still in BGP desired prefixes")
	}
}

func TestBGPWaitForDNSAnnouncementTracksEstablishedSession(t *testing.T) {
	speaker := NewROSBGPSpeaker(nil)
	speaker.cfg.Enabled = true
	speaker.running = true
	speaker.state = "established"
	speaker.stopCh = make(chan struct{})
	addr := netip.MustParseAddr("198.51.100.40")
	addresses := []DNSAddress{{Addr: addr}}
	write := map[netip.Prefix]bgpRouteCommunities{netip.PrefixFrom(addr, 32): {}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	speaker.recordAnnouncements(make(chan struct{}), write)
	if err := speaker.waitForDNSAnnouncements(ctx, addresses); !errors.Is(err, context.Canceled) {
		t.Fatalf("stale session was accepted: %v", err)
	}
	speaker.recordAnnouncements(speaker.stopCh, write)
	if err := speaker.waitForDNSAnnouncements(context.Background(), addresses); err != nil {
		t.Fatalf("announcement from active session not recognised: %v", err)
	}
	speaker.setState("connecting", 0, "")
	if err := speaker.waitForDNSAnnouncements(ctx, addresses); !errors.Is(err, context.Canceled) {
		t.Fatalf("route advertised by disconnected session was accepted: %v", err)
	}
}
