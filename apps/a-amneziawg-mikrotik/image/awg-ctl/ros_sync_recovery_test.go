package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestROSBinaryLostAcknowledgementIsNotReplayed(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	cfg := rosBinConfig{Addr: "127.0.0.1:1"}
	client := &ROSBinClient{cfg: cfg, conn: local, r: bufio.NewReader(local)}
	defer client.Close()
	command := make(chan string, 1)
	go func() {
		cmd, _, _ := readAPISentence(bufio.NewReader(remote))
		command <- cmd
		_ = remote.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := client.Exec(ctx, cfg, "/ip/firewall/address-list/add")
	if !isROSBinOutcomeUnknown(err) || isBinTransportFallbackErr(err) {
		t.Fatalf("unacknowledged write must require a fresh read, got %v", err)
	}
	if got := <-command; got != "/ip/firewall/address-list/add" {
		t.Fatalf("mock did not receive the command, got %q", got)
	}
}

func TestROSAddressListRESTHonorsCancellation(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(80 * time.Millisecond)
		_, _ = io.WriteString(w, `[]`)
	}))
	defer mock.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: mock.URL, user: "test", client: mock.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, _, err := c.listAddressList(ctx, conn, nil, "test")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("address-list read should return the operation deadline, got %v", err)
	}
}

func TestROSAddressListRESTRejectsTruncatedSnapshot(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
	}))
	defer mock.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: mock.URL, user: "test", client: mock.Client()}
	_, _, err := c.listAddressList(context.Background(), conn, nil, "test")
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected truncated response error, got %v", err)
	}
}

func TestROSAddressListRESTRejectsNullSnapshot(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `null`)
	}))
	defer mock.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: mock.URL, user: "test", client: mock.Client()}
	_, _, err := c.listAddressList(context.Background(), conn, nil, "test")
	if err == nil || !strings.Contains(err.Error(), "null list body") {
		t.Fatalf("null must not be accepted as an empty address-list snapshot: %v", err)
	}
}

func TestROSManualAllowedIPsRejectSnapshotDuringTunnelApply(t *testing.T) {
	mgr := NewTunnelManager(t.TempDir(), t.TempDir(), "", false, false, nil)
	mgr.opMu.Lock()
	defer mgr.opMu.Unlock()
	byIface, err := mgr.AllNonDefaultAllowedIPs()
	if byIface != nil || err == nil || !strings.Contains(err.Error(), "configuration is being applied") {
		t.Fatalf("ongoing apply yielded an authoritative route snapshot: count=%d err=%v", len(byIface), err)
	}
}

func TestROSAddressListDuplicateRequiresSuccessfulRead(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			http.Error(w, "already exists", http.StatusBadRequest)
			return
		}
		http.Error(w, "read unavailable", http.StatusServiceUnavailable)
	}))
	defer mock.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: mock.URL, user: "test", client: mock.Client()}
	_, _, err := c.upsertAddressListEntry(context.Background(), conn, nil, "test", "192.0.2.10", rosStaticComment, "1h")
	if err == nil {
		t.Fatal("an unreadable duplicate was reported as applied")
	}
}

func TestROSFWDUpdateFailurePreservesExistingRule(t *testing.T) {
	var updates, otherWrites atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/ip/dns/static/print":
			_, _ = io.WriteString(w, `[{".id":"*1","name":"example.test","comment":"awg-ctl","type":"FWD","forward-to":"192.0.2.10"}]`)
		case r.Method == http.MethodPatch:
			updates.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"Bad Request","detail":"invalid forward-to"}`)
		default:
			otherWrites.Add(1)
			http.Error(w, "unexpected operation", http.StatusMethodNotAllowed)
		}
	}))
	defer mock.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: mock.URL, user: "test", client: mock.Client(), gatewayIP: "192.0.2.11", mode: ROSModeAddressList, addrList: "test"}
	_, err := c.reconcilePolicyStaticDNS(context.Background(), conn, []ROSStaticDNSSpec{{Name: "example.test", AllowAddrList: true}})
	if err == nil || !strings.Contains(err.Error(), "invalid forward-to") || updates.Load() != 1 || otherWrites.Load() != 0 {
		t.Fatalf("expected failed update without deleting or recreating FWD, err=%v updates=%d other=%d", err, updates.Load(), otherWrites.Load())
	}
	if c.noAddrListURL != "" {
		t.Fatal("unrelated HTTP 400 disabled DNS address-list support")
	}
}

func TestROSBGPReconcilesFWDAfterDriftIndependentlyOfLastTick(t *testing.T) {
	var fwdReads atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/ip/dns/static/print" {
			fwdReads.Add(1)
		}
		_, _ = io.WriteString(w, `[]`)
	}))
	defer mock.Close()
	now := time.Now()
	c := &ROSClient{
		baseURL: mock.URL, user: "test", httpClient: mock.Client(), rosMode: ROSModeBGP,
		gatewayOverride: "2001:db8::10", // Keep the BGP speaker idle on the test host.
		syncDomains:     true, bgpSpeaker: NewROSBGPSpeaker(nil), policy: &PolicyEngine{},
		lastFullSyncAt: now, lastWildcardRefreshAt: now, lastStaticDNSSyncAt: now.Add(-11 * time.Minute),
	}
	defer c.Close()
	if err := c.SyncPeriodic(nil); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncPeriodic(nil); err != nil {
		t.Fatal(err)
	}
	if got := fwdReads.Load(); got != 1 {
		t.Fatalf("periodic FWD check should run once after drift: reads=%d", got)
	}
	if err := c.OnPolicyChangedSync(nil); err != nil {
		t.Fatal(err)
	}
	if got := fwdReads.Load(); got != 2 {
		t.Fatalf("manual BGP Sync must check FWD: reads=%d", got)
	}
}

func TestROSBGPDesiredRoutesWithdrawOnPrimaryFailureAndRecover(t *testing.T) {
	store, err := NewSettingsStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewTunnelManager(t.TempDir(), t.TempDir(), "", false, false, nil)
	mgr.primaryCfg = "primary.conf"
	mgr.startedAt["primary"] = time.Now().Add(-time.Minute)
	healthy, unhealthy := true, false
	monitor := &FailoverMonitor{settings: store, health: make(map[string]TunnelHealth)}
	monitor.ifacesFn = func() ([]InterfaceStatus, error) { return []InterfaceStatus{{Name: "primary"}}, nil }
	mgr.healthMonitor = monitor
	c := &ROSClient{rosMode: ROSModeBGP, mgr: mgr, bgpSpeaker: NewROSBGPSpeaker(nil), dynStore: NewDynIPStore("", nil)}
	defer c.Close()
	c.dynStore.Record([]netip.Addr{netip.MustParseAddr("142.250.74.14")}, "example.test", "full:example.test", time.Minute)
	for _, tc := range []struct {
		probe *bool
		want  int
	}{{&healthy, 1}, {&unhealthy, 0}, {&healthy, 1}} {
		monitor.health["primary.conf"] = TunnelHealth{Running: true, ProbeOK: tc.probe, LastCheckAt: time.Now().Unix()}
		c.refreshBGPPathHealth()
		c.refreshBGPDesiredPrefixes()
		if got := c.bgpSpeaker.Status().DesiredRoutes; got != tc.want {
			t.Fatalf("probe=%v desired=%d want=%d", *tc.probe, got, tc.want)
		}
	}
}
