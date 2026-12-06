package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestRuleQueryReportsDNSObservation(t *testing.T) {
	const domain = "2fa.example.test"
	const rule = "wildcard:*.example.test"
	addr := netip.MustParseAddr("192.0.2.15")
	pendingAddr := netip.MustParseAddr("192.0.2.16")
	expiredAddr := netip.MustParseAddr("192.0.2.17")
	store := NewDynIPStore("", nil)
	t.Cleanup(store.Close)
	now := time.Now().UTC()
	observed := []DNSAddress{
		{Addr: addr, ExpiresAt: now.Add(time.Minute)},
		{Addr: pendingAddr, ExpiresAt: now.Add(time.Minute)},
	}
	queued, _ := store.queueDNSRoutes(observed, domain, rule)
	learnedUntil := now.Add(20 * time.Minute)
	if _, ok := store.activate(addr, queued[addr].UpdatedAt, learnedUntil); !ok {
		t.Fatal("failed to activate a previously observed DNS route")
	}
	store.mu.Lock()
	store.entries[expiredAddr.String()] = DynEntry{Domain: domain, Rule: rule, ExpiresAt: now.Add(-time.Second)}
	store.mu.Unlock()

	ws := &WebServer{
		policy: NewPolicyEngine(t.TempDir(), nil, nil, nil, nil),
		ros:    &ROSClient{dynStore: store},
	}
	for _, tc := range []struct {
		query, state, address string
	}{
		{addr.String(), "learned", addr.String()},
		{addr.String() + "/32", "learned", addr.String()},
		{pendingAddr.String(), "pending", pendingAddr.String()},
		{expiredAddr.String(), "", ""},
		{"192.0.2.0/24", "", ""},
		{"2001:db8::1", "", ""},
		{domain, "", ""},
	} {
		t.Run(tc.query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/rules/test?q="+url.QueryEscape(tc.query), nil)
			ws.handleTestRule(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /api/rules/test status %d: %s", rec.Code, rec.Body)
			}
			var res struct {
				MatchResult
				RouterOSDNS json.RawMessage `json:"routeros_dns"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
			if res.Query != tc.query || res.MatchedBy == "" {
				t.Fatalf("unexpected policy result: %+v", res.MatchResult)
			}
			if tc.state == "" {
				if len(res.RouterOSDNS) != 0 {
					t.Fatalf("unexpected DNS observation: %s", res.RouterOSDNS)
				}
				return
			}
			var dns struct {
				Name, Rule, State, Address string
				ExpiresAt                  *time.Time `json:"expires_at"`
			}
			if err := json.Unmarshal(res.RouterOSDNS, &dns); err != nil {
				t.Fatal(err)
			}
			if res.Kind != "ip" || dns.Name != domain || dns.Address != tc.address || dns.Rule != rule || dns.State != tc.state {
				t.Fatalf("unexpected DNS observation: %+v", dns)
			}
			if tc.state == "learned" && (dns.ExpiresAt == nil || !dns.ExpiresAt.Equal(learnedUntil)) {
				t.Fatalf("learned expiry %v, want %v", dns.ExpiresAt, learnedUntil)
			}
			if tc.state == "pending" && dns.ExpiresAt != nil {
				t.Fatalf("pending observation exposes a queue deadline as an expiry: %v", dns.ExpiresAt)
			}
		})
	}
	store.mu.Lock()
	_, stillPresent := store.entries[expiredAddr.String()]
	store.mu.Unlock()
	if !stillPresent {
		t.Fatal("diagnostic lookup modified the store")
	}
}
