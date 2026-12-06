package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestAddressListCommentRule(t *testing.T) {
	if got := formatDynComment("API.Pionex.com.", "wildcard:*.pionex.com"); got != "awg-ctl:dyn:api.pionex.com | rule=wildcard:*.pionex.com" {
		t.Fatalf("unexpected comment: %q", got)
	}
	if got := formatDynComment("example.com", ""); got != "awg-ctl:dyn:example.com | rule=unknown" {
		t.Fatalf("unexpected unknown rule: %q", got)
	}
	if got := formatDynComment("api.example.com", "domain:example.com", "Пример сайта"); got != "awg-ctl:dyn:api.example.com | rule=domain:example.com | Пример сайта" || !isManagedROSComment(got) {
		t.Fatalf("unexpected managed address-list label: %q", got)
	}
	long := formatCommentRule(strings.Repeat("ё", 100) + "\n")
	if !utf8.ValidString(long) || !strings.HasSuffix(long, "...") || strings.ContainsAny(long, "\r\n") {
		t.Fatalf("invalid truncated rule: %q", long)
	}
}

func TestBGPImportRuleMapsEffectivePolicyComments(t *testing.T) {
	rules := ParseRulesText(`PROXY,geoip:telegram,Telegram IP
PROXY,geoip:telegram,Unreachable duplicate
PROXY,geosite:telegram,Тест; $literal
DIRECT,domain:excluded.example
PROXY,domain:excluded.example,Unreachable proxy
PROXY,wildcard:*.instagram.com`)
	comments := rosProxyRuleComments(rules)
	if len(comments) != 3 || comments["geoip:telegram"] != "Telegram IP" ||
		comments["geosite:telegram"] != "Тест; $literal" || comments["wildcard:*.instagram.com"] != "wildcard:*.instagram.com" {
		t.Fatalf("unexpected BGP rule labels: %+v", comments)
	}
	tags := rosBGPRouteCommunities(comments)
	const localAS = 65511
	filter, omitted := buildROSBGPImportRule(rules, localAS)
	if omitted != 0 {
		t.Fatalf("omitted %d rule labels", omitted)
	}
	for matcher, label := range comments {
		id := tags[matcher]
		clause := fmt.Sprintf("if (bgp-large-communities includes %d:%d:%d) { append comment \"%s\"; accept; }", localAS, uint32(id>>32), uint32(id), label)
		if id == 0 || !strings.Contains(filter, clause) {
			t.Fatalf("no condition for %s in %q", matcher, filter)
		}
	}
	if !strings.HasPrefix(filter, "if (dst in 0.0.0.0/0 && dst-len > 0) {") || !strings.HasSuffix(filter, "set comment AWG-BGP; accept; }") {
		t.Fatalf("missing accept/reject fallback in %q", filter)
	}
	rules[0].Comment = `Новый "текст"`
	renamed := rosProxyRuleComments(rules)
	if tags["geoip:telegram"] != rosBGPRouteCommunities(renamed)["geoip:telegram"] {
		t.Fatal("renaming a comment changed the BGP community")
	}
	if got, _ := buildROSBGPImportRule(rules, localAS); !strings.Contains(got, `append comment "Новый ”текст”"; accept;`) {
		t.Fatalf("embedded quotes were not safely represented: %q", got)
	}
	rules[0].Comment = `Telegram \`
	if got, _ := buildROSBGPImportRule(rules, localAS); !strings.Contains(got, `append comment "Telegram "; append comment \; accept;`) {
		t.Fatalf("trailing backslash was not safely represented: %q", got)
	}
	rules[0].Comment = strings.Repeat("Telegram", maxBGPCommentRuleBytes)
	if got, skipped := buildROSBGPImportRule(rules, localAS); skipped != 1 || len(got) > maxBGPCommentRuleBytes ||
		!strings.HasSuffix(got, "set comment AWG-BGP; accept; }") || !strings.Contains(got, "wildcard:*.instagram.com") {
		t.Fatalf("oversized comment did not fall back safely: bytes=%d skipped=%d", len(got), skipped)
	}
}

func TestBGPImportDNSCommentsPreferLiveHostnameOverRule(t *testing.T) {
	const localAS = 65511
	const rule = "wildcard:*.ligam.org"
	now := time.Now()
	rules := ParseRulesText("PROXY," + rule + "\nPROXY,geoip:telegram,Telegram IP")
	leases := map[netip.Addr]DynEntry{
		netip.MustParseAddr("194.28.224.231"): {Domain: "2FA.LIGAM.ORG.", Rule: rule, ExpiresAt: now.Add(time.Hour)},
		netip.MustParseAddr("194.28.224.232"): {Domain: "2fa.ligam.org", Rule: rule, ExpiresAt: now.Add(time.Hour)},
		netip.MustParseAddr("194.28.224.233"): {Domain: "pending.ligam.org", Rule: rule, ExpiresAt: now.Add(time.Hour), DNSExpiresAt: now.Add(time.Minute)},
		netip.MustParseAddr("194.28.224.234"): {Domain: "expired.ligam.org", Rule: rule, ExpiresAt: now.Add(-time.Second)},
		netip.MustParseAddr("194.28.224.235"): {Domain: `bad"host.ligam.org`, Rule: rule, ExpiresAt: now.Add(time.Hour)},
	}
	filter := buildBGPCommentFilter(rules, localAS, leases, now)
	dns := bgpDNSCommunity(rule, "2fa.ligam.org")
	if dns == 0 || dns != bgpDNSCommunity(rule, "2FA.LIGAM.ORG.") {
		t.Fatal("expected normalized DNS hostname to yield one community")
	}
	if bgpDNSCommunity(rule, `bad"host.ligam.org`) != 0 ||
		bgpDNSCommunity(rule, "*.ligam.org") != 0 || bgpDNSCommunity(rule, "example..org") != 0 {
		t.Fatal("invalid DNS name produced a community")
	}

	dnsClause := bgpCommentClause(localAS, dns, rule+" | A 2fa.ligam.org")
	ruleID := rosBGPRouteCommunities(rosProxyRuleComments(rules))[rule]
	ruleClause := bgpCommentClause(localAS, ruleID, rule)
	beforeRule := strings.Index(filter.withDNS, dnsClause)
	base := strings.Index(filter.withDNS, ruleClause)
	if beforeRule < 0 || base <= beforeRule || strings.Count(filter.withDNS, dnsClause) != 1 {
		t.Fatalf("expected one DNS clause before its rule fallback: %s", filter.withDNS)
	}
	if strings.Contains(filter.withDNS, "pending.ligam") || strings.Contains(filter.withDNS, "expired.ligam") ||
		strings.Contains(filter.withDNS, "bad") || strings.Contains(filter.ruleOnly, "2fa.ligam.org") {
		t.Fatalf("unexpected DNS label: %s", filter.withDNS)
	}
	if !strings.Contains(filter.withDNS, `append comment "Telegram IP"; accept;`) {
		t.Fatal("static rule label was lost")
	}
}

func TestBGPImportDNSCommentsReserveSpaceForRuleFallback(t *testing.T) {
	const localAS = 65511
	const rule = "wildcard:*.example.org"
	now := time.Now()
	rules := ParseRulesText("PROXY," + rule + ",Example label\nPROXY,geoip:telegram,Telegram IP")
	leases := make(map[netip.Addr]DynEntry)
	for i := 0; i < 250; i++ {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		leases[addr] = DynEntry{
			Domain: fmt.Sprintf("server-%03d-with-a-long-label.example.org", i), Rule: rule, ExpiresAt: now.Add(time.Hour),
		}
	}
	filter := buildBGPCommentFilter(rules, localAS, leases, now)
	if filter.omittedRules != 0 || filter.omittedDNS == 0 || len(filter.withDNS) > maxBGPCommentRuleBytes ||
		!strings.Contains(filter.withDNS, `append comment "Example label"; accept;`) ||
		!strings.Contains(filter.withDNS, `append comment "Telegram IP"; accept;`) ||
		!strings.HasSuffix(filter.withDNS, "set comment AWG-BGP; accept; }") {
		t.Fatalf("lost rule fallback in a full filter: %d bytes, omitted rules=%d DNS=%d",
			len(filter.withDNS), filter.omittedRules, filter.omittedDNS)
	}
	if again := buildBGPCommentFilter(rules, localAS, leases, now); again != filter {
		t.Fatal("same inputs must generate an identical filter")
	}
}

func TestSyncBGPRouteCommentsBatchesDNSChanges(t *testing.T) {
	const rulePath = "/rest/routing/filter/rule"
	var mu sync.Mutex
	current := rosBGPImportRule
	writes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case req.Method == http.MethodPost && req.URL.Path == rulePath+"/print":
			_ = json.NewEncoder(w).Encode([]map[string]string{{
				".id": "*1", "chain": "awg-bgp-in", "comment": "awg-ctl:bgp-in", "rule": current,
			}})
		case req.Method == http.MethodPatch && req.URL.Path == rulePath+"/*1":
			var patch map[string]string
			if err := json.NewDecoder(req.Body).Decode(&patch); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			writes++
			current = patch["rule"]
			_, _ = w.Write([]byte("{}"))
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	conn := rosConnConfig{baseURL: srv.URL, user: "test", client: srv.Client(), bgpLocalAS: 65511}
	client := new(ROSClient)
	policy := &PolicyEngine{rules: ParseRulesText("PROXY,domain:example.org,Example")}
	const rule = "domain:example.org"
	now := time.Now()
	leases := map[netip.Addr]DynEntry{
		netip.MustParseAddr("192.0.2.20"): {Domain: "one.example.org", Rule: rule, ExpiresAt: now.Add(time.Hour)},
	}
	check := func(wantWrites int, wantDNS string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if writes != wantWrites || !strings.Contains(current, wantDNS) {
			t.Fatalf("writes=%d, want %d and %q in %q (RouterOS status: %q)",
				writes, wantWrites, wantDNS, current, client.status.BGPCommentError)
		}
	}
	client.syncBGPRouteComments(ctx, conn, policy, leases)
	check(1, "A one.example.org")

	leases[netip.MustParseAddr("192.0.2.20")] = DynEntry{Domain: "two.example.org", Rule: rule, ExpiresAt: now.Add(time.Hour)}
	client.syncBGPRouteComments(ctx, conn, policy, leases)
	check(1, "A one.example.org")

	client.bgpDNSCommentNextWrite = now.Add(-time.Second)
	client.syncBGPRouteComments(ctx, conn, policy, leases)
	check(2, "A two.example.org")
	client.syncBGPRouteComments(ctx, conn, policy, leases)
	check(2, "A two.example.org")

	policy.rules[0].Comment = "Edited rule"
	client.syncBGPRouteComments(ctx, conn, policy, leases)
	check(3, "Edited rule | A two.example.org")
}
