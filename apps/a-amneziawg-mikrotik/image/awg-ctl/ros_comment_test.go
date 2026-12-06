package main

import (
	"fmt"
	"strings"
	"testing"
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
