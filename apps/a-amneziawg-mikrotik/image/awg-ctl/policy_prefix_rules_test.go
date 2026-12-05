package main

import (
	"net/netip"
	"testing"
)

func TestRouterOSPrefixRulesTrackSourceAfterCarvingAndDeduplication(t *testing.T) {
	geo := &GeoStore{ips: map[string]*GeoIPCategory{
		"telegram": {Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
	}}
	pol := &PolicyEngine{geo: geo, rules: []PolicyRule{
		{Action: ActionDirect, Kind: RuleCIDR, Value: "198.51.100.1/32", Prefix: netip.MustParsePrefix("198.51.100.1/32")},
		{Action: ActionProxy, Kind: RuleCIDR, Value: "198.51.100.0/24", Prefix: netip.MustParsePrefix("198.51.100.0/24")},
		{Action: ActionProxy, Kind: RuleCIDR, Value: "198.51.100.2/32", Prefix: netip.MustParsePrefix("198.51.100.2/32")},
		{Action: ActionProxy, Kind: RuleGeoIP, Value: "telegram"},
	}}

	plan := pol.ComputeRouterOSPrefixes(100)
	if len(plan.PrefixRules) != len(plan.Prefixes) || plan.DedupedCount == 0 {
		t.Fatalf("missing source or duplicate: prefixes=%v rules=%v deduped=%d", plan.Prefixes, plan.PrefixRules, plan.DedupedCount)
	}
	carved, geoPrefix := false, false
	for _, prefix := range plan.Prefixes {
		source := plan.PrefixRules[prefix]
		switch {
		case prefix.Contains(netip.MustParseAddr("198.51.100.1")):
			t.Fatalf("excluded address included in %s", prefix)
		case prefix.Contains(netip.MustParseAddr("198.51.100.2")):
			carved = true
			if source != "cidr:198.51.100.0/24" {
				t.Errorf("carved prefix %s source = %q", prefix, source)
			}
		case prefix == netip.MustParsePrefix("203.0.113.0/24"):
			geoPrefix = true
			if source != "geoip:telegram" {
				t.Errorf("GeoIP prefix source = %q", source)
			}
		default:
			if source != "cidr:198.51.100.0/24" {
				t.Errorf("prefix %s source = %q", prefix, source)
			}
		}
	}
	if !carved || !geoPrefix {
		t.Fatalf("missing expected prefix: %v", plan.Prefixes)
	}
}
