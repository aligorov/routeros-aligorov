package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestBGPDesiredRoutesUseLearnedDNSHostAndRule(t *testing.T) {
	const (
		staticRule = "cidr:203.0.113.0/24"
		dnsRule    = "wildcard:*.example.test"
		host       = "service.example.test"
	)
	policy := NewPolicyEngine(t.TempDir(), nil, nil, nil, NewRingLogger(20))
	if _, err := policy.SaveRules("PROXY," + staticRule + ",Static route\nPROXY," + dnsRule + ",Example"); err != nil {
		t.Fatal(err)
	}
	store := NewDynIPStore("", nil)
	defer store.Close()
	ip := netip.MustParseAddr("192.0.2.32")
	store.Record([]netip.Addr{ip}, host, dnsRule, 30*time.Minute)
	client := &ROSClient{
		rosMode:         ROSModeBGP,
		bgpSpeaker:      NewROSBGPSpeaker(nil),
		syncPolicyCIDRs: true,
		policy:          policy,
		dynStore:        store,
	}
	client.refreshBGPDesiredPrefixes()

	rules := rosBGPRouteCommunities(rosProxyRuleComments(policy.RulesSnapshot()))
	desired := client.bgpSpeaker.desiredSnapshot()
	gotStatic := desired[netip.MustParsePrefix("203.0.113.0/24")]
	gotDNS := desired[netip.PrefixFrom(ip, 32)]
	if rules[staticRule] == 0 || gotStatic != (bgpRouteCommunities{Rule: rules[staticRule]}) {
		t.Fatalf("static route did not keep its rule-only label: %+v", gotStatic)
	}
	if rules[dnsRule] == 0 || gotDNS.Rule != rules[dnsRule] || gotDNS.DNS == 0 || gotDNS.DNS != bgpDNSCommunity(dnsRule, host) {
		t.Fatalf("DNS route needs both its matched rule and observed host: %+v", gotDNS)
	}
}
