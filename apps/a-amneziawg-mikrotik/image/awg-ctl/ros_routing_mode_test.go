package main

import (
	"net/netip"
	"testing"
)

func TestSelectROSIPv6PathUsesAddressActuallyOnContainer(t *testing.T) {
	v4 := []map[string]any{{"address": "172.20.0.129/25", "interface": "veth"}}
	v6 := []map[string]any{{"address": "2001:db8:1::1/64", "interface": "veth"}}
	for _, tc := range []struct {
		candidate, wantRouterULA string
	}{
		{"2001:db8:1::25/64", ""},
		{"fd00:172:20:0::130/64", "fd00:172:20:0::129"},
	} {
		prefix := netip.MustParsePrefix(tc.candidate)
		result, err := selectROSIPv6Path("172.20.0.130", []netip.Prefix{prefix}, v4, v6)
		if err != nil || result == nil || result.container != prefix || result.routerInterface != "veth" {
			t.Fatalf("candidate %s: result=%+v error=%v", prefix, result, err)
		}
		if tc.wantRouterULA == "" && result.routerULA.IsValid() ||
			tc.wantRouterULA != "" && result.routerULA != netip.MustParseAddr(tc.wantRouterULA) {
			t.Fatalf("candidate %s got RouterOS ULA %s", prefix, result.routerULA)
		}
	}
}

func TestModeTransitionKeepsBroadMarkUntilSelectivePathIsReady(t *testing.T) {
	rows := []map[string]any{
		{".id": "*1", "comment": "AWG_GW_Mark_All", "chain": "prerouting", "action": "mark-connection",
			"in-interface-list": "LAN", "connection-mark": "no-mark", "connection-state": "new", "new-connection-mark": "awg"},
		{".id": "*2", "comment": "AWG_Route_New", "chain": "prerouting", "action": "mark-routing",
			"in-interface-list": "LAN", "connection-mark": "awg", "new-routing-mark": "awg"},
		{".id": "*3", "comment": "AWG_Mark_AddressList", "chain": "prerouting", "action": "mark-connection",
			"in-interface-list": "LAN", "connection-mark": "no-mark", "connection-state": "new", "dst-address-list": "list", "new-connection-mark": "awg"},
	}
	stale, ready, err := checkAWGMangleTransition(rows, ROSModeAddressList, "awg", "list")
	if err != nil || len(stale) != 1 || stale[0] != "*1" || ready {
		t.Fatalf("unexpected pre-transition state: stale=%v ready=%v error=%v", stale, ready, err)
	}
	rows[1], rows[2] = rows[2], rows[1]
	stale, ready, err = checkAWGMangleTransition(rows, ROSModeAddressList, "awg", "list")
	if err != nil || len(stale) != 1 || stale[0] != "*1" || !ready {
		t.Fatalf("unexpected post-transition state: stale=%v ready=%v error=%v", stale, ready, err)
	}
	if !fasttrackMatchesAWGMark("awg", "awg") || !fasttrackMatchesAWGMark("!manual", "awg") ||
		fasttrackMatchesAWGMark("no-mark", "awg") || fasttrackMatchesAWGMark("!awg", "awg") {
		t.Fatal("FastTrack compatibility should depend on whether the rule selects the AWG connection mark")
	}
}
