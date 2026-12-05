package main

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyPreservesRuleOrderAcrossAddressFamilies(t *testing.T) {
	policy := &PolicyEngine{}
	rules := ParseRulesText(`DROP,cidr:203.0.113.0/24
DIRECT,cidr:203.0.113.64/26
DIRECT,cidr:198.51.100.64/26
DROP,cidr:198.51.100.0/24
DROP,cidr:2001:db8::/32
DIRECT,cidr:2001:db8:1::/48
`)
	v4, _ := policy.buildPolicyBatch("-4", "210", "eth0", "192.0.2.1", "awg0", ActionProxy, true, nil, rules, nil)
	if strings.Contains(v4, "203.0.113.64/26") ||
		!strings.Contains(v4, "198.51.100.64/26 via 192.0.2.1") ||
		!strings.Contains(v4, "blackhole 198.51.100.0/24") {
		t.Fatalf("IPv4 prefix precedence mismatch:\n%s", v4)
	}
	v6, _ := policy.buildPolicyBatch("-6", "211", "eth0", "fe80::1", "awg0", ActionProxy, true, nil, rules,
		map[netip.Addr]learnedEntry{
			netip.MustParseAddr("2001:db8:1::10"): {Action: ActionDirect},
			netip.MustParseAddr("2001:db9::10"):   {Action: ActionDirect},
		})
	if strings.Contains(v6, "2001:db8:1::") ||
		!strings.Contains(v6, "blackhole 2001:db8::/32") ||
		!strings.Contains(v6, "2001:db9::10/128 via fe80::1 dev eth0") {
		t.Fatalf("IPv6 prefix precedence mismatch:\n%s", v6)
	}
}

func TestFailedPolicyStageDoesNotReplaceLiveRule(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(20)
	settings, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewTunnelManager(dir, filepath.Join(dir, "run"), "eth0", true, true, logger)
	policy := NewPolicyEngine(dir, settings, nil, manager, logger)
	policy.listIPRulesFn = func(string) (string, error) {
		return "250:\tfrom all iif eth0 lookup 210\n", nil
	}
	policy.activeTunFn = func() string { return "awg0" }
	policy.detectRouteFn = func(string) (string, []netip.Prefix) { return "192.0.2.1", nil }
	policy.detectRoute6Fn = func(string) (string, []netip.Prefix) { return "fe80::1", nil }
	policy.ipv6PolicyFn = func() bool { return true }
	var cmds []string
	policy.runCmdFn = func(name string, args ...string) error {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return nil
	}
	policy.runBatchFn = func(script string) error {
		if strings.Contains(script, "table 210") {
			t.Fatalf("attempted to flush or replace routing in the live table:\n%s", script)
		}
		return nil
	}
	injectedErr := errors.New("IPv6 staging failure")
	policy.runBatch6Fn = func(string) error { return injectedErr }
	if err := policy.ApplyRouting(); !errors.Is(err, injectedErr) {
		t.Fatalf("expected staging error, got %v", err)
	}
	if policy.routing[0].active != 0 || policy.routing[1].active != 0 || policy.Stats().LastApplyErr == "" {
		t.Fatalf("live policy state changed after failed stage: active=%d/%d stats=%+v",
			policy.routing[0].active, policy.routing[1].active, policy.Stats())
	}
	for _, cmd := range cmds {
		if strings.Contains(cmd, "iif eth0") {
			t.Fatalf("changed a selector after failed stage: %s", cmd)
		}
	}
}

func TestDisruptiveGuardStaysUntilExplicitRelease(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(20)
	settings, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	manager := NewTunnelManager(dir, filepath.Join(dir, "run"), "eth0", true, true, logger)
	policy := NewPolicyEngine(dir, settings, nil, manager, logger)
	kernelGuard := map[string]bool{}
	policy.listIPRulesFn = func(family string) (string, error) {
		if kernelGuard[family] {
			return "248:\tfrom all iif eth0 unreachable\n", nil
		}
		return "", nil
	}
	policy.detectRouteFn = func(string) (string, []netip.Prefix) { return "192.0.2.1", nil }
	policy.detectRoute6Fn = func(string) (string, []netip.Prefix) { return "fe80::1", nil }
	policy.runBatchFn = func(string) error { return nil }
	policy.runBatch6Fn = func(string) error { return nil }
	policy.ipv6PolicyFn = func() bool { return true }
	policy.activeTunFn = func() string { return "awg0" }
	policy.runCmdFn = func(name string, args ...string) error {
		if name == "ip" && args[4] == policyForwardGuardPriority {
			kernelGuard[args[0]] = args[2] == "add"
		}
		return nil
	}
	if err := policy.SetDisruptiveGuard(true); err != nil {
		t.Fatal(err)
	}
	if !kernelGuard["-4"] || !kernelGuard["-6"] {
		t.Fatalf("disruptive apply must guard both families: %+v", kernelGuard)
	}
	selectFailed := errors.New("injected policy stage failure")
	policy.runBatch6Fn = func(string) error { return selectFailed }
	if err := policy.ApplyRouting(); !errors.Is(err, selectFailed) {
		t.Fatalf("expected policy stage error, got %v", err)
	}
	if !kernelGuard["-4"] || !kernelGuard["-6"] {
		t.Fatalf("stage failure released guard: %+v", kernelGuard)
	}
	policy.runBatch6Fn = func(string) error { return nil }
	if err := policy.ApplyRouting(); err != nil {
		t.Fatal(err)
	}
	if !kernelGuard["-4"] || !kernelGuard["-6"] {
		t.Fatalf("policy application must leave guard ownership to the tunnel transaction: %+v", kernelGuard)
	}
	// Emulate a new controller after a previous process left kernel guards.
	policy.forwardGuard = [2]bool{}
	if err := policy.SetDisruptiveGuard(false); err != nil {
		t.Fatal(err)
	}
	if kernelGuard["-4"] || kernelGuard["-6"] {
		t.Fatalf("expected released forwarding guard, got %+v", kernelGuard)
	}
	manager.killSwitch = false
	if err := policy.SetDisruptiveGuard(true); err != nil {
		t.Fatal(err)
	}
	if kernelGuard["-4"] || kernelGuard["-6"] {
		t.Fatalf("kill-switch disabled should leave forwarding unchanged, got %+v", kernelGuard)
	}
}
