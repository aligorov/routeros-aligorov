package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFailedApplyRestoresRuntimeAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	good := "[Interface]\nAddress = 10.2.0.2/32\n"
	bad := "[Interface]\nAddress = 10.2.0.99/32\n"
	var attempts []string
	newManager := func() *TunnelManager {
		m := NewTunnelManager(dir, t.TempDir(), "", false, false, NewRingLogger(10))
		m.runCmdFn = func(_ context.Context, _ string, args ...string) (string, error) {
			if args[0] != "up" {
				return "", nil
			}
			b, err := os.ReadFile(args[1])
			if err != nil {
				return "", err
			}
			attempts = append(attempts, string(b))
			if strings.Contains(string(b), "10.2.0.99") {
				return "", errors.New("simulated start failure")
			}
			return "", nil
		}
		return m
	}
	m := newManager()
	if err := m.SaveConfig("primary.conf", good); err != nil {
		t.Fatal(err)
	}
	if err := m.StartAll(); err != nil {
		t.Fatal(err)
	}
	saveErr, applyErr := m.saveAndApplyConfig("primary.conf", bad, true, false)
	if saveErr != nil || applyErr == nil {
		t.Fatalf("save=%v apply=%v", saveErr, applyErr)
	}
	if !slices.Equal(attempts, []string{good, bad, good}) {
		t.Fatalf("unexpected number or order of starts: %d", len(attempts))
	}
	if draft, err := m.ReadConfig("primary.conf"); err != nil || draft != bad {
		t.Fatal("draft was not retained")
	}
	if m.GetActiveConfig() != "primary.conf" {
		t.Fatal("lost prior selection")
	}
	attempts = nil
	fresh := newManager()
	if err := fresh.StartAll(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(attempts, []string{good}) {
		t.Fatal("restarted using unverified content")
	}
	if err := fresh.DeleteConfig("primary.conf"); err != nil {
		t.Fatal(err)
	}
	checkpoint, _, err := tunnelCheckpoint(dir)
	if err != nil || len(checkpoint) > 0 {
		t.Fatal("deleted profile remained in recovery state")
	}
}

func TestPartialMultiTunnelApplyAndLocalRoutingFailure(t *testing.T) {
	m := NewTunnelManager(t.TempDir(), t.TempDir(), "", false, false, NewRingLogger(8))
	m.SetRuntimeOptions(false, false, true)
	m.ipCmdFn = func(...string) error { return nil }
	m.runCmdFn = func(context.Context, string, ...string) (string, error) { return "", nil }
	body := "[Interface]\nAddress = 10.3.0.1/32\n"
	if err := m.SaveConfig("a.conf", body); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplySavedConfig("a.conf"); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveConfig("b.conf", body); err != nil {
		t.Fatal(err)
	}
	m.runCmdFn = func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "up" && filepath.Base(args[1]) == "b.conf" {
			return "", errors.New("secondary failed")
		}
		return "", nil
	}
	if err := m.ApplySavedConfig("b.conf"); err == nil || m.GetActiveConfig() != "a.conf" {
		t.Fatalf("unconfirmed primary selection: %v", err)
	}
	m.runCmdFn = func(context.Context, string, ...string) (string, error) { return "", nil }
	m.applyLocal = func() error {
		if m.primaryCfg == "b.conf" {
			return errors.New("policy routing failed")
		}
		return nil
	}
	if err := m.ApplySavedConfig("b.conf"); err == nil || m.primaryCfg != "a.conf" || m.GetActiveConfig() != "a.conf" {
		t.Fatal("failed policy was acknowledged")
	}
}

func TestMissingPrimaryRouteFailsApply(t *testing.T) {
	m := NewTunnelManager(t.TempDir(), t.TempDir(), "testlan", true, true, NewRingLogger(10))
	m.runCmdFn = func(context.Context, string, ...string) (string, error) { return "", nil }
	m.ipCmdFn = func(...string) error { return nil }
	if err := m.SaveConfig("full.conf", "[Interface]\nAddress = 10.1.1.2/32\n[Peer]\nAllowedIPs = 0.0.0.0/0\n"); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplySavedConfig("full.conf"); err == nil || !strings.Contains(err.Error(), "missing route") {
		t.Fatalf("accepted missing default: %v", err)
	}
}

func TestPrimaryHealthUsesRecentPrimaryProbe(t *testing.T) {
	dir := t.TempDir()
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := NewTunnelManager(dir, t.TempDir(), "", false, false, NewRingLogger(10))
	m.primaryCfg = "primary.conf"
	m.startedAt["primary"] = time.Now().Add(-time.Minute)
	ok, fail := true, false
	h := &FailoverMonitor{settings: st, health: map[string]TunnelHealth{
		"primary.conf": {Running: true, ProbeOK: &ok, LastCheckAt: time.Now().Unix()},
		"standby.conf": {Running: true, ProbeOK: &fail, LastCheckAt: time.Now().Unix()},
	}}
	h.ifacesFn = func() ([]InterfaceStatus, error) { return []InterfaceStatus{{Name: "primary"}}, nil }
	m.healthMonitor = h
	if primary, err := m.PrimaryPathHealthy(0); err != nil || primary != "primary" {
		t.Fatalf("primary=%s err=%v", primary, err)
	}
	h.health["primary.conf"] = TunnelHealth{Running: true, ProbeOK: &fail, LastCheckAt: time.Now().Unix()}
	if _, err := m.PrimaryPathHealthy(0); err == nil {
		t.Fatal("failed primary probe accepted")
	}
}

func TestIPv6FallbackDoesNotShadowDeviceRouteOnUpgrade(t *testing.T) {
	m := NewTunnelManager(t.TempDir(), t.TempDir(), "lan", true, true, NewRingLogger(5))
	m.runCmdFn = func(context.Context, string, ...string) (string, error) {
		return "blackhole default dev lo metric 254 pref medium\nblackhole default dev lo metric 32760 pref medium\n", nil
	}
	var writes []string
	m.ipCmdFn = func(args ...string) error { writes = append(writes, strings.Join(args, " ")); return nil }
	if err := m.ensureIPv6Fallback(); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 2 || !strings.HasSuffix(writes[0], "metric 32760") || !strings.HasSuffix(writes[1], "metric 254") || !strings.Contains(writes[1], " del blackhole ") {
		t.Fatalf("unexpected migration: %v", writes)
	}
}

func TestRuntimeCleanupLeavesUnownedInterfaceUntouched(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			continue
		}
		m := NewTunnelManager(t.TempDir(), t.TempDir(), "", false, false, NewRingLogger(5))
		path := filepath.Join(m.runDir, i.Name+".conf")
		if err := os.WriteFile(path, []byte("[Interface]\n"), 0600); err != nil {
			t.Fatal(err)
		}
		m.runCmdFn = func(_ context.Context, _ string, args ...string) (string, error) {
			if args[0] != "show" {
				t.Fatal("attempted to stop unowned device")
			}
			return "", errors.New("not an AWG interface")
		}
		if err := m.clearRuntimeFile(path); err == nil {
			t.Fatal("claimed unowned link")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("removed unverified runtime profile")
		}
		return
	}
	t.Skip("no loopback interface")
}

func TestFastSwapRequiresMatchingFullTunnelFamilies(t *testing.T) {
	v4 := ConfigMeta{AllowedIPs: []string{"0.0.0.0/0"}}
	for _, other := range []ConfigMeta{{AllowedIPs: []string{"0.0.0.0/0", "::/0"}}, {AllowedIPs: []string{"10.0.0.0/8"}}, {HasTable: true, AllowedIPs: v4.AllowedIPs}} {
		if canSwapDefaultRoutes(v4, other) {
			t.Fatal("accepted incompatible fast primary swap")
		}
	}
	if !canSwapDefaultRoutes(v4, v4) {
		t.Fatal("rejected IPv4-only full tunnels")
	}
}
