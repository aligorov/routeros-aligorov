package main

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A controller restart can leave the userspace AWG device alive in this network namespace.
func interfaceExists(name string) (bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, err
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			return true, nil
		}
	}
	return false, nil
}

func runtimePublicKey(config string) string {
	for _, line := range strings.Split(config, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "PrivateKey") {
			continue
		}
		v, _, _ = strings.Cut(v, "#")
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		if err != nil {
			return ""
		}
		key, err := ecdh.X25519().NewPrivateKey(b)
		if err == nil {
			return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		}
	}
	return ""
}

const probeMarkComment = "# awg-ctl probe mark "

func (m *TunnelManager) clearRuntimeFile(path string) error {
	name := strings.TrimSuffix(filepath.Base(path), ".conf")
	stat, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("refusing untrusted runtime profile %s", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	live, err := interfaceExists(name)
	if err != nil {
		return err
	}
	if live {
		expected := runtimePublicKey(string(data))
		ctx, cancel := context.WithTimeout(context.Background(), defaultShowTimeout)
		actual, err := m.runCmdFn(ctx, "/usr/bin/awg", "show", name, "public-key")
		cancel()
		if expected == "" || err != nil || strings.TrimSpace(actual) != expected {
			return fmt.Errorf("interface %s is already in use and does not match its runtime profile", name)
		}
		if err := m.runCmd("/usr/bin/awg-quick", "down", path); err != nil {
			return fmt.Errorf("stop %s: %w", name, err)
		}
	}
	if header, _, _ := strings.Cut(string(data), "\n"); strings.HasPrefix(header, probeMarkComment) {
		mark, err := strconv.Atoi(strings.TrimPrefix(header, probeMarkComment))
		if err != nil || mark < 0x201 || mark > 0xFFFF {
			return fmt.Errorf("invalid runtime probe mark for %s", name)
		}
		if err := m.setProbeRouting(name, mark, false); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

func (m *TunnelManager) setProbeRouting(iface string, mark int, install bool) error {
	table := strconv.Itoa(probeTableBase + mark - 0x201)
	markHex := fmt.Sprintf("0x%x", mark)
	families := []string{"-4"}
	if isRuntimeIPv6Active() {
		families = append(families, "-6")
	}
	for _, family := range families {
		ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
		rules, err := m.runCmdFn(ctx, "ip", family, "-o", "rule", "show")
		cancel()
		if err != nil {
			return fmt.Errorf("inspect %s probe rules: %w", family, err)
		}
		hasGuard, lookups := false, 0
		for _, line := range strings.Split(rules, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 || fields[1] != "from" || fields[2] != "all" || fields[3] != "fwmark" || fields[4] != markHex {
				continue
			}
			hasGuard = hasGuard || (fields[0] == "242:" && fields[5] == "unreachable")
			if fields[0] == "241:" && hasPolicyLookup(fields, table) {
				lookups++
			}
		}
		run := func(args ...string) error { return m.ipCmdFn(append([]string{family}, args...)...) }
		if install && !hasGuard {
			if err := run("rule", "add", "priority", "242", "fwmark", markHex, "unreachable"); err != nil {
				return err
			}
		}
		if install {
			if err := run("route", "replace", "default", "dev", iface, "table", table); err != nil {
				return err
			}
			if lookups == 0 {
				if err := run("rule", "add", "priority", "241", "fwmark", markHex, "lookup", table); err != nil {
					return err
				}
			} else {
				lookups--
			}
		}
		for ; lookups > 0; lookups-- {
			if err := run("rule", "del", "priority", "241", "fwmark", markHex, "lookup", table); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *TunnelManager) stopRuntimeProfile(path string) error {
	if err := m.clearRuntimeFile(path); err != nil {
		return err
	}
	name := filepath.Base(path)
	iface := strings.TrimSuffix(name, ".conf")
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, p := range m.started {
		if p == path {
			m.started = append(m.started[:i], m.started[i+1:]...)
			break
		}
	}
	delete(m.ifaceMark, iface)
	delete(m.ifaceTable, iface)
	delete(m.startedAt, iface)
	delete(m.runningMeta, name)
	if m.primaryCfg == name {
		m.primaryCfg = ""
	}
	return nil
}
