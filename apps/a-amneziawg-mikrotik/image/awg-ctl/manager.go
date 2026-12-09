package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ipv6FallbackMetric = "32760" // Kernel IPv6 device routes normally have metric 1024.
	probeTableBase     = 10000
	defaultCmdTimeout  = 25 * time.Second
	defaultShowTimeout = 5 * time.Second
	defaultIPTimeout   = 10 * time.Second
)

var validConfNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}\.conf$`)

type PeerStatus struct {
	PublicKey           string `json:"public_key"`
	Endpoint            string `json:"endpoint"`
	AllowedIPs          string `json:"allowed_ips"`
	LatestHandshakeUnix int64  `json:"latest_handshake_unix"`
	HandshakeAgeSec     int64  `json:"handshake_age_sec"`
	RxBytes             uint64 `json:"rx_bytes"`
	TxBytes             uint64 `json:"tx_bytes"`
	PersistentKeepalive string `json:"persistent_keepalive"`
}

type InterfaceStatus struct {
	Name       string       `json:"name"`
	PublicKey  string       `json:"public_key"`
	ListenPort int          `json:"listen_port"`
	Jc         string       `json:"jc"`
	Jmin       string       `json:"jmin"`
	Jmax       string       `json:"jmax"`
	S1         string       `json:"s1"`
	S2         string       `json:"s2"`
	H1         string       `json:"h1"`
	H2         string       `json:"h2"`
	H3         string       `json:"h3"`
	H4         string       `json:"h4"`
	Peers      []PeerStatus `json:"peers"`
}

type ConfigMeta struct {
	Name       string   `json:"name"`
	Interface  string   `json:"interface"`
	Active     bool     `json:"active"`
	Selected   bool     `json:"selected"`
	Primary    bool     `json:"primary"`
	Enabled    bool     `json:"enabled"`
	Disabled   bool     `json:"disabled,omitempty"`
	Priority   int      `json:"priority"`
	Table      string   `json:"table,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	ListenPort string   `json:"listen_port,omitempty"`
	Address    string   `json:"address,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
	HasPostUp  bool     `json:"has_postup"`
	HasTable   bool     `json:"has_table"`
	StartError string   `json:"start_error,omitempty"`
}

type TunnelManager struct {
	mu              sync.Mutex
	opMu            sync.Mutex
	srcDir          string
	runDir          string
	lanIface        string
	autoRoute       bool
	killSwitch      bool
	multiTunnel     bool
	allowHooks      bool
	order           []string
	disabled        map[string]bool
	started         []string
	primaryCfg      string
	ifaceTable      map[string]string
	ifaceMark       map[string]int
	startedAt       map[string]time.Time
	startErrors     map[string]string
	runningMeta     map[string]ConfigMeta
	healthMonitor   *FailoverMonitor
	applying        bool
	applyingOp      string
	logger          *RingLogger
	onChange        func()
	applyLocal      func() error
	disruptiveGuard func(bool) error
	ipCmdFn         func(args ...string) error
	runCmdFn        func(ctx context.Context, name string, args ...string) (string, error)
	cmdTimeout      time.Duration

	epMu            sync.Mutex
	cachedEndpoints []string
	endpointsAt     time.Time
}

func NewTunnelManager(srcDir, runDir, lanIface string, autoRoute, killSwitch bool, logger *RingLogger) *TunnelManager {
	return &TunnelManager{
		srcDir:      srcDir,
		runDir:      runDir,
		lanIface:    lanIface,
		autoRoute:   autoRoute,
		killSwitch:  killSwitch,
		multiTunnel: configValue("AWG_MULTI_TUNNEL", "off") == "on",
		allowHooks:  configValue("AWG_ALLOW_HOOKS", "off") == "on",
		disabled:    map[string]bool{},
		ifaceTable:  map[string]string{},
		ifaceMark:   map[string]int{},
		startedAt:   map[string]time.Time{},
		startErrors: map[string]string{},
		logger:      logger,
		cmdTimeout:  defaultCmdTimeout,
		runCmdFn:    defaultRunCmdFn,
		ipCmdFn: func(args ...string) error {
			ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
			defer cancel()
			out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
			if err != nil {
				msg := strings.TrimSpace(string(out))
				if msg != "" {
					return fmt.Errorf("ip %s: %s (%w)", strings.Join(args, " "), msg, err)
				}
				return fmt.Errorf("ip %s: %w", strings.Join(args, " "), err)
			}
			return nil
		},
	}
}

func (m *TunnelManager) LanIface() string {
	return m.lanIface
}

func (m *TunnelManager) SetRuntimeOptions(autoRoute, killSwitch, multiTunnel bool) {
	m.mu.Lock()
	m.autoRoute = autoRoute
	m.killSwitch = killSwitch
	m.multiTunnel = multiTunnel
	m.mu.Unlock()
}

// SetAllowHooks updates whether .conf uploads with PreUp/PostUp/PreDown/PostDown are allowed.
func (m *TunnelManager) SetAllowHooks(allow bool) {
	m.mu.Lock()
	m.allowHooks = allow
	m.mu.Unlock()
}

func (m *TunnelManager) SetTunnelPlan(order, disabled []string) {
	m.mu.Lock()
	m.order = append([]string(nil), order...)
	dis := make(map[string]bool, len(disabled))
	for _, n := range disabled {
		n = strings.TrimSpace(n)
		if n != "" {
			dis[n] = true
		}
	}
	m.disabled = dis
	m.mu.Unlock()
}

func normalizeLF(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return s
}

var interfaceOnlyKeys = map[string]bool{
	"privatekey": true, "listenport": true, "fwmark": true,
	"address": true, "dns": true, "mtu": true, "table": true,
	"preup": true, "postup": true, "predown": true, "postdown": true,
	"saveconfig": true,
	"jc":         true, "jmin": true, "jmax": true,
	"s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true,
	"i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
}

// normalizeConfigSections moves [Interface]-only directives (such as PostUp,
// PostDown, Table, Address, DNS, MTU) back into [Interface] if they were pasted
// after a [Peer] header, preventing awg-quick from forwarding them to awg setconf.
func normalizeConfigSections(text string) string {
	lines := strings.Split(strings.TrimSuffix(normalizeLF(text), "\n"), "\n")
	var ifaceLines, restLines, misplaced []string
	section := ""
	seenIface := false

	for _, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			lowSec := strings.ToLower(trimmed)
			if lowSec == "[interface]" {
				if !seenIface {
					seenIface = true
					section = "interface"
					ifaceLines = append(ifaceLines, l)
					continue
				}
				section = "interface"
				continue
			}
			section = "other"
			restLines = append(restLines, l)
			continue
		}

		if section != "interface" && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if k, _, ok := strings.Cut(trimmed, "="); ok {
				key := strings.ToLower(strings.TrimSpace(k))
				if interfaceOnlyKeys[key] {
					misplaced = append(misplaced, l)
					continue
				}
			}
		}

		if section == "interface" {
			ifaceLines = append(ifaceLines, l)
		} else {
			restLines = append(restLines, l)
		}
	}

	if !seenIface {
		return normalizeLF(text)
	}
	var out []string
	out = append(out, ifaceLines...)
	out = append(out, misplaced...)
	out = append(out, restLines...)
	return normalizeLF(strings.Join(out, "\n"))
}

func (m *TunnelManager) ListConfigs() ([]ConfigMeta, error) {
	return m.listConfigs(false)
}

func (m *TunnelManager) listConfigs(requireInterfaces bool) ([]ConfigMeta, error) {
	profiles, err := storedTunnelProfiles(m.srcDir)
	if err != nil {
		return nil, err
	}
	if len(profiles) == 0 {
		return nil, nil
	}
	activeSet := map[string]bool{}
	ifaces, err := m.ShowInterfaces()
	if err != nil && requireInterfaces {
		return nil, fmt.Errorf("read active tunnel interfaces: %w", err)
	}
	for _, i := range ifaces {
		activeSet[i.Name] = true
	}

	m.mu.Lock()
	order := append([]string(nil), m.order...)
	disabled := make(map[string]bool, len(m.disabled))
	for k, v := range m.disabled {
		disabled[k] = v
	}
	primaryCfg := m.primaryCfg
	ifaceTable := make(map[string]string, len(m.ifaceTable))
	for k, v := range m.ifaceTable {
		ifaceTable[k] = v
	}
	runningMeta := make(map[string]ConfigMeta, len(m.runningMeta))
	for k, v := range m.runningMeta {
		runningMeta[k] = v
	}
	startErrors := make(map[string]string, len(m.startErrors))
	for k, v := range m.startErrors {
		startErrors[k] = v
	}
	m.mu.Unlock()

	rank := make(map[string]int, len(order))
	for i, n := range order {
		rank[n] = i
	}

	selected := false
	var out []ConfigMeta
	for _, profile := range profiles {
		if !strings.Contains(profile.content, "[Interface]") {
			continue
		}
		meta := parseConfigMeta(profile.name, profile.content)
		if current, ok := runningMeta[profile.name]; ok && activeSet[meta.Interface] {
			meta = current
		}
		meta.Active = activeSet[meta.Interface]
		meta.Selected = profile.active
		selected = selected || profile.active
		meta.Disabled = disabled[profile.name] || containsRedactedWGKey(profile.content)
		meta.Enabled = !meta.Disabled
		meta.Table = ifaceTable[meta.Interface]
		meta.StartError = startErrors[profile.name]
		if primaryCfg != "" {
			meta.Primary = (profile.name == primaryCfg) && meta.Active
		} else {
			meta.Primary = meta.Selected && meta.Active
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, oki := rank[out[i].Name]
		rj, okj := rank[out[j].Name]
		if oki && okj && ri != rj {
			return ri < rj
		}
		if oki != okj {
			return oki
		}
		return out[i].Name < out[j].Name
	})
	prio := 1
	for idx := range out {
		if out[idx].Enabled {
			out[idx].Priority = prio
			prio++
		}
	}
	if !selected && len(out) > 0 {
		out[0].Selected = true
	}
	return out, nil
}

func isServerConfig(cfg ConfigMeta) bool {
	return strings.TrimSpace(cfg.ListenPort) != "" && strings.TrimSpace(cfg.Endpoint) == ""
}

// selectStartConfigs: by default only the selected/first enabled client profile runs
// alongside any enabled inbound server profiles (ListenPort without Endpoint).
// In Multi-Tunnel mode, all enabled configs start, with the active client profile placed FIRST (Primary -> table awg).
func selectStartConfigs(cfgs []ConfigMeta, active string, multi bool) []ConfigMeta {
	if len(cfgs) == 0 {
		return cfgs
	}
	enabled := make([]ConfigMeta, 0, len(cfgs))
	for _, c := range cfgs {
		if !c.Disabled {
			enabled = append(enabled, c)
		}
	}
	if len(enabled) == 0 {
		return nil
	}

	var primary *ConfigMeta
	for i := range enabled {
		if enabled[i].Name == active && !isServerConfig(enabled[i]) {
			primary = &enabled[i]
			break
		}
	}
	if primary == nil {
		for i := range enabled {
			if !isServerConfig(enabled[i]) {
				primary = &enabled[i]
				break
			}
		}
	}

	var ordered []ConfigMeta
	if primary != nil {
		ordered = append(ordered, *primary)
		if multi {
			for _, c := range enabled {
				if c.Name != primary.Name && !isServerConfig(c) {
					ordered = append(ordered, c)
				}
			}
		}
		for _, c := range enabled {
			if isServerConfig(c) {
				ordered = append(ordered, c)
			}
		}
		return ordered
	}

	if !multi {
		for _, c := range enabled {
			if c.Name == active {
				return []ConfigMeta{c}
			}
		}
		return enabled[:1]
	}
	for _, c := range enabled {
		if c.Name == active {
			ordered = append(ordered, c)
		}
	}
	for _, c := range enabled {
		if c.Name != active {
			ordered = append(ordered, c)
		}
	}
	return ordered
}

func (m *TunnelManager) GetActiveConfig() string {
	var active string
	err := withTunnelDB(m.srcDir, func(db *sql.DB) error {
		return db.QueryRow("SELECT active FROM tunnel_state WHERE id=1").Scan(&active)
	})
	if err != nil {
		m.logger.Logf("Cannot load selected profile: %v", err)
		return ""
	}
	return active
}

func (m *TunnelManager) SetActiveConfig(name string) error {
	if !validConfNameRe.MatchString(name) {
		return fmt.Errorf("invalid config filename %q", name)
	}
	return withTunnelDB(m.srcDir, func(db *sql.DB) error {
		result, err := db.Exec("UPDATE tunnel_state SET active=? WHERE id=1 AND EXISTS(SELECT 1 FROM tunnel_profiles WHERE name=?)", name, name)
		if err != nil {
			return err
		}
		return requireTunnelProfile(result, name)
	})
}

func (m *TunnelManager) setApplying(active bool, op string) {
	m.mu.Lock()
	m.applying = active
	m.applyingOp = op
	m.mu.Unlock()
}

// ApplyingState reports whether a tunnel lifecycle operation (start/stop/restart/switch)
// is currently in progress, along with its human-readable label.
func (m *TunnelManager) ApplyingState() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applying, m.applyingOp
}

func (m *TunnelManager) invalidateEndpointsCache() {
	m.epMu.Lock()
	m.endpointsAt = time.Time{}
	m.epMu.Unlock()
}

func (m *TunnelManager) ActivateConfig(name string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.activateConfigOp(name)
}

func (m *TunnelManager) activateConfigOp(name string) error {
	// Fast hot-switch in Multi-Tunnel mode when target interface is already UP
	m.mu.Lock()
	multi := m.multiTunnel
	hasStarted := len(m.started) > 0
	m.mu.Unlock()
	if multi && hasStarted {
		targetIface := strings.TrimSuffix(name, ".conf")
		if ifaces, err := m.ShowInterfaces(); err == nil {
			for _, ifc := range ifaces {
				if ifc.Name == targetIface {
					return m.switchPrimaryFastOp(name)
				}
			}
		}
	}
	return m.applyProfileOp(name, false)
}

// ApplySavedConfig sets name as active and reloads tunnels so edits in the saved .conf
// (such as Endpoint, keys, or AllowedIPs) take effect immediately.
func (m *TunnelManager) ApplySavedConfig(name string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.applyProfileOp(name, false)
}

// ApplySyncedConfig reloads tunnels after a subscription sync without stealing Primary
// from an already-selected active profile when Multi-Tunnel mode is enabled.
func (m *TunnelManager) ApplySyncedConfig(name string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.applyProfileOp(name, true)
}

// SwitchPrimaryFast switches Primary routing (table awg -> new interface) in <100ms
// without tearing down running tunnels in Multi-Tunnel / Hot-Standby mode.
func (m *TunnelManager) SwitchPrimaryFast(name string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.switchPrimaryFastOp(name)
}

// A fast swap changes only default routes. Prefix routes and explicit Table
// directives require the normal profile apply to reproduce the kernel state.
func canSwapDefaultRoutes(old, target ConfigMeta) bool {
	for _, cfg := range []ConfigMeta{old, target} {
		if cfg.HasTable || !slices.Contains(cfg.AllowedIPs, "0.0.0.0/0") {
			return false
		}
		for _, cidr := range cfg.AllowedIPs {
			if cidr != "0.0.0.0/0" && cidr != "::/0" {
				return false
			}
		}
	}
	return slices.Contains(old.AllowedIPs, "::/0") == slices.Contains(target.AllowedIPs, "::/0")
}

func (m *TunnelManager) switchPrimaryFastOp(name string) error {
	if !validConfNameRe.MatchString(name) {
		return fmt.Errorf("invalid config filename %q", name)
	}
	if _, err := m.ReadConfig(name); err != nil {
		return err
	}
	targetIface := strings.TrimSuffix(name, ".conf")
	m.mu.Lock()
	autoRoute := m.autoRoute
	killSwitch := m.killSwitch
	lanIface := m.lanIface
	ipCmd := m.ipCmdFn
	prevPrimary := m.primaryCfg
	oldMeta, oldManaged := m.runningMeta[prevPrimary]
	target, managed := m.runningMeta[name]
	disabled := m.disabled[name]
	m.mu.Unlock()
	if disabled || !managed {
		return fmt.Errorf("target %s is not a running, enabled profile", name)
	}
	if isServerConfig(target) {
		return fmt.Errorf("cannot use inbound WG server profile %s as primary egress tunnel", name)
	}
	if prevPrimary == name {
		return nil
	}
	if !oldManaged || autoRoute && (!canSwapDefaultRoutes(oldMeta, target)) {
		return m.applyProfileOp(name, false)
	}
	previousIface := strings.TrimSuffix(prevPrimary, ".conf")
	changed4, changed6 := false, false
	rollback := func(cause error) error {
		for _, family := range []struct {
			changed bool
			flag    []string
			prefix  string
		}{{changed6, []string{"-6"}, "::/0"}, {changed4, nil, "default"}} {
			if !family.changed {
				continue
			}
			args := append(family.flag, "route")
			if previousIface == "" {
				args = append(args, "del", family.prefix, "dev", targetIface)
			} else {
				args = append(args, "replace", family.prefix, "dev", previousIface)
			}
			if err := ipCmd(append(args, "table", "awg")...); err != nil {
				cause = errors.Join(cause, fmt.Errorf("restore %s route: %w", family.prefix, err))
			}
		}
		return cause
	}
	if autoRoute && ipCmd != nil {
		if err := ipCmd("route", "replace", "default", "dev", targetIface, "table", "awg"); err != nil {
			return err
		}
		changed4 = true
		if killSwitch {
			if err := ipCmd("route", "replace", "blackhole", "default", "table", "awg", "metric", "254"); err != nil {
				return rollback(err)
			}
		}
		if lanIface != "" {
			if err := m.syncPrimaryRulesForFamily(false); err != nil {
				return rollback(err)
			}
		}
		if isRuntimeIPv6Active() && slices.Contains(target.AllowedIPs, "::/0") {
			if err := ipCmd("-6", "route", "replace", "::/0", "dev", targetIface, "table", "awg"); err != nil {
				return rollback(fmt.Errorf("replace IPv6 primary route: %w", err))
			}
			changed6 = true
			if killSwitch {
				if err := m.ensureIPv6Fallback(); err != nil {
					return rollback(err)
				}
			}
			if lanIface != "" {
				if err := m.syncPrimaryRulesForFamily(true); err != nil {
					return rollback(err)
				}
			}
		}
	}

	m.mu.Lock()
	oldTable := maps.Clone(m.ifaceTable)
	m.primaryCfg = name
	if m.ifaceTable == nil {
		m.ifaceTable = map[string]string{}
	}
	for k, v := range m.ifaceTable {
		if v == "awg" && k != targetIface {
			// Clear stale "awg" label from previous primary; its own probe table remains active
			delete(m.ifaceTable, k)
		}
	}
	m.ifaceTable[targetIface] = "awg"
	m.mu.Unlock()
	var err error
	if m.applyLocal != nil {
		err = m.applyLocal()
	}
	if err == nil {
		err = m.commitFastPrimary(name)
	}
	if err != nil {
		m.mu.Lock()
		m.primaryCfg, m.ifaceTable = prevPrimary, oldTable
		m.mu.Unlock()
		err = rollback(err)
		if m.applyLocal != nil {
			err = errors.Join(err, m.applyLocal())
		}
		return err
	}
	m.logger.Logf("Primary tunnel fast-switched to %s (iface=%s)", name, targetIface)
	if m.onChange != nil {
		go m.onChange()
	}
	return nil
}

func (m *TunnelManager) PrimaryInterface() string {
	ifaces, err := m.ShowInterfaces()
	if err != nil || len(ifaces) == 0 {
		return ""
	}
	up := make(map[string]bool, len(ifaces))
	for _, i := range ifaces {
		up[i.Name] = true
	}
	m.mu.Lock()
	pcfg := m.primaryCfg
	m.mu.Unlock()
	if pcfg != "" {
		pifc := strings.TrimSuffix(pcfg, ".conf")
		if up[pifc] {
			return pifc
		}
	}
	return ""
}

func (m *TunnelManager) ProbeMarkForInterface(iface string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if mk := m.ifaceMark[iface]; mk != 0 {
		return mk
	}
	if tbl := m.ifaceTable[iface]; tbl == "awg" {
		return ProxyDNSFwmark
	}
	return 0
}

// IngressInterfaces returns running inbound WireGuard/AWG server interfaces
// whose packets should pass through PolicyEngine and primary egress routing.
func (m *TunnelManager) IngressInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var ifaces []string
	for name, cfg := range m.runningMeta {
		if name == m.primaryCfg || cfg.HasTable || !isServerConfig(cfg) {
			continue
		}
		ifc := strings.TrimSpace(cfg.Interface)
		if ifc == "" || ifc == m.lanIface {
			continue
		}
		ifaces = append(ifaces, ifc)
	}
	slices.Sort(ifaces)
	return ifaces
}

func (m *TunnelManager) ruleIngressInterfaces() []string {
	var out []string
	seen := map[string]bool{}
	if m.lanIface != "" {
		out = append(out, m.lanIface)
		seen[m.lanIface] = true
	}
	for _, ifc := range m.IngressInterfaces() {
		if !seen[ifc] {
			seen[ifc] = true
			out = append(out, ifc)
		}
	}
	return out
}

// IngressPrefixes returns masked interface and peer CIDRs for running server tunnels
// so policy tables throw them back to main instead of routing replies out WAN/VPN.
func (m *TunnelManager) IngressPrefixes() (v4, v6 []netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	add := func(raw string) {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.IsValid() || p.Bits() == 0 {
			return
		}
		p = p.Masked()
		if seen[p] {
			return
		}
		seen[p] = true
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	for name, cfg := range m.runningMeta {
		if name == m.primaryCfg || cfg.HasTable || !isServerConfig(cfg) {
			continue
		}
		for _, part := range strings.Split(cfg.Address, ",") {
			add(part)
		}
		for _, cidr := range cfg.AllowedIPs {
			add(cidr)
		}
	}
	return v4, v6
}

func (m *TunnelManager) InterfaceStartedAt(iface string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startedAt[iface]
}

func (m *TunnelManager) DetectConflicts(cfgs []ConfigMeta) []string {
	var warnings []string
	ports := map[string]string{}
	addrs := map[string]string{}
	eps := map[string]string{}
	for _, c := range cfgs {
		if c.Disabled {
			continue
		}
		if c.ListenPort != "" && c.ListenPort != "0" {
			if prev, ok := ports[c.ListenPort]; ok {
				warnings = append(warnings, fmt.Sprintf("Одинаковый ListenPort %s в %s и %s — в Multi-Tunnel один не запустится", c.ListenPort, prev, c.Name))
			} else {
				ports[c.ListenPort] = c.Name
			}
		}
		if c.Address != "" {
			ipOnly := strings.Split(strings.TrimSpace(c.Address), ",")[0]
			if prev, ok := addrs[ipOnly]; ok {
				warnings = append(warnings, fmt.Sprintf("Совпадает локальный Address (%s) у %s и %s", ipOnly, prev, c.Name))
			} else {
				addrs[ipOnly] = c.Name
			}
		}
		if c.Endpoint != "" {
			if prev, ok := eps[c.Endpoint]; ok {
				warnings = append(warnings, fmt.Sprintf("Одинаковый Endpoint %s в %s и %s (если отказ провайдера/сервера, упадут оба)", c.Endpoint, prev, c.Name))
			} else {
				eps[c.Endpoint] = c.Name
			}
		}
	}
	return warnings
}

func parseConfigMeta(name, text string) ConfigMeta {
	meta := ConfigMeta{
		Name:      name,
		Interface: strings.TrimSuffix(name, ".conf"),
		Enabled:   true,
	}
	for _, line := range strings.Split(normalizeLF(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "address":
			meta.Address = val
		case "listenport":
			meta.ListenPort = val
		case "endpoint":
			meta.Endpoint = val
		case "dns":
			for _, part := range strings.Split(val, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					meta.DNS = append(meta.DNS, p)
				}
			}
		case "allowedips":
			for _, part := range strings.Split(val, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					meta.AllowedIPs = append(meta.AllowedIPs, p)
				}
			}
		case "postup":
			meta.HasPostUp = true
		case "table":
			meta.HasTable = true
		}
	}
	return meta
}

func (m *TunnelManager) ReadConfig(name string) (string, error) {
	if !validConfNameRe.MatchString(name) {
		return "", fmt.Errorf("invalid config filename %q (allowed: [a-zA-Z0-9_-]{1,15}.conf)", name)
	}
	var content string
	err := withTunnelDB(m.srcDir, func(db *sql.DB) error {
		return db.QueryRow("SELECT content FROM tunnel_profiles WHERE name=?", name).Scan(&content)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("profile %s: %w", name, os.ErrNotExist)
	}
	return content, err
}

// ExtractConfigHooks returns unique awg-quick/wg-quick lifecycle hook keys found in a config.
func ExtractConfigHooks(content string) []string {
	seen := map[string]bool{}
	var found []string
	for _, rawLine := range strings.Split(normalizeLF(content), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		lower := strings.ToLower(key)
		switch lower {
		case "preup", "postup", "predown", "postdown":
			if !seen[lower] {
				seen[lower] = true
				found = append(found, key)
			}
		}
	}
	return found
}

// ValidateConfig performs fast structural validation on a WireGuard/AmneziaWG .conf
// before saving so malformed entries (such as Endpoint = ip:port:port) fail immediately
// instead of hanging awg-quick/awg setconf DNS retries.
func ValidateConfig(content string) error {
	clean := normalizeLF(content)
	hasInterface := false
	for i, rawLine := range strings.Split(clean, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if end := strings.IndexByte(line, ']'); end > 1 {
				if strings.EqualFold(strings.TrimSpace(line[1:end]), "Interface") {
					hasInterface = true
				}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		ln := i + 1
		switch key {
		case "endpoint":
			if err := validateEndpoint(val); err != nil {
				return fmt.Errorf("line %d: %w", ln, err)
			}
		case "listenport", "mtu":
			if val != "" {
				minVal := 1
				if key == "mtu" {
					minVal = 68
				}
				n, err := strconv.Atoi(val)
				if err != nil || n < minVal || n > 65535 {
					return fmt.Errorf("line %d: invalid %s %q (must be %d..65535)", ln, strings.TrimSpace(k), val, minVal)
				}
			}
		case "address", "allowedips":
			if val != "" {
				if err := validateCIDRList(strings.TrimSpace(k), val); err != nil {
					return fmt.Errorf("line %d: %w", ln, err)
				}
			}
		}
	}
	if !hasInterface {
		return fmt.Errorf("config must contain [Interface] section")
	}
	return nil
}

func validateEndpoint(val string) error {
	if val == "" {
		return fmt.Errorf("Endpoint must not be empty")
	}
	if strings.ContainsAny(val, " \t") {
		return fmt.Errorf("invalid Endpoint %q: unexpected whitespace", val)
	}
	host, portStr, err := net.SplitHostPort(val)
	if err != nil || host == "" {
		return fmt.Errorf("invalid Endpoint %q: expected host:port or [ipv6]:port (e.g. 1.2.3.4:51820)", val)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid Endpoint %q: port %q must be 1..65535", val, portStr)
	}
	return nil
}

func validateCIDRList(field, val string) error {
	for _, p := range strings.Split(val, ",") {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if _, err := netip.ParsePrefix(item); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(item); err == nil {
			continue
		}
		return fmt.Errorf("invalid %s entry %q (expected IP or CIDR)", field, item)
	}
	return nil
}

func (m *TunnelManager) SaveConfig(name, content string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.saveConfigOp(name, content)
}

func (m *TunnelManager) saveConfigOp(name, content string) error {
	if !validConfNameRe.MatchString(name) {
		return fmt.Errorf("invalid config filename %q (allowed: [a-zA-Z0-9_-]{1,15}.conf)", name)
	}
	clean := normalizeLF(content)
	if err := ValidateConfig(clean); err != nil {
		return err
	}
	if hooks := ExtractConfigHooks(clean); len(hooks) > 0 {
		m.mu.Lock()
		allowHooks := m.allowHooks
		m.mu.Unlock()
		if !allowHooks {
			return fmt.Errorf("shell hooks (%s) in .conf are disabled by security policy (enable allow_config_hooks in Settings)", strings.Join(hooks, ", "))
		}
	}
	if err := withTunnelDB(m.srcDir, func(db *sql.DB) error {
		_, err := db.Exec("INSERT INTO tunnel_profiles(name, content) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET content=excluded.content", name, clean)
		return err
	}); err != nil {
		return err
	}
	m.invalidateEndpointsCache()
	return nil
}

func (m *TunnelManager) DeleteConfig(name string) error {
	if !validConfNameRe.MatchString(name) {
		return fmt.Errorf("invalid config filename %q", name)
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.setApplying(true, "Удаление "+name)
	defer m.setApplying(false, "")

	if err := m.checkRuntimeDirectory(); err != nil {
		return err
	}
	if _, err := m.ReadConfig(name); err != nil {
		return err
	}
	if err := m.setDisruptiveGuard(true); err != nil {
		return err
	}
	if err := m.stopRuntimeProfile(filepath.Join(m.runDir, name)); err != nil {
		return err
	}
	err := deleteTunnelProfile(m.srcDir, name)
	m.mu.Lock()
	delete(m.startErrors, name)
	m.mu.Unlock()
	if m.applyLocal != nil {
		err = errors.Join(err, m.applyLocal())
	}

	if err == nil {
		err = m.setDisruptiveGuard(false)
	}
	m.invalidateEndpointsCache()
	if m.onChange != nil {
		go m.onChange()
	}
	return err
}

func isRuntimeIPv6Active() bool {
	if strings.EqualFold(configValue("AWG_ENABLE_IPV6", "on"), "off") {
		return false
	}
	if data, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			return false
		}
	}
	return true
}

// sanitizeRuntimeConfig prepares a config for awg-quick so IPv6 requirements are satisfied:
//   - When IPv6 is enabled and the config uses IPv6 (Address/AllowedIPs), any MTU < 1280
//     is raised to 1280 because Linux tears down IPv6 below IPV6_MIN_MTU (RFC 8200),
//     causing `ip -6 route add ::/0` to fail with ENODEV ("No such device" / exit status 2).
//   - When IPv6 is disabled, IPv6 entries are stripped from Address/AllowedIPs/DNS in the
//     runtime copy so dual-stack configs still work in IPv4-only containers.
func sanitizeRuntimeConfig(text string, ipv6Enabled bool) (string, []string) {
	lines := strings.Split(strings.TrimSuffix(normalizeLF(text), "\n"), "\n")
	hasV6 := false
	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "[") {
			continue
		}
		k, v, ok := strings.Cut(trim, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if (key == "address" || key == "allowedips") && strings.Contains(v, ":") {
			hasV6 = true
			break
		}
	}

	var out []string
	var notices []string
	sec := ""
	mtuClamped := false
	v6Stripped := false

	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			sec = strings.ToLower(trim)
			out = append(out, raw)
			continue
		}
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			out = append(out, raw)
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			out = append(out, raw)
			continue
		}
		keyRaw := strings.TrimSpace(k)
		key := strings.ToLower(keyRaw)
		val := strings.TrimSpace(v)

		if !ipv6Enabled && (key == "address" || key == "allowedips" || key == "dns") && strings.Contains(val, ":") {
			var kept []string
			for _, part := range strings.Split(val, ",") {
				item := strings.TrimSpace(part)
				if item == "" || strings.Contains(item, ":") {
					continue
				}
				kept = append(kept, item)
			}
			v6Stripped = true
			if len(kept) == 0 {
				continue
			}
			out = append(out, fmt.Sprintf("%s = %s", keyRaw, strings.Join(kept, ", ")))
			continue
		}

		if ipv6Enabled && hasV6 && sec == "[interface]" && key == "mtu" {
			if mtuNum, err := strconv.Atoi(val); err == nil && mtuNum > 0 && mtuNum < 1280 {
				out = append(out, fmt.Sprintf("%s = 1280", keyRaw))
				if !mtuClamped {
					mtuClamped = true
					notices = append(notices, fmt.Sprintf("MTU %d < 1280 is incompatible with IPv6 (RFC 8200 min 1280); raised runtime MTU to 1280", mtuNum))
				}
				continue
			}
		}

		out = append(out, raw)
	}

	if v6Stripped {
		notices = append(notices, "IPv6 disabled in container; stripped IPv6 directives from runtime config")
	}
	return normalizeLF(strings.Join(out, "\n")), notices
}

func (m *TunnelManager) prepareRuntimeConfig(name, text, table string, primary bool) string {
	text = normalizeConfigSections(text)
	v6Active := isRuntimeIPv6Active()
	sanitized, notices := sanitizeRuntimeConfig(text, v6Active)
	for _, n := range notices {
		if m.logger != nil {
			m.logger.Logf("WARN %s: %s", name, n)
		}
	}
	return m.injectAutoRouteWithIPv6(sanitized, table, primary, v6Active)
}

func (m *TunnelManager) injectAutoRoute(text string, table string, primary bool) string {
	return m.injectAutoRouteWithIPv6(text, table, primary, isRuntimeIPv6Active())
}

func (m *TunnelManager) injectAutoRouteWithIPv6(text string, table string, primary, ipv6Enabled bool) string {
	text = normalizeConfigSections(text)
	m.mu.Lock()
	autoRoute, killSwitch := m.autoRoute, m.killSwitch
	m.mu.Unlock()
	if !autoRoute || m.lanIface == "" {
		return text
	}
	meta := parseConfigMeta("tmp.conf", text)
	if meta.HasTable {
		return text
	}
	if !primary && isServerConfig(meta) {
		return injectServerAutoRoute(text, meta, ipv6Enabled)
	}

	var lines []string
	lines = append(lines,
		"PostUp = iptables -t nat -C POSTROUTING -o %i -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o %i -j MASQUERADE",
		"PostDown = iptables -t nat -D POSTROUTING -o %i -j MASQUERADE || true",
		"PostUp = iptables -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"PostUp = iptables -C FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -A FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"PostDown = iptables -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true",
		"PostDown = iptables -D FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true",
	)
	if ipv6Enabled && slices.ContainsFunc(meta.AllowedIPs, func(cidr string) bool { return strings.Contains(cidr, ":") }) {
		lines = append(lines,
			"PostUp = ip6tables -t nat -C POSTROUTING -o %i -j MASQUERADE 2>/dev/null || ip6tables -t nat -A POSTROUTING -o %i -j MASQUERADE",
			"PostDown = ip6tables -t nat -D POSTROUTING -o %i -j MASQUERADE 2>/dev/null || true",
			"PostUp = ip6tables -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"PostUp = ip6tables -C FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -A FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"PostDown = ip6tables -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true",
			"PostDown = ip6tables -D FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true",
		)
	}
	if table != "" {
		lines = append(lines, "Table = "+table)
	}
	if primary {
		lines = append(lines,
			fmt.Sprintf("PostUp = ip rule add priority 300 from all iif %s lookup %s || true", m.lanIface, table),
			fmt.Sprintf("PostDown = ip rule del priority 300 from all iif %s lookup %s || true", m.lanIface, table),
		)
		if ipv6Enabled {
			lines = append(lines,
				fmt.Sprintf("PostUp = ip -6 rule add priority 300 from all iif %s lookup %s 2>/dev/null || true", m.lanIface, table),
				fmt.Sprintf("PostDown = ip -6 rule del priority 300 from all iif %s lookup %s 2>/dev/null || true", m.lanIface, table),
			)
		}
		if killSwitch {
			lines = append(lines,
				fmt.Sprintf("PostUp = ip route show table %s | grep -q \"blackhole\" || ip route add blackhole default table %s metric 254 || true", table, table),
			)
			if ipv6Enabled {
				lines = append(lines,
					fmt.Sprintf("PostUp = ip -6 route replace blackhole default table %s metric %s", table, ipv6FallbackMetric),
				)
			}
		}
	}

	block := strings.Join(lines, "\n")
	rawLines := strings.Split(normalizeLF(text), "\n")
	var out []string
	inserted := false
	for _, l := range rawLines {
		out = append(out, l)
		if !inserted && strings.TrimSpace(l) == "[Interface]" {
			out = append(out, block)
			inserted = true
		}
	}
	return strings.Join(out, "\n")
}

func injectServerAutoRoute(text string, meta ConfigMeta, ipv6Enabled bool) string {
	var lines []string
	lines = append(lines,
		"PostUp = iptables -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"PostUp = iptables -C FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -A FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		"PostDown = iptables -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true",
		"PostDown = iptables -D FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true",
	)
	hasV6 := strings.Contains(meta.Address, ":") || slices.ContainsFunc(meta.AllowedIPs, func(cidr string) bool { return strings.Contains(cidr, ":") })
	if ipv6Enabled && hasV6 {
		lines = append(lines,
			"PostUp = ip6tables -C FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -A FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"PostUp = ip6tables -C FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -A FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"PostDown = ip6tables -D FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true",
			"PostDown = ip6tables -D FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true",
		)
	}
	lines = append(lines, "Table = off")
	seen := map[string]bool{}
	for _, raw := range meta.AllowedIPs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.IsValid() || p.Bits() == 0 {
			continue
		}
		cidr := p.String()
		if seen[cidr] {
			continue
		}
		seen[cidr] = true
		if p.Addr().Is4() {
			lines = append(lines,
				fmt.Sprintf("PostUp = ip route replace %s dev %%i || true", cidr),
				fmt.Sprintf("PostDown = ip route del %s dev %%i 2>/dev/null || true", cidr),
			)
		} else if ipv6Enabled {
			lines = append(lines,
				fmt.Sprintf("PostUp = ip -6 route replace %s dev %%i 2>/dev/null || true", cidr),
				fmt.Sprintf("PostDown = ip -6 route del %s dev %%i 2>/dev/null || true", cidr),
			)
		}
	}
	block := strings.Join(lines, "\n")
	rawLines := strings.Split(normalizeLF(text), "\n")
	var out []string
	inserted := false
	for _, l := range rawLines {
		out = append(out, l)
		if !inserted && strings.TrimSpace(l) == "[Interface]" {
			out = append(out, block)
			inserted = true
		}
	}
	return strings.Join(out, "\n")
}

func (m *TunnelManager) StartAll() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	running := len(m.started) > 0
	m.mu.Unlock()
	if running {
		return nil
	}
	return m.applyTunnelPlan(m.GetActiveConfig(), "", true)
}

func (m *TunnelManager) checkRuntimeDirectory() error {
	sourceInfo, err := os.Stat(m.srcDir)
	if err != nil {
		return err
	}
	runtimeInfo, err := os.Stat(m.runDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if os.SameFile(sourceInfo, runtimeInfo) {
		return errors.New("runtime tunnel directory must differ from the persistent volume")
	}
	return nil
}

func (m *TunnelManager) startPlanOp(plan []BackupProfile) error {
	m.setApplying(true, "Запуск профилей")
	defer m.setApplying(false, "")

	if err := os.MkdirAll(m.runDir, 0o700); err != nil {
		return err
	}
	old, err := os.ReadDir(m.runDir)
	if err != nil {
		return err
	}
	for _, e := range old {
		if validConfNameRe.MatchString(e.Name()) {
			if err := m.clearRuntimeFile(filepath.Join(m.runDir, e.Name())); err != nil {
				return err
			}
		}
	}
	if len(plan) == 0 {
		m.logger.Logf("No tunnel profiles in SQLite; waiting for configuration via WebUI")
		return nil
	}

	m.mu.Lock()
	multi := m.multiTunnel
	autoRoute := m.autoRoute
	ipCmd := m.ipCmdFn
	m.started = nil
	m.runningMeta = make(map[string]ConfigMeta)
	m.primaryCfg = ""
	m.ifaceTable = map[string]string{}
	m.ifaceMark = map[string]int{}
	m.startedAt = map[string]time.Time{}
	m.startErrors = map[string]string{}
	m.mu.Unlock()

	var firstErr error
	startedCount := 0
	for _, profile := range plan {
		cfg := parseConfigMeta(profile.Name, profile.Content)
		m.setApplying(true, "Запуск "+cfg.Name)
		content := profile.Content
		isServer := isServerConfig(cfg)
		isPrimary := (startedCount == 0 && !isServer)
		probeNum := probeTableBase + startedCount
		table := "awg"
		if isServer {
			table = "off"
		} else if !isPrimary {
			table = strconv.Itoa(probeNum)
		}
		prepared := m.prepareRuntimeConfig(cfg.Name, normalizeLF(content), table, isPrimary)
		runPath := filepath.Join(m.runDir, cfg.Name)
		probeMark := 0
		if multi && ipCmd != nil && !isServer {
			probeMark = 0x201 + startedCount
			prepared = probeMarkComment + strconv.Itoa(probeMark) + "\n" + prepared
		}
		err := func() error {
			exists, err := interfaceExists(cfg.Interface)
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("interface %s is already in use", cfg.Interface)
			}
			if err := writePrivateFileAtomic(runPath, []byte(prepared)); err != nil {
				return err
			}
			m.logger.Logf("Starting %s (table=%s, primary=%v)...", cfg.Name, table, isPrimary)
			if err := m.runCmd("/usr/bin/awg-quick", "up", runPath); err != nil {
				return err
			}
			if autoRoute && isPrimary {
				if err := m.verifyPrimaryRoutes(cfg); err != nil {
					return err
				}
			}
			if probeMark != 0 {
				return m.setProbeRouting(cfg.Interface, probeMark, true)
			}
			return nil
		}()
		if err != nil {
			err = errors.Join(err, m.clearRuntimeFile(runPath))
			m.mu.Lock()
			m.startErrors[cfg.Name] = err.Error()
			m.mu.Unlock()
			m.logger.Logf("ERROR starting %s: %v", cfg.Name, err)
			firstErr = errors.Join(firstErr, fmt.Errorf("start %s: %w", cfg.Name, err))
			if !multi && isPrimary {
				break
			}
			continue
		}
		now := time.Now()

		m.mu.Lock()
		m.started = append(m.started, runPath)
		m.runningMeta[cfg.Name] = cfg
		m.startedAt[cfg.Interface] = now
		m.ifaceTable[cfg.Interface] = table
		if isPrimary {
			m.primaryCfg = cfg.Name
		}
		if probeMark != 0 {
			m.ifaceMark[cfg.Interface] = probeMark
		}
		m.mu.Unlock()
		if !isServer {
			startedCount++
		}
	}

	if autoRoute && m.lanIface != "" && m.ipCmdFn != nil {
		m.mu.Lock()
		pName := m.primaryCfg
		pMeta, hasPrimary := m.runningMeta[pName]
		m.mu.Unlock()
		if hasPrimary && !pMeta.HasTable {
			firstErr = errors.Join(firstErr, m.syncPrimaryRules(pMeta))
		}
	}

	return firstErr
}

func (m *TunnelManager) StopAll() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := m.setDisruptiveGuard(true); err != nil {
		return err
	}
	err := m.stopStartedOp()
	if m.applyLocal != nil {
		err = errors.Join(err, m.applyLocal())
	}
	if err == nil {
		err = m.setDisruptiveGuard(false)
	}
	if m.onChange != nil {
		go m.onChange()
	}
	return err
}

func (m *TunnelManager) stopStartedOp() error {
	m.setApplying(true, "Остановка туннелей")
	defer m.setApplying(false, "")

	m.mu.Lock()
	started := append([]string(nil), m.started...)
	m.mu.Unlock()
	var errs []error
	for i := len(started) - 1; i >= 0; i-- {
		if err := m.stopRuntimeProfile(started[i]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *TunnelManager) RestartAll() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.restartAllOp()
}

func (m *TunnelManager) restartAllOp() error {
	return m.applyTunnelPlan(m.GetActiveConfig(), "", false)
}

func (m *TunnelManager) runCmd(name string, args ...string) error {
	timeout := m.cmdTimeout
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}
	runner := m.runCmdFn
	if runner == nil {
		runner = defaultRunCmdFn
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := runner(ctx, name, args...)
	if filepath.Base(name) != "awg-quick" {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if line != "" {
				m.logger.Logf("%s: %s", filepath.Base(name), line)
			}
		}
	} else if err != nil {
		// awg-quick echoes hooks and can repeat malformed keys. Report known
		// error classes without publishing raw profile fragments to status.
		for _, symptom := range []string{"Key is not the correct length", "Unable to resolve endpoint", "RTNETLINK answers: File exists", "RTNETLINK answers: Network is unreachable", "Cannot find device", "Operation not permitted", "Configuration parsing error", "Address already in use"} {
			if strings.Contains(strings.ToLower(out), strings.ToLower(symptom)) {
				err = fmt.Errorf("%s: %w", symptom, err)
				break
			}
		}
	}
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s %s timed out after %s: %w", filepath.Base(name), strings.Join(args, " "), timeout, ctx.Err())
	}
	return err
}

func defaultRunCmdFn(ctx context.Context, name string, args ...string) (string, error) {
	// Write output to a regular file instead of a Go pipe so backgrounded
	// amneziawg-go daemons inheriting stdout/stderr do not block cmd.Run().
	logFile, err := os.CreateTemp("", "awg-cmd-*.log")
	if err != nil {
		return "", fmt.Errorf("create private command log: %w", err)
	}
	logPath := logFile.Name()
	defer os.Remove(logPath)

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			// Kill the whole process group only if ctx timed out / canceled mid-command.
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	runErr := cmd.Run()
	_ = logFile.Close()

	if data, readErr := os.ReadFile(logPath); readErr == nil {
		return string(data), runErr
	}
	return "", runErr
}

func (m *TunnelManager) ShowInterfaces() ([]InterfaceStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultShowTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/awg", "show", "all", "dump").Output()
	if err != nil {
		return nil, err
	}
	return parseAwgDump(string(out), time.Now().Unix()), nil
}

func parseAwgDump(raw string, nowUnix int64) []InterfaceStatus {
	byName := map[string]*InterfaceStatus{}
	var order []string

	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) >= 15 {
			name := fields[0]
			port, _ := strconv.Atoi(fields[3])
			st := &InterfaceStatus{
				Name:       name,
				PublicKey:  fields[2],
				ListenPort: port,
				Jc:         fields[4],
				Jmin:       fields[5],
				Jmax:       fields[6],
				S1:         fields[7],
				S2:         fields[8],
				H1:         fields[11],
				H2:         fields[12],
				H3:         fields[13],
				H4:         fields[14],
			}
			byName[name] = st
			order = append(order, name)
		} else if len(fields) == 9 {
			name := fields[0]
			st, ok := byName[name]
			if !ok {
				continue
			}
			hs, _ := strconv.ParseInt(fields[5], 10, 64)
			rx, _ := strconv.ParseUint(fields[6], 10, 64)
			tx, _ := strconv.ParseUint(fields[7], 10, 64)
			var age int64 = -1
			if hs > 0 && nowUnix >= hs {
				age = nowUnix - hs
			}
			st.Peers = append(st.Peers, PeerStatus{
				PublicKey:           fields[1],
				Endpoint:            fields[3],
				AllowedIPs:          fields[4],
				LatestHandshakeUnix: hs,
				HandshakeAgeSec:     age,
				RxBytes:             rx,
				TxBytes:             tx,
				PersistentKeepalive: fields[8],
			})
		}
	}

	out := make([]InterfaceStatus, 0, len(order))
	for _, n := range order {
		out = append(out, *byName[n])
	}
	return out
}

func (m *TunnelManager) ActiveDNSServers() []string {
	cfgs, err := m.ListConfigs()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	addFrom := func(c ConfigMeta) {
		for _, d := range c.DNS {
			host := d
			if _, _, err := net.SplitHostPort(d); err != nil {
				host = net.JoinHostPort(d, "53")
			}
			if !seen[host] {
				seen[host] = true
				out = append(out, host)
			}
		}
	}
	for _, c := range cfgs {
		if c.Primary || (c.Selected && c.Active) {
			addFrom(c)
		}
	}
	for _, c := range cfgs {
		if c.Active {
			addFrom(c)
		}
	}
	if len(out) == 0 {
		for _, c := range cfgs {
			if c.Selected {
				addFrom(c)
			}
		}
	}
	return out
}

func (m *TunnelManager) AllNonDefaultAllowedIPs() (map[string][]string, error) {
	if !m.opMu.TryLock() {
		return nil, errors.New("tunnel configuration is being applied; AllowedIPs snapshot deferred")
	}
	defer m.opMu.Unlock()
	cfgs, err := m.listConfigs(true)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, c := range cfgs {
		if !c.Active {
			continue
		}
		var cidrs []string
		for _, cidr := range c.AllowedIPs {
			if cidr == "0.0.0.0/0" || cidr == "::/0" || cidr == "0.0.0.0/1" || cidr == "128.0.0.0/1" {
				continue
			}
			if _, _, err := net.ParseCIDR(cidr); err == nil {
				cidrs = append(cidrs, cidr)
			}
		}
		if len(cidrs) > 0 {
			out[c.Interface] = cidrs
		}
	}
	return out, nil
}

// AllEndpoints returns cached WireGuard peer Endpoint strings across all configured tunnels.
func (m *TunnelManager) AllEndpoints() []string {
	m.epMu.Lock()
	if time.Since(m.endpointsAt) < 30*time.Second && m.endpointsAt != (time.Time{}) {
		out := append([]string(nil), m.cachedEndpoints...)
		m.epMu.Unlock()
		return out
	}
	m.epMu.Unlock()

	cfgs, err := m.ListConfigs()
	if err != nil {
		return nil
	}
	var eps []string
	seen := make(map[string]struct{}, len(cfgs))
	for _, c := range cfgs {
		ep := strings.TrimSpace(c.Endpoint)
		if ep == "" {
			continue
		}
		if _, ok := seen[ep]; ok {
			continue
		}
		seen[ep] = struct{}{}
		eps = append(eps, ep)
	}

	m.epMu.Lock()
	m.cachedEndpoints = eps
	m.endpointsAt = time.Now()
	out := append([]string(nil), eps...)
	m.epMu.Unlock()
	return out
}

func GenerateKeypair() (priv, pub, psk string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
	defer cancel()
	privB, err := exec.CommandContext(ctx, "/usr/bin/awg", "genkey").Output()
	if err != nil {
		return "", "", "", err
	}
	priv = strings.TrimSpace(string(privB))

	cmd := exec.CommandContext(ctx, "/usr/bin/awg", "pubkey")
	cmd.Stdin = strings.NewReader(priv + "\n")
	pubB, err := cmd.Output()
	if err != nil {
		return "", "", "", err
	}
	pub = strings.TrimSpace(string(pubB))

	pskB, err := exec.CommandContext(ctx, "/usr/bin/awg", "genpsk").Output()
	if err != nil {
		return "", "", "", err
	}
	psk = strings.TrimSpace(string(pskB))
	return priv, pub, psk, nil
}

func randRange(min, max int64) int64 {
	n, err := rand.Int(rand.Reader, big.NewInt(max-min+1))
	if err != nil {
		return min
	}
	return min + n.Int64()
}

type AwgParams struct {
	Jc   int64 `json:"jc"`
	Jmin int64 `json:"jmin"`
	Jmax int64 `json:"jmax"`
	S1   int64 `json:"s1"`
	S2   int64 `json:"s2"`
	H1   int64 `json:"h1"`
	H2   int64 `json:"h2"`
	H3   int64 `json:"h3"`
	H4   int64 `json:"h4"`
}

func RandomAwgParams() AwgParams {
	s1 := randRange(15, 150)
	s2 := randRange(15, 150)
	// Ensure S1+56 != S2 (AmneziaWG requirement)
	if s1+56 == s2 {
		s2 += 1
	}
	return AwgParams{
		Jc:   randRange(4, 8),
		Jmin: 50,
		Jmax: 1000,
		S1:   s1,
		S2:   s2,
		H1:   randRange(100000000, 2147483000),
		H2:   randRange(100000000, 2147483000),
		H3:   randRange(100000000, 2147483000),
		H4:   randRange(100000000, 2147483000),
	}
}
