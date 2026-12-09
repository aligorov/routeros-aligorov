package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The first profile is the verified primary. Keep the applied contents independently
// of editable drafts, including when an operator edits the currently running profile.
const confirmedTunnelsKey = "tunnels-confirmed"
const recoveringTunnelsKey = "tunnels-recovering"

func (m *TunnelManager) desiredTunnelPlan(primary, required string) ([]BackupProfile, error) {
	configs, err := m.ListConfigs()
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	multi, allowHooks := m.multiTunnel, m.allowHooks
	m.mu.Unlock()
	var plan []BackupProfile
	found := required == ""
	for _, cfg := range selectStartConfigs(configs, primary, multi) {
		content, err := m.ReadConfig(cfg.Name)
		if err != nil {
			return nil, err
		}
		if !allowHooks && len(ExtractConfigHooks(content)) != 0 {
			return nil, fmt.Errorf("profile %s contains disabled shell hooks", cfg.Name)
		}
		plan = append(plan, BackupProfile{Name: cfg.Name, Content: content})
		found = found || cfg.Name == required
	}
	if !found {
		return nil, fmt.Errorf("profile %s is missing or disabled", required)
	}
	return plan, nil
}

func tunnelCheckpoint(dir string) (profiles []BackupProfile, pending bool, err error) {
	err = withTunnelDB(dir, func(db *sql.DB) error {
		var data []byte
		err := db.QueryRow("SELECT value, EXISTS(SELECT 1 FROM config_records WHERE name=?) FROM config_records WHERE name=?", recoveringTunnelsKey, confirmedTunnelsKey).Scan(&data, &pending)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(data, &profiles)
	})
	return
}

func writeConfirmedTunnels(tx *sql.Tx, plan []BackupProfile) error {
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO config_records(name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value WHERE value<>excluded.value", confirmedTunnelsKey, raw)
	return err
}

func (m *TunnelManager) commitTunnelPlan(plan []BackupProfile) error {
	return withTunnelDB(m.srcDir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if len(plan) > 0 {
			result, err := tx.Exec("UPDATE tunnel_state SET active=? WHERE id=1 AND EXISTS(SELECT 1 FROM tunnel_profiles WHERE name=?)", plan[0].Name, plan[0].Name)
			if err != nil {
				return err
			}
			if err := requireTunnelProfile(result, plan[0].Name); err != nil {
				return err
			}
		}
		if err := writeConfirmedTunnels(tx, plan); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM config_records WHERE name=?", recoveringTunnelsKey); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func removeConfirmedProfile(tx *sql.Tx, name string) error {
	var data []byte
	err := tx.QueryRow("SELECT value FROM config_records WHERE name=?", confirmedTunnelsKey).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var plan []BackupProfile
	if err := json.Unmarshal(data, &plan); err != nil {
		return err
	}
	for i, p := range plan {
		if p.Name == name {
			return writeConfirmedTunnels(tx, append(plan[:i], plan[i+1:]...))
		}
	}
	return nil
}

// Resolve the complete plan before stopping anything. On a process interruption
// the next startup can recover from the durable checkpoint without retrying the draft.
func (m *TunnelManager) setDisruptiveGuard(enabled bool) error {
	if m.disruptiveGuard == nil {
		return nil
	}
	return m.disruptiveGuard(enabled)
}

func (m *TunnelManager) applyTunnelPlan(primary, required string, boot bool) error {
	if err := m.checkRuntimeDirectory(); err != nil {
		return err
	}
	old, pending, err := tunnelCheckpoint(m.srcDir)
	if err != nil {
		return err
	}
	m.mu.Lock()
	recovery := make([]BackupProfile, 0, len(old))
	for _, p := range old {
		if !m.disabled[p.Name] && (m.allowHooks || len(ExtractConfigHooks(p.Content)) == 0) {
			recovery = append(recovery, p)
		}
	}
	multi := m.multiTunnel
	m.mu.Unlock()
	if !multi && len(recovery) > 1 {
		kept := make([]BackupProfile, 0, len(recovery))
		hasClient := false
		for _, p := range recovery {
			if isServerConfig(parseConfigMeta(p.Name, p.Content)) {
				kept = append(kept, p)
				continue
			}
			if !hasClient {
				kept = append(kept, p)
				hasClient = true
			}
		}
		recovery = kept
	}
	useCheckpoint := boot && pending && len(recovery) > 0
	plan := recovery
	if useCheckpoint {
		m.logger.Logf("Recovering last confirmed tunnel configuration after interrupted or failed apply")
	} else {
		plan, err = m.desiredTunnelPlan(primary, required)
		if err != nil {
			return err
		}
	}
	if len(recovery) > 0 && !pending {
		if err := writeConfigRecord(m.srcDir, recoveringTunnelsKey, []byte("1")); err != nil {
			return err
		}
	}
	defer func() {
		m.invalidateEndpointsCache()
		if m.onChange != nil {
			go m.onChange()
		}
	}()
	if err := m.setDisruptiveGuard(true); err != nil {
		return err
	}
	if err := m.stopStartedOp(); err != nil {
		return fmt.Errorf("stop before tunnel apply: %w", err)
	}
	err = m.startPlanOp(plan)
	if m.applyLocal != nil {
		err = errors.Join(err, m.applyLocal())
	}
	if err == nil && useCheckpoint {
		// An explicit Apply is needed to replace the rejected draft.
		return m.setDisruptiveGuard(false)
	}
	if err == nil {
		err = m.commitTunnelPlan(plan)
	}
	if err == nil {
		return m.setDisruptiveGuard(false)
	}
	if len(recovery) == 0 || useCheckpoint {
		stopErr := m.stopStartedOp()
		if m.applyLocal != nil {
			stopErr = errors.Join(stopErr, m.applyLocal())
		}
		return errors.Join(err, stopErr)
	}
	m.mu.Lock()
	rejected := m.startErrors
	m.mu.Unlock()
	if stopErr := m.stopStartedOp(); stopErr != nil {
		return errors.Join(err, fmt.Errorf("stop before recovery: %w", stopErr))
	}
	restoreErr := m.startPlanOp(recovery)
	if m.applyLocal != nil {
		restoreErr = errors.Join(restoreErr, m.applyLocal())
	}
	m.mu.Lock()
	for name, msg := range rejected {
		m.startErrors[name] = msg
	}
	m.mu.Unlock()
	if restoreErr != nil {
		return errors.Join(err, fmt.Errorf("restore last confirmed tunnels: %w", restoreErr))
	}
	return errors.Join(fmt.Errorf("last confirmed primary %s restored after apply failed: %w", recovery[0].Name, err), m.setDisruptiveGuard(false))
}

func (m *TunnelManager) applyProfileOp(name string, keepPrimary bool) error {
	if !validConfNameRe.MatchString(name) {
		return fmt.Errorf("invalid profile name %q", name)
	}
	primary := name
	m.mu.Lock()
	multi := m.multiTunnel
	m.mu.Unlock()
	if keepPrimary && multi {
		if current := m.GetActiveConfig(); current != "" {
			primary = current
		}
	}
	return m.applyTunnelPlan(primary, name, false)
}

// Keep the fallback below the kernel's metric-1024 IPv6 route, including on
// upgrades from a controller that installed a higher-priority blackhole.
func (m *TunnelManager) ensureIPv6Fallback() error {
	if err := m.ipCmdFn("-6", "route", "replace", "blackhole", "default", "table", "awg", "metric", ipv6FallbackMetric); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
	defer cancel()
	out, err := m.runCmdFn(ctx, "ip", "-6", "route", "show", "table", "awg", "type", "blackhole", "exact", "::/0")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "blackhole default ") && strings.Contains(" "+line+" ", " metric 254 ") {
			return m.ipCmdFn("-6", "route", "del", "blackhole", "default", "table", "awg", "metric", "254")
		}
	}
	return nil
}

// Confirm the kernel installed the default routes requested by this primary.
// A split-tunnel or operator-managed Table has no such default-route contract.
func (m *TunnelManager) verifyPrimaryRoutes(cfg ConfigMeta) error {
	if cfg.HasTable || isServerConfig(cfg) || m.lanIface == "" || m.ipCmdFn == nil {
		return nil
	}
	m.mu.Lock()
	kill := m.killSwitch
	m.mu.Unlock()
	if kill && isRuntimeIPv6Active() {
		if err := m.ensureIPv6Fallback(); err != nil {
			return fmt.Errorf("protect IPv6 primary table: %w", err)
		}
	}
	for _, cidr := range cfg.AllowedIPs {
		var args []string
		switch cidr {
		case "0.0.0.0/0":
		case "::/0":
			if !isRuntimeIPv6Active() {
				continue
			}
			args = []string{"-6"}
		default:
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultShowTimeout)
		out, err := m.runCmdFn(ctx, "ip", append(args, "route", "show", "table", "awg", "exact", cidr, "dev", cfg.Interface)...)
		cancel()
		if err != nil {
			return fmt.Errorf("verify route %s via %s: %w", cidr, cfg.Interface, err)
		}
		if strings.TrimSpace(out) == "" {
			return fmt.Errorf("missing route %s via %s in table awg", cidr, cfg.Interface)
		}
		if err := m.syncPrimaryRulesForFamily(len(args) > 0); err != nil {
			return err
		}
	}
	return nil
}

func (m *TunnelManager) saveAndApplyConfig(name, content string, apply, keepPrimary bool) (saveErr, applyErr error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := m.saveConfigOp(name, content); err != nil {
		return err, nil
	}
	if !apply {
		return nil, nil
	}
	return nil, m.applyProfileOp(name, keepPrimary)
}

func (m *TunnelManager) commitFastPrimary(name string) error {
	return withTunnelDB(m.srcDir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var raw []byte
		err = tx.QueryRow("SELECT value FROM config_records WHERE name=?", confirmedTunnelsKey).Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if raw != nil {
			var profiles []BackupProfile
			if err := json.Unmarshal(raw, &profiles); err != nil {
				return err
			}
			for i, p := range profiles {
				if p.Name == name {
					copy(profiles[1:i+1], profiles[:i])
					profiles[0] = p
					if err := writeConfirmedTunnels(tx, profiles); err != nil {
						return err
					}
					break
				}
			}
		}
		result, err := tx.Exec("UPDATE tunnel_state SET active=? WHERE id=1 AND EXISTS(SELECT 1 FROM tunnel_profiles WHERE name=?)", name, name)
		if err != nil {
			return err
		}
		if err := requireTunnelProfile(result, name); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func (m *TunnelManager) PrimaryPathHealthy(maxAge int64) (string, error) {
	m.mu.Lock()
	primary := strings.TrimSuffix(m.primaryCfg, ".conf")
	started := m.startedAt[primary]
	monitor := m.healthMonitor
	m.mu.Unlock()
	if primary == "" {
		return "", errors.New("no running primary interface")
	}
	show := m.ShowInterfaces
	if monitor != nil && monitor.ifacesFn != nil {
		show = monitor.ifacesFn
	}
	ifaces, err := show()
	if err != nil {
		return primary, fmt.Errorf("read primary status: %w", err)
	}
	var live *InterfaceStatus
	for i := range ifaces {
		if ifaces[i].Name == primary {
			live = &ifaces[i]
			break
		}
	}
	if live == nil {
		return primary, errors.New("primary interface is down")
	}
	if maxAge <= 0 {
		if configured, err := strconv.ParseInt(configValue("AWG_HEALTH_MAX_HANDSHAKE_SEC", "0"), 10, 64); err == nil && configured > 0 {
			maxAge = configured
		} else if monitor != nil && monitor.settings != nil {
			st := monitor.settings.Get()
			maxAge = int64(st.FailoverHandshakeMaxAge)
			monitor.mu.Lock()
			h, ok := monitor.health[primary+".conf"]
			monitor.mu.Unlock()
			age := time.Since(time.Unix(h.LastCheckAt, 0))
			if ok && h.Running && h.ProbeOK != nil && h.LastCheckAt >= started.Unix() && age >= 0 && age < time.Duration(2*st.FailoverIntervalSec)*time.Second {
				if *h.ProbeOK {
					return primary, nil
				}
				return primary, errors.New("primary tunnel probe failed")
			}
		}
	}
	if maxAge <= 0 {
		maxAge = 190
	}
	for _, peer := range live.Peers {
		if peer.LatestHandshakeUnix > 0 && peer.HandshakeAgeSec >= 0 && peer.HandshakeAgeSec <= maxAge {
			return primary, nil
		}
	}
	return primary, errors.New("primary handshake stale or missing")
}

func (m *TunnelManager) ensurePrimaryRule(ipv6 bool, lan string) error {
	var family []string
	if ipv6 {
		family = []string{"-6"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
	defer cancel()
	out, err := m.runCmdFn(ctx, "ip", append(family, "rule", "show", "priority", "300")...)
	if err != nil {
		return fmt.Errorf("inspect primary routing rule: %w", err)
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "iif" && fields[4] == lan && fields[5] == "lookup" && (fields[6] == "awg" || fields[6] == "103") {
			return nil
		}
	}
	return m.ipCmdFn(append(family, "rule", "add", "priority", "300", "from", "all", "iif", lan, "lookup", "awg")...)
}

func (m *TunnelManager) syncPrimaryRules(primaryCfg ConfigMeta) error {
	var errs []error
	for _, cidr := range primaryCfg.AllowedIPs {
		switch cidr {
		case "0.0.0.0/0":
			errs = append(errs, m.syncPrimaryRulesForFamily(false))
		case "::/0":
			if isRuntimeIPv6Active() {
				errs = append(errs, m.syncPrimaryRulesForFamily(true))
			}
		}
	}
	return errors.Join(errs...)
}

func (m *TunnelManager) syncPrimaryRulesForFamily(ipv6 bool) error {
	var family []string
	if ipv6 {
		family = []string{"-6"}
	}
	desired := m.ruleIngressInterfaces()
	desiredSet := make(map[string]bool, len(desired))
	for _, ifc := range desired {
		desiredSet[ifc] = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultIPTimeout)
	out, err := m.runCmdFn(ctx, "ip", append(family, "rule", "show", "priority", "300")...)
	cancel()
	if err != nil {
		return fmt.Errorf("inspect primary routing rules: %w", err)
	}

	present := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 7 && fields[1] == "from" && fields[2] == "all" && fields[3] == "iif" && fields[5] == "lookup" && (fields[6] == "awg" || fields[6] == "103") {
			ifc := fields[4]
			if desiredSet[ifc] {
				present[ifc] = true
				continue
			}
			_ = m.ipCmdFn(append(family, "rule", "del", "priority", "300", "from", "all", "iif", ifc, "lookup", fields[6])...)
		}
	}
	for _, ifc := range desired {
		if present[ifc] {
			continue
		}
		if err := m.ipCmdFn(append(family, "rule", "add", "priority", "300", "from", "all", "iif", ifc, "lookup", "awg")...); err != nil {
			return err
		}
	}
	return nil
}
