package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const (
	policyAlternateTableID     = "211"
	policyAlternatePriority    = "251"
	proxyDNSGuardPriority      = "242"
	policyForwardGuardPriority = "248"
)

var policyTables = [...]string{PolicyTableID, policyAlternateTableID}
var policyPriorities = [...]string{PolicyRulePriority, policyAlternatePriority}

type policyRoutingState struct {
	initialized bool
	active      int
	banks       [2]map[string]string
}

type policyRoutePlan struct {
	family      string
	table       int
	previous    int
	routes      map[string]string
	staticCount int
}

func isLinuxIPv6PolicyActive() bool {
	if runtime.GOOS != "linux" || !isRuntimeIPv6Active() {
		return false
	}
	_, err := os.Stat("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil
}

func listPolicyIPRules(family string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", family, "-o", "rule", "show").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %s rule show: %s (%w)", family, strings.TrimSpace(string(out)), err)
	}
	return string(out), nil
}

func runIPv6Batch(script string) error {
	return runIPBatchWithHooks(script, func(table string) (string, error) {
		return showPolicyTableRoutes("-6", table)
	}, func(chunk string, force bool) error {
		return runPolicyBatchChunk("-6", chunk, force)
	})
}

func (p *PolicyEngine) ingressIfaces() []string {
	if p.mgr == nil {
		return nil
	}
	return p.mgr.ruleIngressInterfaces()
}

func (p *PolicyEngine) changePolicyRule(family, verb, iface string, bank int) error {
	return p.runCmdFn("ip", family, "rule", verb, "priority", policyPriorities[bank], "iif", iface, "lookup", policyTables[bank])
}

func (p *PolicyEngine) inspectPolicyRules(family, lanIface string, state *policyRoutingState) error {
	rules, err := p.listIPRulesFn(family)
	if err != nil {
		return err
	}

	state.active = -1
	familyIndex := 0
	if family == "-6" {
		familyIndex = 1
	}
	hasDNSLookup, hasDNSGuard := false, false
	markHex := fmt.Sprintf("0x%x", ProxyDNSFwmark)
	for _, line := range strings.Split(rules, "\n") {
		if matchesForwardGuard(line, lanIface) {
			p.forwardGuard[familyIndex] = true
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		priority := strings.TrimSuffix(fields[0], ":")
		if strings.Contains(" "+line+" ", " fwmark "+markHex+" ") {
			hasDNSLookup = hasDNSLookup || (priority == FwmarkRulePriority && hasPolicyLookup(fields, "awg", "103"))
			hasDNSGuard = hasDNSGuard || (priority == proxyDNSGuardPriority && fields[len(fields)-1] == "unreachable")
		}
		if !strings.Contains(" "+line+" ", " iif "+lanIface+" ") {
			continue
		}
		for i, prio := range policyPriorities {
			if priority != prio || !hasPolicyLookup(fields, policyTables[i]) {
				continue
			}
			if state.active < 0 {
				state.active = i
			} else if err := p.changePolicyRule(family, "del", lanIface, i); err != nil {
				return fmt.Errorf("clear redundant policy rule for table %s: %w", policyTables[i], err)
			}
		}
	}
	if !hasDNSGuard {
		if err := p.runCmdFn("ip", family, "rule", "add", "priority", proxyDNSGuardPriority, "fwmark", markHex, "unreachable"); err != nil {
			return err
		}
	}
	if !hasDNSLookup {
		if err := p.runCmdFn("ip", family, "rule", "add", "priority", FwmarkRulePriority, "fwmark", markHex, "lookup", "awg"); err != nil {
			return err
		}
	}
	state.initialized = true
	return nil
}

func hasPolicyLookup(fields []string, tables ...string) bool {
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == "lookup" {
			for _, table := range tables {
				if fields[i] == table {
					return true
				}
			}
		}
	}
	return false
}

func (p *PolicyEngine) ApplyRouting() error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.applyRoutingLocked()
}

// SetDisruptiveGuard protects forwarded traffic while tunnel interfaces are
// being replaced. Keep it installed until the final policy or the prior policy
// has been applied successfully.
func (p *PolicyEngine) SetDisruptiveGuard(enabled bool) error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.mgr == nil || p.mgr.lanIface == "" {
		return nil
	}
	if !enabled {
		return p.releaseForwardGuardLocked()
	}
	p.mgr.mu.Lock()
	killSwitch := p.mgr.killSwitch
	p.mgr.mu.Unlock()
	if !killSwitch {
		return p.releaseForwardGuardLocked()
	}
	return p.installForwardGuardLocked()
}

var policyFamilies = [...]string{"-4", "-6"}

func matchesForwardGuard(line, iface string) bool {
	fields := strings.Fields(line)
	return len(fields) > 0 && fields[0] == policyForwardGuardPriority+":" &&
		strings.Contains(" "+strings.Join(fields, " ")+" ", " iif "+iface+" ") && fields[len(fields)-1] == "unreachable"
}

func (p *PolicyEngine) installForwardGuardLocked() error {
	type guardEntry struct {
		familyIdx int
		iface     string
	}
	ifaces := p.ingressIfaces()
	var installed []guardEntry
	for i, family := range policyFamilies {
		if i == 1 && !p.ipv6PolicyFn() {
			break
		}
		rules, err := p.listIPRulesFn(family)
		if err == nil {
			allPresent := true
			for _, ifc := range ifaces {
				present := false
				for _, line := range strings.Split(rules, "\n") {
					if matchesForwardGuard(line, ifc) {
						present = true
						break
					}
				}
				if !present {
					if addErr := p.changeForwardGuard("add", family, ifc); addErr != nil {
						err = addErr
						allPresent = false
						break
					}
					installed = append(installed, guardEntry{familyIdx: i, iface: ifc})
				}
			}
			p.forwardGuard[i] = allPresent
		}
		if err != nil {
			for _, previous := range installed {
				if rollbackErr := p.changeForwardGuard("del", policyFamilies[previous.familyIdx], previous.iface); rollbackErr != nil {
					err = errors.Join(err, rollbackErr)
				} else {
					p.forwardGuard[previous.familyIdx] = false
				}
			}
			return fmt.Errorf("apply %s forwarding guard: %w", family, err)
		}
	}
	return nil
}

func (p *PolicyEngine) changeForwardGuard(verb, family, iface string) error {
	return p.runCmdFn("ip", family, "rule", verb, "priority", policyForwardGuardPriority, "iif", iface, "unreachable")
}

func (p *PolicyEngine) releaseForwardGuardLocked() error {
	var errs []error
	ifaces := p.ingressIfaces()
	for i, family := range policyFamilies {
		var toDelete []string
		if i == 0 || p.ipv6PolicyFn() {
			rules, err := p.listIPRulesFn(family)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			seen := map[string]bool{}
			for _, line := range strings.Split(rules, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 6 && fields[0] == policyForwardGuardPriority+":" && fields[1] == "from" && fields[2] == "all" && fields[3] == "iif" && fields[5] == "unreachable" {
					if !seen[fields[4]] {
						seen[fields[4]] = true
						toDelete = append(toDelete, fields[4])
					}
				}
			}
			for _, ifc := range ifaces {
				if !seen[ifc] {
					for _, line := range strings.Split(rules, "\n") {
						if matchesForwardGuard(line, ifc) {
							toDelete = append(toDelete, ifc)
							break
						}
					}
				}
			}
		}
		hadErr := false
		for _, ifc := range toDelete {
			if err := p.changeForwardGuard("del", family, ifc); err != nil {
				errs = append(errs, err)
				hadErr = true
			}
		}
		if !hadErr {
			p.forwardGuard[i] = false
		}
	}
	return errors.Join(errs...)
}

func (p *PolicyEngine) applyRoutingLocked() error {
	if p.mgr == nil || p.mgr.lanIface == "" {
		return nil
	}
	lanIface := p.mgr.lanIface
	p.mgr.mu.Lock()
	killSwitch := p.mgr.killSwitch
	p.mgr.mu.Unlock()
	tunIface := p.activeTunnelIface()
	defAction := p.DefaultAction()

	// The entrypoint disables forwarding in IPv4-only mode. Keep a scoped
	// forwarding rule as a second guard where IPv6 firewall support is available.
	if strings.EqualFold(configValue("AWG_ENABLE_IPV6", "on"), "off") {
		for _, inIface := range p.ingressIfaces() {
			filters := []string{"FORWARD", "-i", inIface, "-m", "comment", "--comment", "awg-ctl:ipv4-only", "-j", "DROP"}
			if err := p.runCmdFn("ip6tables", append([]string{"-C"}, filters...)...); err != nil {
				_ = p.runCmdFn("ip6tables", append([]string{"-I"}, filters...)...)
			}
		}
	}

	p.mu.Lock()
	p.pruneLearnedLocked(time.Now())
	rules := append([]PolicyRule(nil), p.rules...)
	learned := make(map[netip.Addr]learnedEntry, len(p.learned))
	for addr, entry := range p.learned {
		learned[addr] = entry
	}
	p.mu.Unlock()

	gw4, connected4 := p.detectRouteFn(lanIface)
	inV4, inV6 := p.mgr.IngressPrefixes()
	connected4 = append(connected4, inV4...)
	gateways := []string{gw4}
	connected := [][]netip.Prefix{connected4}
	families := []string{"-4"}
	batch := []func(string) error{p.runBatchFn}
	if p.ipv6PolicyFn() {
		gw6, connected6 := p.detectRoute6Fn(lanIface)
		connected6 = append(connected6, inV6...)
		gateways = append(gateways, gw6)
		connected = append(connected, connected6)
		families = append(families, "-6")
		batch = append(batch, p.runBatch6Fn)
	}

	var applyErr error
	var plans []policyRoutePlan
	for i, family := range families {
		state := &p.routing[i]
		if !state.initialized {
			if applyErr = p.inspectPolicyRules(family, lanIface, state); applyErr != nil {
				break
			}
		}
		table := 0
		if state.active == 0 {
			table = 1
		}
		tableID := policyTables[table]
		script, count := p.buildPolicyBatch(family, tableID, lanIface, gateways[i], tunIface, defAction, killSwitch, connected[i], rules, learned)
		order, desired := parseBatchRouteMap(script)
		plan := policyRoutePlan{family: family, table: table, previous: state.active, routes: desired, staticCount: count}
		bank := state.banks[table]
		if bank != nil {
			diff := buildDiffBatchLines(bank, order, desired, tableID)
			if len(diff) == 0 || batch[i](strings.Join(diff, "\n")+"\n") == nil {
				plans = append(plans, plan)
				continue
			}
		}
		if applyErr = batch[i](script); applyErr != nil {
			state.banks[table] = nil
			applyErr = fmt.Errorf("stage %s policy table %s: %w", family, tableID, applyErr)
			break
		}
		plans = append(plans, plan)
	}

	if applyErr == nil {
		for i, family := range families {
			// Return DIRECT traffic using the veth address so RouterOS can reverse the hairpin.
			if gateways[i] == "" {
				continue
			}
			tool := "iptables"
			if family == "-6" {
				tool = "ip6tables"
			}
			args := []string{"-t", "nat", "-C", "POSTROUTING", "-o", lanIface, "-j", "MASQUERADE"}
			if err := p.runCmdFn(tool, args...); err != nil {
				args[2] = "-A"
				if applyErr = p.runCmdFn(tool, args...); applyErr != nil {
					break
				}
			}
		}
	}

	for i, plan := range plans {
		p.routing[i].banks[plan.table] = plan.routes
	}
	if applyErr == nil {
		for i, plan := range plans {
			if applyErr = p.activatePolicyBank(plan.family, lanIface, plan.table, plan.previous); applyErr != nil {
				p.routing[i].initialized = false
				for rollback := i - 1; rollback >= 0; rollback-- {
					prev := plans[rollback]
					if err := p.restorePolicyBank(prev, lanIface); err != nil {
						p.routing[rollback].initialized = false
						applyErr = errors.Join(applyErr, fmt.Errorf("restore %s policy: %w", prev.family, err))
					} else {
						p.routing[rollback].active = prev.previous
					}
				}
				break
			}
			p.routing[i].active = plan.table
		}
	}

	p.mu.Lock()
	if applyErr != nil {
		p.lastApplyErr = applyErr.Error()
	} else {
		p.lastApplyErr = ""
		p.staticCount = 0
		for _, plan := range plans {
			p.staticCount += plan.staticCount
		}
	}
	staticCount := p.staticCount
	p.mu.Unlock()

	if applyErr != nil {
		p.logger.Logf("WARN policy apply: %v", applyErr)
	} else {
		p.logger.Logf("Policy applied (default=%s, tun=%s, gw=%s, static_cidrs=%d)", defAction, tunIface, gw4, staticCount)
	}
	return applyErr
}

func (p *PolicyEngine) activatePolicyBank(family, lanIface string, desired, current int) error {
	ifaces := p.ingressIfaces()
	if len(ifaces) == 0 && lanIface != "" {
		ifaces = []string{lanIface}
	}
	desiredSet := make(map[string]bool, len(ifaces))
	for _, ifc := range ifaces {
		desiredSet[ifc] = true
	}

	presentDesired := map[string]bool{}
	var staleDesired []string
	var activeCurrent []string
	if rules, err := p.listIPRulesFn(family); err == nil {
		for _, line := range strings.Split(rules, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 7 || fields[1] != "from" || fields[2] != "all" || fields[3] != "iif" || fields[5] != "lookup" {
				continue
			}
			prio := strings.TrimSuffix(fields[0], ":")
			ifc := fields[4]
			tbl := fields[6]
			if prio == policyPriorities[desired] && tbl == policyTables[desired] {
				if desiredSet[ifc] {
					presentDesired[ifc] = true
				} else {
					staleDesired = append(staleDesired, ifc)
				}
			} else if current >= 0 && prio == policyPriorities[current] && tbl == policyTables[current] {
				activeCurrent = append(activeCurrent, ifc)
			}
		}
	} else if current >= 0 && lanIface != "" {
		activeCurrent = []string{lanIface}
	}

	var added []string
	for _, ifc := range ifaces {
		if presentDesired[ifc] {
			continue
		}
		if err := p.changePolicyRule(family, "add", ifc, desired); err != nil {
			for _, prev := range added {
				err = errors.Join(err, p.changePolicyRule(family, "del", prev, desired))
			}
			return fmt.Errorf("select %s table %s: %w", family, policyTables[desired], err)
		}
		added = append(added, ifc)
	}
	for _, ifc := range staleDesired {
		_ = p.changePolicyRule(family, "del", ifc, desired)
	}
	if current >= 0 {
		for _, ifc := range activeCurrent {
			if err := p.changePolicyRule(family, "del", ifc, current); err != nil {
				for _, prev := range added {
					err = errors.Join(err, p.changePolicyRule(family, "del", prev, desired))
				}
				return errors.Join(fmt.Errorf("deselect %s table %s: %w", family, policyTables[current], err))
			}
		}
	}
	return nil
}

func (p *PolicyEngine) restorePolicyBank(plan policyRoutePlan, lanIface string) error {
	if plan.previous < 0 {
		return p.changePolicyRule(plan.family, "del", lanIface, plan.table)
	}
	return p.activatePolicyBank(plan.family, lanIface, plan.previous, plan.table)
}

func (p *PolicyEngine) BuildBatchScript(lanIface, gw, tunIface string, defAction PolicyAction, killSwitch bool, connected []netip.Prefix, rules []PolicyRule, learned map[netip.Addr]learnedEntry) (string, int) {
	return p.buildPolicyBatch("-4", PolicyTableID, lanIface, gw, tunIface, defAction, killSwitch, connected, rules, learned)
}

// Earlier enclosing rules suppress later narrower rules. Earlier narrower rules
// remain explicit routes, so longest-prefix match preserves the original order.
func coveredByPolicyPrefix(prefix netip.Prefix, seen map[netip.Prefix]struct{}) bool {
	for length := prefix.Bits(); length >= 0; length-- {
		if _, ok := seen[netip.PrefixFrom(prefix.Addr(), length).Masked()]; ok {
			return true
		}
	}
	return false
}

func (p *PolicyEngine) buildPolicyBatch(
	family, tableID, lanIface, gw, tunIface string,
	defAction PolicyAction, killSwitch bool,
	connected []netip.Prefix, rules []PolicyRule, learned map[netip.Addr]learnedEntry,
) (string, int) {
	var b strings.Builder
	fmt.Fprintf(&b, "route flush table %s\n", tableID)
	matchFamily := func(prefix netip.Prefix) bool {
		return prefix.IsValid() && prefix.Addr().Is4() == (family == "-4")
	}
	for _, prefix := range connected {
		if matchFamily(prefix) && prefix.Bits() > 0 {
			fmt.Fprintf(&b, "route replace throw %s table %s\n", prefix, tableID)
		}
	}

	upIfaces := p.activeIfaceSet()
	if tunIface != "" {
		upIfaces[tunIface] = true
	}
	addRoute := func(destination string, action PolicyAction, target string, isDefault bool) bool {
		switch action {
		case ActionDrop:
			fmt.Fprintf(&b, "route replace blackhole %s table %s\n", destination, tableID)
			return true
		case ActionDirect:
			if gw != "" {
				metric := ""
				if isDefault {
					metric = " metric 10"
				}
				fmt.Fprintf(&b, "route replace %s via %s dev %s%s table %s\n", destination, gw, lanIface, metric, tableID)
				return true
			}
		case ActionProxy:
			if !upIfaces[target] {
				target = tunIface
			}
			if target != "" {
				metric := ""
				if isDefault {
					metric = " metric 10"
				}
				fmt.Fprintf(&b, "route replace %s dev %s%s table %s\n", destination, target, metric, tableID)
			}
			if killSwitch && (isDefault || target == "") {
				fmt.Fprintf(&b, "route replace blackhole %s metric 254 table %s\n", destination, tableID)
			}
			if target != "" || killSwitch {
				return true
			}
		}
		if !isDefault {
			// An unavailable earlier policy still wins over any later enclosing route.
			fmt.Fprintf(&b, "route replace throw %s table %s\n", destination, tableID)
			return true
		}
		return false
	}

	seen := make(map[netip.Prefix]struct{})
	staticCount := 0
	addPrefix := func(prefix netip.Prefix, rule PolicyRule) {
		if !matchFamily(prefix) || coveredByPolicyPrefix(prefix, seen) {
			return
		}
		prefix = prefix.Masked()
		seen[prefix] = struct{}{}
		destination := prefix.String()
		if prefix.Bits() == 0 {
			destination = "default"
		}
		if addRoute(destination, rule.Action, rule.Target, prefix.Bits() == 0) {
			staticCount++
		}
	}
	for _, rule := range rules {
		switch rule.Kind {
		case RuleCIDR:
			addPrefix(rule.Prefix, rule)
		case RuleGeoIP:
			if p.geo != nil {
				if category := p.geo.CategoryIPs(rule.Value); category != nil && !category.InverseMatch {
					for _, prefix := range category.Prefixes {
						addPrefix(prefix, rule)
					}
				}
			}
		}
	}

	for addr, entry := range learned {
		prefix := netip.PrefixFrom(addr, addr.BitLen())
		if matchFamily(prefix) && !coveredByPolicyPrefix(prefix, seen) {
			addRoute(prefix.String(), entry.Action, entry.TargetTun, false)
		}
	}

	zero := netip.IPv4Unspecified()
	if family == "-6" {
		zero = netip.IPv6Unspecified()
	}
	if _, explicit := seen[netip.PrefixFrom(zero, 0)]; !explicit {
		addRoute("default", defAction, "", true)
	}
	return b.String(), staticCount
}
