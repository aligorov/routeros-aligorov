package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type rosUnmanagedGatewayError struct {
	table   string
	gateway string
	want    string
}

func (e *rosUnmanagedGatewayError) Error() string {
	return fmt.Sprintf("unmanaged RouterOS default in table %s uses %s; live container IPv4 is %s", e.table, e.gateway, e.want)
}

// reconcileManagedContainerIP only repairs already-existing RouterOS objects owned
// by this integration. liveIP must be obtained from the container's LAN interface;
// a configured override or default placeholder is not sufficient evidence.
func (c *ROSClient) reconcileManagedContainerIP(ctx context.Context, conn rosConnConfig, liveIP string) error {
	if conn.mode != ROSModeAddressList && conn.mode != ROSModeGateway && conn.mode != ROSModeBGP && conn.mode != ROSModeManual {
		return nil
	}
	current, err := netip.ParseAddr(strings.TrimSpace(liveIP))
	if err != nil || !current.Is4() || !current.IsGlobalUnicast() || current.IsLinkLocalUnicast() {
		return fmt.Errorf("cannot reconcile RouterOS: container IPv4 is unavailable or invalid")
	}
	coreErr := c.reconcileCoreManagedContainerIP(ctx, conn, liveIP)
	dnsErr := c.reconcileManagedDNSIP(ctx, conn, liveIP)
	auxErr := c.reconcileManagedAuxiliaryIP(ctx, conn, current)
	return errors.Join(coreErr, dnsErr, auxErr)
}

func (c *ROSClient) reconcileCoreManagedContainerIP(ctx context.Context, conn rosConnConfig, liveIP string) error {
	if conn.mode != ROSModeAddressList && conn.mode != ROSModeGateway && conn.mode != ROSModeBGP && conn.mode != ROSModeManual {
		return nil
	}
	current, err := netip.ParseAddr(strings.TrimSpace(liveIP))
	if err != nil || !current.Is4() || !current.IsGlobalUnicast() || current.IsLinkLocalUnicast() {
		return fmt.Errorf("cannot reconcile RouterOS: container IPv4 is unavailable or invalid")
	}
	if conn.mode == ROSModeBGP {
		rows, readErr := c.rosPrint(ctx, conn, "/routing/bgp/connection", []string{".id", "name", "comment", "remote.address", "disabled"}, "comment=awg-ctl:bgp")
		if readErr != nil {
			return fmt.Errorf("read BGP connection: %w", readErr)
		}
		var target map[string]any
		for _, row := range rows {
			if strField(row, "comment") != "awg-ctl:bgp" {
				continue
			}
			if target != nil {
				return fmt.Errorf("multiple managed BGP connections")
			}
			target = row
		}
		if target == nil {
			return nil
		}
		prefix, parseErr := netip.ParsePrefix(strField(target, "remote.address"))
		if strField(target, ".id") == "" || strField(target, "name") != "awg-ctl-bgp" || parseErr != nil || !prefix.Addr().Is4() || prefix.Bits() != 32 {
			return fmt.Errorf("managed BGP connection has unexpected properties")
		}
		if prefix.Addr() != current {
			if setErr := c.rosSet(ctx, conn, "/routing/bgp/connection", strField(target, ".id"), map[string]string{"remote.address": current.String() + "/32"}); setErr != nil {
				return fmt.Errorf("update BGP remote address: %w", setErr)
			}
		}
		return nil
	}

	guardPath, routePath := "/ip/firewall/mangle", "/ip/route"
	table := firstNonEmpty(conn.routeTable, "AmneziaWGRoS")
	if table == "main" {
		table = "AmneziaWGRoS"
	}
	guards, err := c.rosPrint(ctx, conn, guardPath, []string{".id", "chain", "action", "src-address", "dst-address-list", "new-connection-mark", "new-routing-mark", "disabled", "comment"})
	if err != nil {
		return fmt.Errorf("read container loop guard: %w", err)
	}
	routeFields := []string{".id", "dst-address", "gateway", "routing-table", "blackhole", "disabled", "comment"}
	routes, err := c.rosPrint(ctx, conn, routePath, routeFields, "comment=AmneziaWGRoS_default", "routing-table="+table)
	if err != nil {
		return fmt.Errorf("read container route: %w", err)
	}

	// Validate the entire target set before writing anything: duplicate comments
	// or a modified rule must never cause a guess about which object is ours.
	var guard, route map[string]any
	guardIndex := -1
	for index, row := range guards {
		if strField(row, "comment") != "AWG_Accept_Container" {
			continue
		}
		if guard != nil {
			return fmt.Errorf("multiple AWG_Accept_Container rules")
		}
		guard = row
		guardIndex = index
	}
	markIndex := -1
	listName := firstNonEmpty(conn.addrList, "AmneziaWGRoS")
	for index, row := range guards {
		if !isTruthyROS(row["disabled"]) && strField(row, "chain") == "prerouting" && isMarkOrRouteRuleForTable(row, conn.mode, listName, table) {
			markIndex = index
			break
		}
	}
	for _, row := range routes {
		if strField(row, "comment") != "AmneziaWGRoS_default" || !routeTableMatches(strField(row, "routing-table"), table) {
			continue
		}
		if route != nil {
			return fmt.Errorf("multiple AmneziaWGRoS_default routes")
		}
		route = row
	}
	var unmanagedGatewayErr error
	if route == nil && markIndex >= 0 && (conn.mode == ROSModeAddressList || conn.mode == ROSModeGateway) {
		manual, err := c.rosPrint(ctx, conn, routePath, routeFields, "dst-address=0.0.0.0/0", "routing-table="+table)
		if err != nil {
			return fmt.Errorf("read default route for marked traffic: %w", err)
		}
		for _, row := range manual {
			if strField(row, "dst-address") != "0.0.0.0/0" || !routeTableMatches(strField(row, "routing-table"), table) ||
				isTruthyROS(row["blackhole"]) || isTruthyROS(row["disabled"]) {
				continue
			}
			gateway := stripIfaceScope(strField(row, "gateway"))
			if gateway != current.String() {
				unmanagedGatewayErr = &rosUnmanagedGatewayError{table: table, gateway: gateway, want: current.String()}
				break
			}
		}
	}
	var guardIP netip.Addr
	if guard != nil {
		if strField(guard, ".id") == "" || strField(guard, "chain") != "prerouting" || strField(guard, "action") != "accept" {
			return fmt.Errorf("AWG_Accept_Container has unexpected properties")
		}
		old, parseErr := netip.ParseAddr(strField(guard, "src-address"))
		if parseErr != nil {
			if pfx, pfxErr := netip.ParsePrefix(strField(guard, "src-address")); pfxErr == nil && pfx.Bits() == 32 {
				old, parseErr = pfx.Addr(), nil
			}
		}
		if parseErr != nil || !old.Is4() {
			return fmt.Errorf("AWG_Accept_Container has invalid source address")
		}
		guardIP = old
	}
	var routeIP netip.Addr
	var routeScope string
	if route != nil {
		gw := strField(route, "gateway")
		gwIP, scope, hasScope := strings.Cut(gw, "%")
		if hasScope {
			if scope == "" || strings.Contains(scope, "%") {
				return fmt.Errorf("AmneziaWGRoS_default has invalid gateway scope")
			}
			routeScope = "%" + scope
		}
		old, parseErr := netip.ParseAddr(gwIP)
		if strField(route, ".id") == "" || strField(route, "dst-address") != "0.0.0.0/0" || !routeTableMatches(strField(route, "routing-table"), table) || isTruthyROS(route["blackhole"]) || parseErr != nil || !old.Is4() {
			return fmt.Errorf("AmneziaWGRoS_default has unexpected properties")
		}
		routeIP = old
	}

	if guard != nil && guardIP != current {
		if err := c.rosSet(ctx, conn, guardPath, strField(guard, ".id"), map[string]string{"src-address": current.String()}); err != nil {
			return fmt.Errorf("update container loop guard: %w", err)
		}
	}
	if route != nil && !isTruthyROS(route["disabled"]) && (guard == nil || isTruthyROS(guard["disabled"]) || (markIndex >= 0 && guardIndex > markIndex)) {
		return fmt.Errorf("unsafe RouterOS schema: active container route has no enabled AWG_Accept_Container before marking rules")
	}
	if route != nil && routeIP != current {
		if err := c.rosSet(ctx, conn, routePath, strField(route, ".id"), map[string]string{"gateway": current.String() + routeScope}); err != nil {
			return fmt.Errorf("update container route: %w", err)
		}
	}
	return unmanagedGatewayErr
}

// reconcileManagedDNSIP repairs policy-owned FWD destinations independently of route and guard synchronization.
func (c *ROSClient) reconcileManagedDNSIP(ctx context.Context, conn rosConnConfig, liveIP string) error {
	if conn.mode != ROSModeAddressList && conn.mode != ROSModeGateway {
		return nil
	}
	if !conn.syncDomains {
		return nil
	}
	current, err := netip.ParseAddr(strings.TrimSpace(liveIP))
	if err != nil || !current.Is4() || !current.IsGlobalUnicast() || current.IsLinkLocalUnicast() {
		return fmt.Errorf("cannot reconcile RouterOS DNS: container IPv4 is unavailable or invalid")
	}
	c.mu.Lock()
	pol := c.policy
	c.mu.Unlock()
	if pol == nil {
		return nil
	}
	specs := pol.RouterOSStaticDNSSpecs()
	if len(specs) == 0 {
		return nil
	}
	const path = "/ip/dns/static"
	rows, err := c.rosPrint(ctx, conn, path, []string{".id", "name", "regexp", "type", "forward-to", "disabled", "comment"}, "comment=awg-ctl")
	if err != nil {
		return fmt.Errorf("read managed DNS entries: %w", err)
	}
	var errs []error
	for _, row := range rows {
		if strField(row, "comment") != "awg-ctl" || !strings.EqualFold(strField(row, "type"), "FWD") {
			continue
		}
		for _, spec := range specs {
			if (spec.Name != "" && normalizeDomain(strField(row, "name")) == spec.Name && strField(row, "regexp") == "") || (spec.Regexp != "" && strings.TrimSpace(strField(row, "regexp")) == spec.Regexp) {
				id := strField(row, ".id")
				if id == "" {
					errs = append(errs, fmt.Errorf("managed DNS entry lacks identifier"))
					break
				}
				if strField(row, "forward-to") != current.String() {
					if setErr := c.rosSet(ctx, conn, path, id, map[string]string{"forward-to": current.String()}); setErr != nil {
						errs = append(errs, fmt.Errorf("update managed DNS entry: %w", setErr))
					}
				}
				break
			}
		}
	}
	return errors.Join(errs...)
}

// reconcileManagedAuxiliaryIP independently reconciles the health probe and server NAT.
func (c *ROSClient) reconcileManagedAuxiliaryIP(ctx context.Context, conn rosConnConfig, current netip.Addr) error {
	healthErr := func() error {
		rows, err := c.rosPrint(ctx, conn, "/tool/netwatch", []string{".id", "type", "host", "port", "disabled", "comment"}, "comment=AWG_Health")
		if err != nil {
			return fmt.Errorf("read AWG health probe: %w", err)
		}
		var target map[string]any
		for _, row := range rows {
			if strField(row, "comment") != "AWG_Health" {
				continue
			}
			if target != nil {
				return fmt.Errorf("multiple AWG_Health probes")
			}
			target = row
		}
		if target == nil {
			return nil
		}
		host, hostErr := netip.ParseAddr(strField(target, "host"))
		if strField(target, ".id") == "" || strField(target, "type") != "http-get" || strField(target, "port") != "8081" || hostErr != nil || !host.Is4() {
			return fmt.Errorf("AWG_Health has unexpected properties")
		}
		if host == current {
			return nil
		}
		if err := c.rosSet(ctx, conn, "/tool/netwatch", strField(target, ".id"), map[string]string{"host": current.String()}); err != nil {
			return fmt.Errorf("update AWG health probe: %w", err)
		}
		return nil
	}()
	natErr := func() error {
		rows, err := c.rosPrint(ctx, conn, "/ip/firewall/nat", []string{".id", "chain", "action", "protocol", "dst-port", "to-ports", "to-addresses", "comment", "disabled"}, "comment=AWG_Server_DSTNAT")
		if err != nil {
			return fmt.Errorf("read AWG server NAT: %w", err)
		}
		var target map[string]any
		for _, row := range rows {
			if strField(row, "comment") != "AWG_Server_DSTNAT" {
				continue
			}
			if target != nil {
				return fmt.Errorf("multiple AWG_Server_DSTNAT rules")
			}
			target = row
		}
		if target == nil {
			return nil
		}
		addr, parseErr := netip.ParseAddr(strField(target, "to-addresses"))
		if strField(target, ".id") == "" || strField(target, "chain") != "dstnat" || strField(target, "action") != "dst-nat" || strField(target, "protocol") != "udp" || strField(target, "dst-port") != "51821" || strField(target, "to-ports") != "51820" || parseErr != nil || !addr.Is4() {
			return fmt.Errorf("AWG_Server_DSTNAT has unexpected properties")
		}
		if addr == current {
			return nil
		}
		if err := c.rosSet(ctx, conn, "/ip/firewall/nat", strField(target, ".id"), map[string]string{"to-addresses": current.String()}); err != nil {
			return fmt.Errorf("update AWG server NAT: %w", err)
		}
		return nil
	}()
	return errors.Join(healthErr, natErr)
}
