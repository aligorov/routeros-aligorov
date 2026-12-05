package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// reconcileManagedContainerIPv6 updates existing, unambiguous AWG objects
// using an IPv6 address that is present on the running container.
func (c *ROSClient) reconcileManagedContainerIPv6(ctx context.Context, conn rosConnConfig, liveIPv4, ifaceName string) error {
	if strings.TrimSpace(ifaceName) == "" {
		return nil
	}
	conn.gatewayIP = liveIPv4
	path, err := c.resolveROSIPv6Path(ctx, conn)
	if err != nil || path == nil {
		return err
	}
	return c.reconcileManagedContainerIPv6Path(ctx, conn, liveIPv4, *path)
}

type managedIPv6Change struct {
	path   string
	id     string
	field  string
	value  string
	active bool
}

// Called only after the container's exact derived ULA is confirmed.
func (c *ROSClient) reconcileManagedContainerIPv6ULA(ctx context.Context, conn rosConnConfig, liveIPv4 string) error {
	containerULA, routerULA, _ := deriveDualStackULA(liveIPv4)
	container, err := netip.ParsePrefix(containerULA + "/64")
	if err != nil {
		return fmt.Errorf("invalid container IPv4 %q", liveIPv4)
	}
	return c.reconcileManagedContainerIPv6Path(ctx, conn, liveIPv4, rosIPv6Path{
		container: container, routerULA: netip.MustParseAddr(routerULA),
	})
}

func (c *ROSClient) reconcileManagedContainerIPv6Path(ctx context.Context, conn rosConnConfig, liveIPv4 string, path rosIPv6Path) error {
	containerULA := path.container.Addr().String()
	subnet := path.container.Masked().String()

	table := strings.TrimSpace(conn.routeTable)
	if table == "" || table == "main" {
		table = "AmneziaWGRoS"
	}

	type spec struct {
		path, comment, field, want string
		props                      []string
		valid                      func(map[string]any) bool
	}
	specs := []spec{
		{"/ipv6/address", "awg-ctl: Container IPv6 GW", "address", netip.PrefixFrom(path.routerULA, path.container.Bits()).String(), []string{".id", "address", "interface", "disabled", "comment"}, func(r map[string]any) bool {
			p, err := netip.ParsePrefix(strField(r, "address"))
			if err != nil || !isManagedULA(p.Addr()) || p.Bits() != 64 || strField(r, "interface") == "" {
				return false
			}
			if path.routerInterface != "" {
				return strField(r, "interface") == path.routerInterface
			}
			b := p.Addr().As16()
			return b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1
		}},
		{"/ipv6/firewall/nat", "AWG_Container_IPv6_NAT", "src-address", subnet, []string{".id", "chain", "action", "src-address", "disabled", "comment"}, func(r map[string]any) bool {
			p, err := netip.ParsePrefix(strField(r, "src-address"))
			return err == nil && isManagedULA(p.Addr()) && p.Bits() == 64 && p == p.Masked() && strField(r, "chain") == "srcnat" && strField(r, "action") == "masquerade"
		}},
		{"/ipv6/firewall/mangle", "AWG_Accept_Container", "src-address", containerULA, []string{".id", "chain", "action", "src-address", "dst-address-list", "new-connection-mark", "new-routing-mark", "disabled", "comment"}, func(r map[string]any) bool {
			a, ok := managedULAHost(strField(r, "src-address"))
			return ok && a.Is6() && (isManagedULA(a) || path.routerInterface != "" && a.IsGlobalUnicast()) && strField(r, "chain") == "prerouting" && strField(r, "action") == "accept"
		}},
		{"/ipv6/route", "AmneziaWGRoS_default", "gateway", containerULA, []string{".id", "dst-address", "gateway", "routing-table", "blackhole", "disabled", "comment"}, func(r map[string]any) bool {
			a, err := netip.ParseAddr(stripIfaceScope(strField(r, "gateway")))
			return err == nil && a.Is6() && (isManagedULA(a) || path.routerInterface != "" && a.IsGlobalUnicast()) && strField(r, "dst-address") == "::/0" && strField(r, "routing-table") == table && !isTruthyROS(r["blackhole"])
		}},
	}

	if !path.routerULA.IsValid() {
		specs = specs[2:]
	}
	var changes []managedIPv6Change
	guardIndex, markIndex := -1, -1
	guardEnabled := false
	for _, s := range specs {
		rows, err := c.rosPrint(ctx, conn, s.path, s.props)
		if err != nil {
			return fmt.Errorf("read %s: %w", s.path, err)
		}
		var found map[string]any
		for index, row := range rows {
			if s.path == "/ipv6/firewall/mangle" && markIndex == -1 && !isTruthyROS(row["disabled"]) && strField(row, "chain") == "prerouting" && isMarkOrRouteRuleForTable(row, conn.mode, firstNonEmpty(conn.addrList, "AmneziaWGRoS"), table) {
				markIndex = index
			}
			if s.path == "/ipv6/route" && strField(row, "routing-table") != table {
				continue
			}
			if strField(row, "comment") != s.comment {
				continue
			}
			if found != nil {
				return fmt.Errorf("ambiguous %s comment %q", s.path, s.comment)
			}
			found = row
			if s.path == "/ipv6/firewall/mangle" {
				guardIndex = index
				guardEnabled = !isTruthyROS(row["disabled"])
			}
		}
		if found == nil {
			continue
		}
		id := strField(found, ".id")
		if id == "" || !s.valid(found) {
			return fmt.Errorf("unexpected managed IPv6 object %s %q", s.path, s.comment)
		}
		if ipv6FieldEqual(strField(found, s.field), s.want) {
			continue
		}
		if s.path == "/ipv6/address" && path.routerInterface == "" {
			ok, err := c.ipv6RouterInterfaceMatches(ctx, conn, liveIPv4, strField(found, "interface"))
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("cannot identify router interface for %s", liveIPv4)
			}
		}
		changes = append(changes, managedIPv6Change{s.path, id, s.field, s.want, !isTruthyROS(found["disabled"])})
	}
	for _, change := range changes {
		if change.path == "/ipv6/route" && change.active && (!guardEnabled || guardIndex < 0 || (markIndex >= 0 && guardIndex > markIndex)) {
			return fmt.Errorf("unsafe RouterOS IPv6 schema: active container route has no enabled AWG_Accept_Container before marking rules")
		}
		if err := c.rosSet(ctx, conn, change.path, change.id, map[string]string{change.field: change.value}); err != nil {
			return fmt.Errorf("update %s %s: %w", change.path, change.id, err)
		}
	}
	return nil
}

func isManagedULA(addr netip.Addr) bool {
	return addr.Is6() && netip.MustParsePrefix("fd00::/16").Contains(addr)
}

func managedULAHost(value string) (netip.Addr, bool) {
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Bits() != 128 {
			return netip.Addr{}, false
		}
		return p.Addr(), true
	}
	a, err := netip.ParseAddr(value)
	return a, err == nil
}

func ipv6FieldEqual(actual, wanted string) bool {
	a := stripIfaceScope(strings.TrimSpace(actual))
	w := strings.TrimSpace(wanted)
	if strings.Contains(w, "/") {
		ap, ae := netip.ParsePrefix(a)
		wp, we := netip.ParsePrefix(w)
		return ae == nil && we == nil && ap == wp
	}
	a = strings.TrimSuffix(a, "/128")
	ai, ae := netip.ParseAddr(a)
	wi, we := netip.ParseAddr(w)
	return ae == nil && we == nil && ai == wi
}

func (c *ROSClient) ipv6RouterInterfaceMatches(ctx context.Context, conn rosConnConfig, liveIPv4, existingIface string) (bool, error) {
	ip, err := netip.ParseAddr(liveIPv4)
	if err != nil || !ip.Is4() {
		return false, fmt.Errorf("invalid container IPv4 %q", liveIPv4)
	}
	rows, err := c.rosPrint(ctx, conn, "/ip/address", []string{"address", "interface", "disabled"})
	if err != nil {
		return false, fmt.Errorf("read RouterOS IPv4 interfaces: %w", err)
	}
	interfaces := map[string]bool{}
	hasExpectedGateway := false
	for _, row := range rows {
		if isTruthyROS(row["disabled"]) {
			continue
		}
		prefix, err := netip.ParsePrefix(strField(row, "address"))
		iface := strField(row, "interface")
		if err == nil && prefix.Addr().Is4() && prefix.Contains(ip) && iface != "" {
			interfaces[iface] = true
			if iface == existingIface && prefix.Addr().As4()[3] == 1 {
				hasExpectedGateway = true
			}
		}
	}
	return len(interfaces) == 1 && interfaces[existingIface] && hasExpectedGateway, nil
}
