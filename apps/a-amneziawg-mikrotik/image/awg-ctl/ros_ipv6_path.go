package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

type rosIPv6Path struct {
	container       netip.Prefix
	routerInterface string
	routerULA       netip.Addr
}

func (c *ROSClient) containerIPv6Addrs() ([]netip.Prefix, error) {
	c.mu.Lock()
	manager := c.mgr
	c.mu.Unlock()
	if manager == nil || manager.LanIface() == "" || !isLinuxIPv6PolicyActive() {
		return nil, nil
	}
	iface, err := net.InterfaceByName(manager.LanIface())
	if err != nil {
		return nil, fmt.Errorf("discover IPv6 on container interface %q: %w", manager.LanIface(), err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("list IPv6 on container interface %q: %w", manager.LanIface(), err)
	}
	var prefixes []netip.Prefix
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is6() && prefix.Addr().IsGlobalUnicast() {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, nil
}

func (c *ROSClient) resolveROSIPv6Path(ctx context.Context, conn rosConnConfig) (*rosIPv6Path, error) {
	addrs, err := c.containerIPv6Addrs()
	if err != nil || len(addrs) == 0 {
		return nil, err
	}
	settings, err := c.rosPrint(ctx, conn, "/ipv6/settings", []string{"disable-ipv6", "forward"})
	if isMissingROSMenu(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(settings) != 1 || isTruthyROS(settings[0]["disable-ipv6"]) {
		return nil, nil
	}
	if !isTruthyROS(settings[0]["forward"]) {
		return nil, fmt.Errorf("RouterOS IPv6 forwarding is disabled")
	}
	v4rows, err := c.rosPrint(ctx, conn, "/ip/address", []string{"address", "interface", "disabled"})
	if err != nil {
		return nil, err
	}
	v6rows, err := c.rosPrint(ctx, conn, "/ipv6/address", []string{"address", "interface", "disabled"})
	if err != nil {
		return nil, err
	}
	return selectROSIPv6Path(conn.gatewayIP, addrs, v4rows, v6rows)
}

func selectROSIPv6Path(containerV4 string, addrs []netip.Prefix, v4rows, v6rows []map[string]any) (*rosIPv6Path, error) {
	ip4, err := netip.ParseAddr(containerV4)
	if err != nil || !ip4.Is4() {
		return nil, fmt.Errorf("invalid IPv4 container next hop %q", containerV4)
	}
	var routerIface string
	var routerV4 netip.Addr
	for _, row := range v4rows {
		if isTruthyROS(row["disabled"]) {
			continue
		}
		prefix, err := netip.ParsePrefix(strField(row, "address"))
		if err != nil || !prefix.Contains(ip4) || strField(row, "interface") == "" {
			continue
		}
		if routerIface != "" && (routerIface != strField(row, "interface") || routerV4 != prefix.Addr()) {
			return nil, fmt.Errorf("ambiguous RouterOS interface for container %s", ip4)
		}
		routerIface = strField(row, "interface")
		routerV4 = prefix.Addr()
	}
	if routerIface == "" {
		return nil, fmt.Errorf("cannot identify RouterOS interface for container %s", ip4)
	}
	var native []netip.Prefix
	var derived *rosIPv6Path
	derivedIP, _, _ := deriveDualStackULA(containerV4)
	wantULA, _ := netip.ParseAddr(derivedIP)
	for _, addr := range addrs {
		if addr.Addr() == wantULA {
			v := ip4.As4()
			ip, err := netip.ParseAddr(fmt.Sprintf("fd00:%d:%d:%d::%d", v[0], v[1], v[2], routerV4.As4()[3]))
			if err != nil || ip == addr.Addr() {
				return nil, fmt.Errorf("invalid managed IPv6 gateway on %s", routerIface)
			}
			derived = &rosIPv6Path{container: addr, routerInterface: routerIface, routerULA: ip}
			continue
		}
		for _, row := range v6rows {
			if isTruthyROS(row["disabled"]) || strField(row, "interface") != routerIface {
				continue
			}
			prefix, err := netip.ParsePrefix(strField(row, "address"))
			if err == nil && prefix.Contains(addr.Addr()) && prefix.Addr() != addr.Addr() {
				native = append(native, addr)
				break
			}
		}
	}
	if len(native) == 1 {
		return &rosIPv6Path{container: native[0], routerInterface: routerIface}, nil
	}
	if derived != nil {
		return derived, nil
	}
	return nil, fmt.Errorf("cannot select a unique on-link IPv6 next hop on %s", routerIface)
}

func (c *ROSClient) ensureROSIPv6Path(ctx context.Context, conn rosConnConfig, path rosIPv6Path) error {
	if !path.routerULA.IsValid() {
		return nil // RouterOS already has an on-link prefix for the native IPv6 address.
	}
	const comments = "awg-ctl: Container IPv6 GW"
	addrs, err := c.rosPrint(ctx, conn, "/ipv6/address", []string{".id", "address", "interface", "disabled", "comment"})
	if err != nil {
		return err
	}
	hasAddr := false
	for _, row := range addrs {
		addr := strField(row, "address")
		if strField(row, "interface") == path.routerInterface && !isTruthyROS(row["disabled"]) && rosAddrMatchPrefixOrIP(addr, path.routerULA.String()) {
			hasAddr = true
		}
	}
	if !hasAddr {
		if err := c.rosAdd(ctx, conn, "/ipv6/address", map[string]string{
			"address": netip.PrefixFrom(path.routerULA, path.container.Bits()).String(), "interface": path.routerInterface,
			"advertise": "no", "comment": comments,
		}); err != nil {
			return err
		}
	}

	rules, err := c.rosPrint(ctx, conn, "/ipv6/firewall/nat", []string{"chain", "action", "src-address", "disabled"})
	if err != nil {
		return err
	}
	subnet := path.container.Masked().String()
	for _, row := range rules {
		if !isTruthyROS(row["disabled"]) && strField(row, "chain") == "srcnat" && strField(row, "action") == "masquerade" &&
			ipv6FieldEqual(strings.TrimSpace(strField(row, "src-address")), subnet) {
			return nil
		}
	}
	return c.rosAdd(ctx, conn, "/ipv6/firewall/nat", map[string]string{
		"chain": "srcnat", "src-address": subnet, "action": "masquerade", "comment": "AWG_Container_IPv6_NAT",
	})
}
