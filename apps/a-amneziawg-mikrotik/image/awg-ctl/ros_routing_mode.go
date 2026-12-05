package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	rosIPv4ManglePath = "/ip/firewall/mangle"
	rosIPv6ManglePath = "/ipv6/firewall/mangle"
)

func fasttrackMatchesAWGMark(selector, mark string) bool {
	selector = strings.TrimSpace(selector)
	if excluded, negated := strings.CutPrefix(selector, "!"); negated {
		return excluded != mark
	}
	return selector == "" || selector == mark
}

func rosRowBefore(rows []map[string]any, first, second string) bool {
	for _, row := range rows {
		switch strField(row, ".id") {
		case first:
			return true
		case second:
			return false
		}
	}
	return false
}

func (c *ROSClient) upsertOwnedMangle(ctx context.Context, conn rosConnConfig, path string, rows []map[string]any, comment string, fields map[string]string, before string) (id string, changed bool, err error) {
	var existing map[string]any
	for _, row := range rows {
		if strField(row, "comment") != comment {
			continue
		}
		if existing != nil || strField(row, ".id") == "" || strField(row, "chain") != fields["chain"] || strField(row, "action") != fields["action"] {
			return "", false, fmt.Errorf("ambiguous %s rule %q", path, comment)
		}
		existing = row
	}
	if existing == nil {
		fields["comment"] = comment
		if before != "" {
			fields["place-before"] = before
		}
		err = c.rosAdd(ctx, conn, path, fields)
		return "", err == nil, err
	}
	id = strField(existing, ".id")
	changed = isTruthyROS(existing["disabled"])
	for key, value := range fields {
		current := strField(existing, key)
		equal := current == value
		if key == "passthrough" {
			if current == "" && fields["action"] == "mark-connection" {
				equal = value == "yes" // RouterOS defaults to passthrough for a new connection mark.
			} else if current != "" {
				equal = isTruthyROS(current) == (value == "yes")
			}
		}
		if key == "src-address" || key == "dst-address" {
			equal = equal || rosAddrMatchPrefixOrIP(current, value)
		}
		changed = changed || !equal
	}
	if !changed {
		return id, false, nil
	}
	fields["disabled"] = "no"
	err = c.rosSet(ctx, conn, path, id, fields)
	return id, err == nil, err
}

func isMissingROSMenu(err error) bool {
	var rest *rosHTTPError
	if errors.As(err, &rest) && rest.StatusCode == http.StatusNotFound {
		return true
	}
	var trap *rosBinTrapError
	return errors.As(err, &trap) && strings.Contains(strings.ToLower(trap.Message), "no such command")
}

var rosModeMangleFields = []string{".id", "comment", "chain", "action", "disabled", "in-interface-list", "dst-address-list",
	"connection-mark", "connection-state", "new-connection-mark", "new-routing-mark"}

func staleAWGMangle(row map[string]any, mode string) (stale bool, valid bool) {
	comment := strField(row, "comment")
	action := strField(row, "action")
	isMarkedMode := mode == ROSModeGateway || mode == ROSModeAddressList
	switch comment {
	case "AWG_GW_Mark_All":
		stale = mode != ROSModeGateway
		valid = action == "mark-connection" && strField(row, "in-interface-list") == "LAN" && strField(row, "new-connection-mark") != "" && strField(row, "dst-address-list") == ""
	case "AWG_Mark_AddressList":
		stale = mode != ROSModeAddressList
		valid = action == "mark-connection" && strField(row, "in-interface-list") == "LAN" && strField(row, "new-connection-mark") != "" && strField(row, "dst-address-list") != ""
	case "AWG_Route_Conn", "AWG_Route_New":
		stale = !isMarkedMode
		valid = action == "mark-routing" && strField(row, "in-interface-list") == "LAN" &&
			strField(row, "new-routing-mark") != "" && strField(row, "new-routing-mark") == strField(row, "connection-mark")
	case "AWG_GW_Bypass_10", "AWG_GW_Bypass_172", "AWG_GW_Bypass_192", "AWG_GW_Bypass_LL", "AWG_GW_Bypass_ULA", "AWG_GW_Bypass_Mcast":
		stale = mode != ROSModeGateway
		valid = action == "accept" && strField(row, "in-interface-list") == "LAN"
	default:
		return false, false
	}
	return stale, valid && strField(row, "chain") == "prerouting" && strField(row, ".id") != ""
}

func checkAWGMangleTransition(rows []map[string]any, mode, table, list string) (stale []string, targetReady bool, err error) {
	target := "AWG_GW_Mark_All"
	if mode == ROSModeAddressList {
		target = "AWG_Mark_AddressList"
	}
	classifier := false
	seen := make(map[string]bool)
	for _, row := range rows {
		if isTruthyROS(row["disabled"]) {
			continue
		}
		comment := strField(row, "comment")
		if marker, valid := staleAWGMangle(row, mode); marker {
			if !valid || seen[comment] {
				return nil, false, fmt.Errorf("ambiguous managed mangle rule %q", comment)
			}
			seen[comment] = true
			stale = append(stale, strField(row, ".id"))
		}
		if comment == target && strField(row, "chain") == "prerouting" && strField(row, "in-interface-list") == "LAN" &&
			strField(row, "action") == "mark-connection" && strField(row, "new-connection-mark") == table &&
			strField(row, "connection-mark") == "no-mark" && strField(row, "connection-state") == "new" &&
			(mode != ROSModeAddressList || strField(row, "dst-address-list") == list) {
			classifier = true
		}
		if classifier && strField(row, "chain") == "prerouting" && strField(row, "in-interface-list") == "LAN" &&
			strField(row, "action") == "mark-routing" && strField(row, "connection-mark") == table &&
			strField(row, "new-routing-mark") == table {
			targetReady = true
		}
	}
	return stale, targetReady, nil
}

// Called under syncMu. Existing managed routing remains in effect until the
// replacement's classifier and route, or its BGP session, can carry traffic.
func (c *ROSClient) reconcileManagedRoutingMode(ctx context.Context, conn rosConnConfig, mode, table, list string) error {
	type retire struct{ path, id string }
	var obsolete []retire
	for _, path := range []string{rosIPv4ManglePath, rosIPv6ManglePath} {
		rows, err := c.rosPrint(ctx, conn, path, rosModeMangleFields)
		if isMissingROSMenu(err) && path == rosIPv6ManglePath {
			continue
		}
		if err != nil {
			return fmt.Errorf("verify %s before mode transition: %w", path, err)
		}
		stale, ready, err := checkAWGMangleTransition(rows, mode, table, list)
		if err != nil {
			return err
		}
		replacingBGP := path == rosIPv4ManglePath && c.bgpSpeaker != nil && c.bgpSpeaker.IsRunning() &&
			(mode == ROSModeGateway || mode == ROSModeAddressList)
		if len(stale) == 0 && !replacingBGP {
			continue
		}
		switch mode {
		case ROSModeGateway, ROSModeAddressList:
			if !ready {
				return fmt.Errorf("RouterOS: сначала примените схему режима %s (%s)", mode, path)
			}
			if err := c.verifyModeDefaultRoute(ctx, conn, path, table); err != nil {
				return err
			}
		case ROSModeBGP:
			if path == rosIPv6ManglePath {
				return errors.New("RouterOS: экспорт BGP поддерживает IPv4. Существующие IPv6-правила сохранены до явной настройки IPv6")
			}
			c.mu.Lock()
			pathCheckPending := c.mgr != nil && !c.bgpHealthChecked
			pathError := c.status.BGPPathError
			c.mu.Unlock()
			if pathError != "" {
				return fmt.Errorf("RouterOS: путь AWG для BGP недоступен: %s", pathError)
			}
			if pathCheckPending || c.bgpSpeaker.Status().AnnouncementsPending {
				return errors.New("RouterOS: ожидается проверка пути AWG и отправка BGP-маршрутов")
			}
		default:
			return errors.New("RouterOS: перед переходом в manual отключите управляемую схему маркировки после проверки ручных маршрутов")
		}
		for _, id := range stale {
			obsolete = append(obsolete, retire{path, id})
		}
	}
	for _, rule := range obsolete {
		if err := c.rosSet(ctx, conn, rule.path, rule.id, map[string]string{"disabled": "yes"}); err != nil {
			return fmt.Errorf("retire obsolete rule %s %s: %w", rule.path, rule.id, err)
		}
	}
	return nil
}

func (c *ROSClient) verifyModeDefaultRoute(ctx context.Context, conn rosConnConfig, manglePath, table string) error {
	routePath, destination, gateway := "/ip/route", "0.0.0.0/0", conn.gatewayIP
	if manglePath == rosIPv6ManglePath {
		path, err := c.resolveROSIPv6Path(ctx, conn)
		if err != nil {
			return err
		}
		if path == nil {
			return fmt.Errorf("RouterOS: IPv6 route transition requires a verified container next hop")
		}
		routePath, destination, gateway = "/ipv6/route", "::/0", path.container.Addr().String()
	}
	routes, err := c.rosPrint(ctx, conn, routePath, []string{"dst-address", "gateway", "routing-table", "disabled", "active", "blackhole"}, "routing-table="+table, "dst-address="+destination)
	if err != nil {
		return err
	}
	for _, row := range routes {
		if strField(row, "dst-address") == destination && strField(row, "routing-table") == table &&
			!isTruthyROS(row["disabled"]) && !isTruthyROS(row["blackhole"]) &&
			rosAddrMatchPrefixOrIP(stripIfaceScope(strField(row, "gateway")), gateway) &&
			(strField(row, "active") == "" || isTruthyROS(row["active"])) {
			return nil
		}
	}
	return fmt.Errorf("RouterOS: no usable %s route via %s in table %s", destination, gateway, table)
}
