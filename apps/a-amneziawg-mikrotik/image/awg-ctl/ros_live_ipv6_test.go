package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReconcileManagedContainerIPv6(t *testing.T) {
	rows := map[string][]map[string]any{
		"/ipv6/address":         {{".id": "*1", "comment": "awg-ctl: Container IPv6 GW", "address": "fd00:172:18:0::1/64", "interface": "bridge", "disabled": "false"}},
		"/ipv6/firewall/nat":    {{".id": "*2", "comment": "AWG_Container_IPv6_NAT", "chain": "srcnat", "action": "masquerade", "src-address": "fd00:172:18:0::/64", "disabled": "true"}},
		"/ipv6/firewall/mangle": {{".id": "*3", "comment": "AWG_Accept_Container", "chain": "prerouting", "action": "accept", "src-address": "fd00:172:18:0::99", "disabled": "false"}},
		"/ipv6/route":           {{".id": "*4", "comment": "AmneziaWGRoS_default", "dst-address": "::/0", "routing-table": "awg", "gateway": "fd00:172:18:0::99", "disabled": "false"}},
		"/ip/address":           {{"address": "172.19.0.1/24", "interface": "bridge", "disabled": "false"}},
	}
	writes := 0
	failNextRoute := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/rest")
		if r.Method == http.MethodPost && strings.HasSuffix(path, "/print") {
			_ = json.NewEncoder(w).Encode(rows[strings.TrimSuffix(path, "/print")])
			return
		}
		if r.Method == http.MethodPatch {
			idx := strings.LastIndex(path, "/")
			base, id := path[:idx], path[idx+1:]
			if failNextRoute && base == "/ipv6/route" {
				failNextRoute = false
				http.Error(w, "temporary router error", http.StatusInternalServerError)
				return
			}
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			for _, row := range rows[base] {
				if row[".id"] == id {
					for k, v := range patch {
						row[k] = v
					}
					writes++
					_ = json.NewEncoder(w).Encode(row)
					return
				}
			}
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	c := NewROSClient(t.TempDir(), nil)
	defer c.Close()
	c.Configure(AppSettings{ROSURL: server.URL, ROSUser: "admin", ROSRouteTable: "awg", ROSMode: ROSModeAddressList})
	conn := c.connSnapshot()
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.98"); err != nil {
		t.Fatal(err)
	}
	if writes != 4 || rows["/ipv6/firewall/mangle"][0]["src-address"] != "fd00:172:19:0::98" || rows["/ipv6/route"][0]["gateway"] != "fd00:172:19:0::98" || rows["/ipv6/address"][0]["address"] != "fd00:172:19:0::1/64" || rows["/ipv6/firewall/nat"][0]["src-address"] != "fd00:172:19:0::/64" || rows["/ipv6/firewall/nat"][0]["disabled"] != "true" {
		t.Fatalf("unexpected state (writes=%d): %+v", writes, rows)
	}
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.98"); err != nil || writes != 4 {
		t.Fatalf("reconcile should be idempotent: writes=%d err=%v", writes, err)
	}
	rows["/ipv6/firewall/mangle"] = append(rows["/ipv6/firewall/mangle"], map[string]any{".id": "*5", "comment": "AWG_Accept_Container"})
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.99"); err == nil || writes != 4 {
		t.Fatalf("duplicate must fail before writes: writes=%d err=%v", writes, err)
	}
	rows["/ipv6/firewall/mangle"] = rows["/ipv6/firewall/mangle"][:1]
	failNextRoute = true
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.99"); err == nil {
		t.Fatal("expected failure when RouterOS rejects update")
	}
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.99"); err != nil {
		t.Fatalf("retry should complete partial update: %v", err)
	}
	if got := rows["/ipv6/route"][0]["gateway"]; got != "fd00:172:19:0::99" {
		t.Fatalf("retry left stale gateway: %v", got)
	}
	guard := rows["/ipv6/firewall/mangle"][0]
	mark := map[string]any{".id": "*6", "chain": "prerouting", "action": "mark-routing", "comment": "custom mark", "new-routing-mark": "awg", "disabled": "false"}
	rows["/ipv6/firewall/mangle"] = []map[string]any{mark, guard}
	before := writes
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.100"); err == nil || !strings.Contains(err.Error(), "unsafe RouterOS IPv6 schema") {
		t.Fatalf("expected unsafe IPv6 order error, got %v", err)
	}
	if got := rows["/ipv6/route"][0]["gateway"]; got != "fd00:172:19:0::99" || writes != before+1 {
		t.Fatalf("route changed despite misplaced guard: gateway=%v writes=%d", got, writes-before)
	}
	rows["/ipv6/firewall/mangle"] = []map[string]any{guard, mark}
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.100"); err != nil {
		t.Fatalf("retry after correcting guard order: %v", err)
	}
	if got := rows["/ipv6/route"][0]["gateway"]; got != "fd00:172:19:0::100" {
		t.Fatalf("IPv6 route did not update after guard was moved: %v", got)
	}
	guard["disabled"] = "true"
	if err := c.reconcileManagedContainerIPv6ULA(context.Background(), conn, "172.19.0.101"); err == nil || !strings.Contains(err.Error(), "unsafe RouterOS IPv6 schema") {
		t.Fatalf("expected disabled guard to block an active route update, got %v", err)
	}
	if got := rows["/ipv6/route"][0]["gateway"]; got != "fd00:172:19:0::100" || guard["disabled"] != "true" {
		t.Fatalf("route changed or guard was enabled: gateway=%v guard=%v", got, guard)
	}
}

func TestReconcileIPv6DoesNothingWithoutDerivedInterfaceAddress(t *testing.T) {
	c := NewROSClient(t.TempDir(), nil)
	defer c.Close()
	// Loopback exists but does not have the expected container ULA.
	if err := c.reconcileManagedContainerIPv6(context.Background(), rosConnConfig{}, "172.19.0.98", "lo"); err != nil {
		// macOS names loopback lo0; an absent interface also must not mutate RouterOS.
		if !strings.Contains(err.Error(), "IPv6 interface") {
			t.Fatal(err)
		}
	}
}
