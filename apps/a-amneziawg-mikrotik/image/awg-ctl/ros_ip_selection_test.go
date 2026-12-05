package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestROSRESTPrintHonoursContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer srv.Close()
	ros := NewROSClient(t.TempDir(), nil)
	defer ros.Close()
	ros.Configure(AppSettings{ROSURL: srv.URL, ROSUser: "admin"})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := ros.rosPrint(ctx, ros.connSnapshot(), "/ip/route", nil); err == nil {
		t.Fatal("expected deadline error")
	}
}

func TestUniqueInterfaceIPv4(t *testing.T) {
	parse := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	if got := uniqueInterfaceIPv4([]net.Addr{parse("172.19.0.98/24"), parse("169.254.0.1/16")}); got != "172.19.0.98" {
		t.Fatalf("got %q", got)
	}
	if got := uniqueInterfaceIPv4([]net.Addr{parse("172.19.0.98/24"), parse("172.19.0.99/24")}); got != "" {
		t.Fatalf("ambiguous addresses must be rejected, got %q", got)
	}
}

func TestRouterOSUsesCurrentContainerIPOverStaleSetting(t *testing.T) {
	ros := NewROSClient(t.TempDir(), NewRingLogger(10))
	defer ros.Close()
	current := "172.19.0.98"
	ros.SetAutoGatewayFn(func() string { return current })
	ros.Configure(AppSettings{ROSURL: "http://172.19.0.1", ROSUser: "admin", ROSContainerIP: "172.19.0.99"})
	if got := ros.connSnapshot().gatewayIP; got != current {
		t.Fatalf("gateway = %q, want current %q", got, current)
	}
	if status := ros.Status(); status.GatewayIP != current || status.AutoGatewayIP != current {
		t.Fatalf("status did not use live address: %+v", status)
	}
	current = "172.19.0.97"
	if got := ros.connSnapshot().gatewayIP; got != current {
		t.Fatalf("gateway after address change = %q, want %q", got, current)
	}
	current = "not-an-address"
	if got := ros.liveContainerIPv4(); got != "" {
		t.Fatalf("invalid live address accepted: %q", got)
	}
}

func TestPeriodicSyncRepairsLiveContainerIP(t *testing.T) {
	rows := map[string]map[string]string{
		"/rest/ip/firewall/mangle": {".id": "*1", "comment": "AWG_Accept_Container", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99"},
		"/rest/ip/route":           {".id": "*2", "comment": "AmneziaWGRoS_default", "dst-address": "0.0.0.0/0", "routing-table": "AmneziaWGRoS", "gateway": "172.19.0.99"},
		"/rest/tool/netwatch":      {".id": "*3", "comment": "AWG_Health", "type": "http-get", "port": "8081", "host": "172.19.0.99", "disabled": "true"},
		"/rest/ip/firewall/nat":    {".id": "*4", "comment": "AWG_Server_DSTNAT", "chain": "dstnat", "action": "dst-nat", "protocol": "udp", "dst-port": "51821", "to-ports": "51820", "to-addresses": "172.19.0.99", "disabled": "true"},
	}
	var patches int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/print") {
			row := rows[strings.TrimSuffix(r.URL.Path, "/print")]
			_ = json.NewEncoder(w).Encode([]map[string]string{row})
			return
		}
		if r.Method == http.MethodPatch {
			path, _, _ := strings.Cut(r.URL.Path, "/*")
			row := rows[path]
			var fields map[string]string
			if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
				t.Error(err)
				return
			}
			for key, value := range fields {
				row[key] = value
			}
			patches++
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	ros := NewROSClient(t.TempDir(), NewRingLogger(10))
	defer ros.Close()
	current := "172.19.0.98"
	ros.SetAutoGatewayFn(func() string { return current })
	ros.Configure(AppSettings{ROSURL: srv.URL, ROSUser: "admin", ROSMode: ROSModeGateway, ROSRouteTable: "AmneziaWGRoS"})
	ros.mu.Lock()
	ros.nextRetryAt = time.Now().Add(time.Hour)
	ros.mu.Unlock()
	if err := ros.SyncPeriodic(nil); err != nil {
		t.Fatal(err)
	}
	if patches != 4 || rows["/rest/ip/firewall/mangle"]["src-address"] != current || rows["/rest/ip/route"]["gateway"] != current || rows["/rest/ip/firewall/nat"]["to-addresses"] != current || rows["/rest/tool/netwatch"]["host"] != current {
		t.Fatalf("first sync: patches=%d rows=%v", patches, rows)
	}
	if rows["/rest/ip/firewall/nat"]["disabled"] != "true" || rows["/rest/tool/netwatch"]["disabled"] != "true" {
		t.Fatal("disabled state changed")
	}
	if err := ros.SyncPeriodic(nil); err != nil {
		t.Fatal(err)
	}
	if patches != 4 {
		t.Fatalf("unchanged address caused %d writes", patches)
	}
	current = "172.19.0.97"
	if err := ros.SyncPeriodic(nil); err != nil {
		t.Fatal(err)
	}
	if patches != 8 || rows["/rest/ip/firewall/mangle"]["src-address"] != current || rows["/rest/ip/route"]["gateway"] != current {
		t.Fatalf("IP change not reconciled: patches=%d rows=%v", patches, rows)
	}
}
