package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReconcileManagedContainerIP(t *testing.T) {
	type table = []map[string]any
	tests := []struct {
		name        string
		ip          string
		guards      table
		routes      table
		health      table
		wantErr     bool
		wantPatches int
	}{
		{"stale managed entries", "172.19.0.98", table{{".id": "*1", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99/32", "comment": "AWG_Accept_Container"}}, table{{".id": "*2", "dst-address": "0.0.0.0/0", "routing-table": "vpn", "gateway": "172.19.0.99%veth", "comment": "AmneziaWGRoS_default", "disabled": "true"}}, table{{".id": "*3", "type": "http-get", "port": "8081", "host": "172.19.0.99", "comment": "AWG_Health", "disabled": "true"}}, false, 4},
		{"unknown live address", "", nil, nil, nil, true, 0},
		{"ambiguous guard", "172.19.0.98", table{{".id": "*1", "comment": "AWG_Accept_Container"}, {".id": "*2", "comment": "AWG_Accept_Container"}}, nil, nil, true, 0},
		{"modified guard", "172.19.0.98", table{{".id": "*1", "chain": "forward", "action": "accept", "src-address": "172.19.0.99", "comment": "AWG_Accept_Container"}}, nil, nil, true, 0},
		{"manual rules untouched", "172.19.0.98", table{{".id": "*1", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99", "comment": "manual"}}, table{{".id": "*2", "dst-address": "0.0.0.0/0", "routing-table": "vpn", "gateway": "172.19.0.99", "comment": "manual"}}, nil, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var patches []map[string]string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					var body map[string]string
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					patches = append(patches, body)
					_, _ = w.Write([]byte(`{}`))
					return
				}
				var rows table
				switch {
				case strings.Contains(r.URL.Path, "/ip/firewall/mangle"):
					rows = tc.guards
				case strings.Contains(r.URL.Path, "/ip/route"):
					rows = tc.routes
				case strings.Contains(r.URL.Path, "/tool/netwatch"):
					rows = tc.health
				case strings.Contains(r.URL.Path, "/ip/firewall/nat"):
					if tc.name == "stale managed entries" {
						rows = table{{".id": "*4", "chain": "dstnat", "action": "dst-nat", "protocol": "udp", "dst-port": "51821", "to-ports": "51820", "to-addresses": "172.19.0.99", "comment": "AWG_Server_DSTNAT", "disabled": "true"}}
					}
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				if rows == nil {
					rows = table{}
				}
				_ = json.NewEncoder(w).Encode(rows)
			}))
			defer srv.Close()
			c := &ROSClient{}
			conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), routeTable: "vpn", mode: ROSModeAddressList}
			err := c.reconcileManagedContainerIP(context.Background(), conn, tc.ip)
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v", err)
			}
			if len(patches) != tc.wantPatches {
				t.Fatalf("patches = %+v", patches)
			}
			for _, p := range patches {
				if len(p) != 1 {
					t.Fatalf("must not modify unrelated settings: %+v", p)
				}
				for _, v := range p {
					if v != tc.ip && v != tc.ip+"%veth" {
						t.Fatalf("unexpected value %q", v)
					}
				}
			}
		})
	}
}

func TestReconcileManagedContainerIPManualMode(t *testing.T) {
	rows := map[string]map[string]any{
		"/rest/ip/firewall/mangle": {".id": "*1", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99", "comment": "AWG_Accept_Container"},
		"/rest/ip/route":           {".id": "*2", "dst-address": "0.0.0.0/0", "routing-table": "vpn", "gateway": "172.19.0.99", "comment": "AmneziaWGRoS_default", "disabled": "true"},
	}
	var writes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimSuffix(r.URL.Path, "/print")
		if r.Method == http.MethodPatch {
			path, _, _ = strings.Cut(path, "/*")
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/print") {
			_ = json.NewEncoder(w).Encode([]map[string]any{rows[path]})
			return
		}
		if r.Method == http.MethodPatch {
			var fields map[string]string
			if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
				t.Error(err)
				return
			}
			for key, value := range fields {
				rows[path][key] = value
			}
			writes++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), routeTable: "vpn", mode: ROSModeManual}
	if err := c.reconcileManagedContainerIP(context.Background(), conn, "172.19.0.98"); err != nil {
		t.Fatal(err)
	}
	if writes != 2 || strField(rows["/rest/ip/firewall/mangle"], "src-address") != "172.19.0.98" || strField(rows["/rest/ip/route"], "gateway") != "172.19.0.98" {
		t.Fatalf("manual mode did not repair managed entries: writes=%d rows=%v", writes, rows)
	}
}

func TestReconcileManagedContainerIPBGP(t *testing.T) {
	var patch map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				t.Error(err)
			}
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{".id": "*1", "name": "awg-ctl-bgp", "comment": "awg-ctl:bgp", "remote.address": "172.19.0.99/32"}})
	}))
	defer srv.Close()
	c := &ROSClient{}
	conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), mode: ROSModeBGP}
	if err := c.reconcileManagedContainerIP(context.Background(), conn, "172.19.0.98"); err != nil {
		t.Fatal(err)
	}
	if len(patch) != 1 || patch["remote.address"] != "172.19.0.98/32" {
		t.Fatalf("unexpected patch: %+v", patch)
	}
}

func TestReconcileAuxiliaryIPWithoutGuard(t *testing.T) {
	for _, mode := range []string{ROSModeManual, ROSModeBGP} {
		t.Run(mode, func(t *testing.T) {
			patches := map[string]map[string]string{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					var patch map[string]string
					if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
						t.Error(err)
					}
					patches[r.URL.Path] = patch
					_, _ = w.Write([]byte(`{}`))
					return
				}
				rows := []map[string]any{}
				switch {
				case strings.Contains(r.URL.Path, "/tool/netwatch"):
					rows = append(rows, map[string]any{".id": "*1", "comment": "AWG_Health", "type": "http-get", "port": "8081", "host": "172.19.0.99", "disabled": "true"})
				case strings.Contains(r.URL.Path, "/ip/firewall/nat"):
					rows = append(rows, map[string]any{".id": "*2", "comment": "AWG_Server_DSTNAT", "chain": "dstnat", "action": "dst-nat", "protocol": "udp", "dst-port": "51821", "to-ports": "51820", "to-addresses": "172.19.0.99", "disabled": "true"})
				}
				_ = json.NewEncoder(w).Encode(rows)
			}))
			defer srv.Close()
			c := &ROSClient{}
			conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), mode: mode}
			if err := c.reconcileManagedContainerIP(context.Background(), conn, "172.19.0.98"); err != nil {
				t.Fatal(err)
			}
			if len(patches) != 2 || patches["/rest/tool/netwatch/*1"]["host"] != "172.19.0.98" || patches["/rest/ip/firewall/nat/*2"]["to-addresses"] != "172.19.0.98" {
				t.Fatalf("patches = %+v", patches)
			}
			for _, patch := range patches {
				if len(patch) != 1 {
					t.Fatalf("unexpected fields: %+v", patch)
				}
			}
		})
	}
}

func TestReconcileIPFailuresDoNotBlockOtherObjects(t *testing.T) {
	patches := map[string]map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var p map[string]string
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Error(err)
			}
			patches[r.URL.Path] = p
			_, _ = w.Write([]byte(`{}`))
			return
		}
		rows := make([]map[string]any, 0)
		switch {
		case strings.Contains(r.URL.Path, "/tool/netwatch"), strings.Contains(r.URL.Path, "/ip/dns/static"):
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		case strings.Contains(r.URL.Path, "/ip/firewall/mangle"):
			rows = []map[string]any{{".id": "*1", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99", "comment": "AWG_Accept_Container"}}
		case strings.Contains(r.URL.Path, "/ip/route"):
			rows = []map[string]any{{".id": "*2", "dst-address": "0.0.0.0/0", "routing-table": "vpn", "gateway": "172.19.0.99", "comment": "AmneziaWGRoS_default"}}
		case strings.Contains(r.URL.Path, "/ip/firewall/nat"):
			rows = []map[string]any{{".id": "*3", "comment": "AWG_Server_DSTNAT", "chain": "dstnat", "action": "dst-nat", "protocol": "udp", "dst-port": "51821", "to-ports": "51820", "to-addresses": "172.19.0.99"}}
		}
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer srv.Close()
	pol := &PolicyEngine{rules: []PolicyRule{{Action: ActionProxy, Kind: RuleDomain, Value: "example.com"}}}
	c := &ROSClient{policy: pol}
	conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), routeTable: "vpn", mode: ROSModeAddressList, syncDomains: true}
	err := c.reconcileManagedContainerIP(context.Background(), conn, "172.19.0.98")
	if err == nil || !strings.Contains(err.Error(), "health probe") || !strings.Contains(err.Error(), "DNS") {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(patches) != 3 || patches["/rest/ip/firewall/mangle/*1"]["src-address"] != "172.19.0.98" || patches["/rest/ip/route/*2"]["gateway"] != "172.19.0.98" || patches["/rest/ip/firewall/nat/*3"]["to-addresses"] != "172.19.0.98" {
		t.Fatalf("patches = %+v", patches)
	}
}

func TestReconcileRouteRequiresEnabledGuardBeforeMark(t *testing.T) {
	guard := func(disabled bool) map[string]any {
		return map[string]any{".id": "*1", "comment": "AWG_Accept_Container", "chain": "prerouting", "action": "accept", "src-address": "172.19.0.99", "disabled": disabled}
	}
	mark := func(disabled bool) map[string]any {
		return map[string]any{".id": "*2", "comment": "AWG_Mark_AddressList", "chain": "prerouting", "action": "mark-connection", "disabled": disabled}
	}
	for _, tc := range []struct {
		name      string
		rows      []map[string]any
		wantErr   bool
		wantRoute bool
	}{
		{"guard absent", nil, true, false},
		{"guard disabled", []map[string]any{guard(true), mark(false)}, true, false},
		{"guard after mark", []map[string]any{mark(false), guard(false)}, true, false},
		{"guard before mark", []map[string]any{guard(false), mark(false)}, false, true},
		{"earlier mark disabled", []map[string]any{mark(true), guard(false)}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patches := map[string]bool{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPatch {
					patches[r.URL.Path] = true
					_, _ = w.Write([]byte(`{}`))
					return
				}
				rows := tc.rows
				if strings.Contains(r.URL.Path, "/ip/route") {
					rows = []map[string]any{{".id": "*3", "comment": "AmneziaWGRoS_default", "dst-address": "0.0.0.0/0", "routing-table": "vpn", "gateway": "172.19.0.99"}}
				}
				if rows == nil {
					rows = []map[string]any{}
				}
				_ = json.NewEncoder(w).Encode(rows)
			}))
			defer srv.Close()
			c := &ROSClient{}
			conn := rosConnConfig{baseURL: srv.URL, user: "admin", client: srv.Client(), mode: ROSModeAddressList, routeTable: "vpn"}
			err := c.reconcileCoreManagedContainerIP(context.Background(), conn, "172.19.0.98")
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v", err)
			}
			if patches["/rest/ip/route/*3"] != tc.wantRoute {
				t.Fatalf("patches = %+v", patches)
			}
		})
	}
}
