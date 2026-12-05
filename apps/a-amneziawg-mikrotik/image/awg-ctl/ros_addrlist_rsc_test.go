package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAddressListRSCStaticProjectionMatchesPolicy(t *testing.T) {
	p := &PolicyEngine{
		rules: []PolicyRule{
			{Action: ActionDirect, Kind: RuleGeoIP, Value: "direct"},
			{Action: ActionProxy, Kind: RuleGeoIP, Value: "proxy"},
		},
		geo: &GeoStore{ips: map[string]*GeoIPCategory{
			"direct": {Prefixes: []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}},
			"proxy": {Prefixes: []netip.Prefix{
				netip.MustParsePrefix("8.8.8.0/24"),
				netip.MustParsePrefix("149.154.160.0/20"),
				netip.MustParsePrefix("91.108.4.0/22"),
			}},
		}},
	}
	c := &ROSClient{policy: p}
	plan := c.buildDesiredAddressList(rosConnConfig{syncPolicyCIDRs: true, staticPrefixLimit: 2500}, nil)
	_, changes, err := planAddressListRSC("vpn", plan, nil, time.Now(), nil)
	if err != nil || plan.staticCount != 2 || len(changes) != 2 {
		t.Fatalf("incorrect policy delta: %+v, %v", changes, err)
	}
	script, _ := buildAddressListRSC("vpn", changes, time.Now())
	for _, want := range []string{"149.154.160.0/20", "91.108.4.0/22"} {
		if !strings.Contains(script, want) {
			t.Errorf("import omitted policy prefix %s", want)
		}
	}
	if strings.Contains(script, "8.8.8.0/24") {
		t.Error("import included DIRECT prefix")
	}
}

func TestAddressListRSCSnapshotHasItsOwnDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/ip/firewall/address-list/print" {
			t.Errorf("unexpected request: %s", r.URL)
		}
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `[{".id":"*1","list":"vpn","address":"149.154.160.0/20"}]`)
	}))
	defer srv.Close()
	const baseTimeout = 5 * time.Millisecond
	conn := rosConnConfig{baseURL: srv.URL, user: "fixture", client: &http.Client{Timeout: baseTimeout}}
	c := &ROSClient{}
	rows, transport, err := c.listAddressListWithTimeout(context.Background(), conn, nil, "vpn", time.Second, true)
	if err != nil || transport != "rest" || len(rows) != 1 || rows[0].Address != "149.154.160.0/20" {
		t.Fatalf("RSC snapshot failed: %s %+v %v", transport, rows, err)
	}
	if conn.client.Timeout != baseTimeout {
		t.Fatal("RSC timeout leaked into other RouterOS requests")
	}
}

func TestAddressListRSCDeltaAndCap(t *testing.T) {
	const list = "vpn"
	now := time.Now()
	desired := map[string]addrListDesired{}
	for i := 1; i <= 40; i++ {
		addr := fmt.Sprintf("198.51.100.%d", i)
		desired[addr] = addrListDesired{Key: addr, Comment: rosStaticComment, Timeout: rosStaticAddrTimeout, TTL: 24 * time.Hour}
	}
	existing := []addrListRow{
		{ID: "*1", List: list, Address: "198.51.100.1", Comment: "manual"},
		{ID: "*2", List: list, Address: "198.51.100.2", Comment: "manual disabled", Disabled: true},
		{ID: "*3", List: list, Address: "198.51.100.3", Comment: rosStaticComment, Timeout: "23h", Dynamic: true},
		{ID: "*4", List: list, Address: "198.51.100.4", Comment: "awg-ctl", Timeout: "23h", Dynamic: true},
		{ID: "*5", List: list, Address: "198.51.100.101", Comment: "ordinary"},
		{ID: "*6", List: list, Address: "198.51.100.102", Comment: "awg-ctl:static | rule=\n\"$test"},
	}
	result, changes, err := planAddressListRSC(list, addrListPlan{desired: desired}, existing, now, nil)
	if err != nil || result.staticManualCovered != 1 || result.disabledConflicts != 1 || result.staticSynced != 1 {
		t.Fatalf("unexpected reconciliation result: %+v, %v", result, err)
	}
	if len(changes) != 38 || changes[0].row.ID != "*6" || changes[0].want.Key != "" {
		t.Fatalf("unexpected delta: %+v", changes)
	}
	script, count := buildAddressListRSC(list, changes, now)
	if count != rosAddrListRSCLimit || strings.Count(script, ":delay 50ms\n") != count {
		t.Fatalf("incorrect batch limit: %d", count)
	}
	if !strings.Contains(script, `\0A\22\24test`) ||
		!strings.Contains(script, `[:toid "*4"]`) ||
		strings.Contains(script, "/ip/firewall/address-list/print") ||
		strings.Count(script, "/ip/firewall/address-list/find where disabled=yes") != 1 ||
		!strings.Contains(script, "^failure: already have such entry") ||
		strings.Contains(script, "manual") || strings.Contains(script, "ordinary") {
		t.Fatalf("unsafe or incomplete delta: %q", script)
	}
}

func TestAddressListRSCUnconfirmedImportReadsBeforeRetry(t *testing.T) {
	const list = "vpn"
	steps := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		steps++
		w.Header().Set("Content-Type", "application/json")
		switch steps {
		case 1, 4:
			if r.URL.Path != "/rest/ip/firewall/address-list/print" {
				t.Errorf("step %d: expected fresh snapshot, got %s", steps, r.URL.Path)
			}
			rows := []map[string]string{}
			if steps == 4 {
				rows = append(rows, map[string]string{".id": "*1", "list": list, "address": "8.8.8.8", "comment": "awg-ctl:dyn:example.test | rule=full:example.test", "timeout": "4m", "dynamic": "true"})
			}
			_ = json.NewEncoder(w).Encode(rows)
		case 2, 6:
			if r.URL.Path != "/rest/file/add" || r.Method != http.MethodPost {
				t.Errorf("step %d: expected file upload, got %s %s", steps, r.Method, r.URL.Path)
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if !rscFileName.MatchString(body["name"]) ||
				!strings.Contains(body["contents"], "9.9.9.9") ||
				strings.Contains(body["contents"], "8.8.8.8") != (steps == 2) {
				t.Errorf("step %d: incorrect delta body: %+v", steps, body)
			}
			_, _ = fmt.Fprint(w, `{"ret":"file"}`)
		case 3, 7:
			if r.URL.Path != "/rest/execute" {
				t.Errorf("step %d: expected import, got %s", steps, r.URL.Path)
			}
			if steps == 3 {
				// A transport interruption can happen after RouterOS has changed rows.
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
				} else {
					_ = conn.Close()
				}
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"ret": rosAddrListRSCMarker})
		case 5, 8:
			if r.Method != http.MethodDelete || !rscFileName.MatchString(strings.TrimPrefix(r.URL.Path, "/rest/file/")) {
				t.Errorf("step %d: expected cleanup of the batch file, got %s %s", steps, r.Method, r.URL.Path)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected router request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	newClient := func() *ROSClient {
		c := NewROSClient(dir, nil)
		c.Configure(AppSettings{ROSMode: ROSModeAddressList, ROSAddressList: list, ROSAddressListSync: rosAddrListSyncRSC, ROSURL: srv.URL, ROSUser: "fixture"})
		c.dynStore.Record([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("9.9.9.9")}, "example.test", "full:example.test", 5*time.Minute)
		return c
	}
	c := newClient()
	if err := c.SyncAll(nil); err == nil || !strings.Contains(err.Error(), "import unconfirmed") {
		t.Fatalf("expected unconfirmed import, got %v", err)
	}
	state, err := c.readRSCJournal(srv.URL)
	if err != nil || state.File == "" || time.Until(state.Next) < 4*time.Minute {
		t.Fatalf("missing durable retry state: %+v, %v", state, err)
	}
	c.Close()

	c = newClient()
	if err := c.SyncAll(nil); err != nil || steps != 3 {
		t.Fatalf("manual sync after restart bypassed the window: steps=%d, %v", steps, err)
	}
	c.Close()
	state.Next = time.Now().Add(-time.Second)
	if err := c.saveRSCJournal(srv.URL, state); err != nil {
		t.Fatal(err)
	}
	c = newClient()
	defer c.Close()
	if err := c.SyncAll(nil); err != nil || steps != 8 {
		t.Fatalf("no recovery from a fresh snapshot: steps=%d, %v", steps, err)
	}
	state, err = c.readRSCJournal(srv.URL)
	if err != nil || state.File != "" {
		t.Fatalf("completed batch was left pending: %+v, %v", state, err)
	}
}
