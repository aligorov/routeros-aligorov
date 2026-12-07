package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWildcardAndRegexpParsingAndMatching(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(20)
	pe := NewPolicyEngine(dir, nil, NewGeoStore(dir, logger), nil, logger)
	raw := strings.Join([]string{
		"DIRECT,full:auth.pionex.com",
		"PROXY,*.pionex.com",
		"PROXY,ws-*.pionex.net",
		"PROXY,*cryptovault*",
		"PROXY,*.tradehub.*",
		"PROXY,domain:*.subfix.org",
		"PROXY,regexp:^edge-[0-9]+\\.fastcdn\\.io$",
	}, "\n")
	if _, err := pe.SaveRules(raw); err != nil {
		t.Fatalf("SaveRules failed: %v", err)
	}

	cases := []struct {
		host string
		act  PolicyAction
		by   string
	}{
		{"auth.pionex.com", ActionDirect, "full:auth.pionex.com"},
		{"pionex.com", ActionProxy, "wildcard:*.pionex.com"},
		{"www.pionex.com", ActionProxy, "wildcard:*.pionex.com"},
		{"api.v2.pionex.com", ActionProxy, "wildcard:*.pionex.com"},
		{"evilpionex.com", ActionProxy, "default"},
		{"pionex.com.evil.org", ActionProxy, "default"},
		{"ws-eu.pionex.net", ActionProxy, "wildcard:ws-*.pionex.net"},
		{"pionex.net", ActionProxy, "default"},
		{"api.mycryptovault-app.io", ActionProxy, "wildcard:*cryptovault*"},
		{"tradehub.sg", ActionProxy, "wildcard:*.tradehub.*"},
		{"api.tradehub.co", ActionProxy, "wildcard:*.tradehub.*"},
		{"a.subfix.org", ActionProxy, "wildcard:*.subfix.org"},
		{"edge-42.fastcdn.io", ActionProxy, "regexp:^edge-[0-9]+\\.fastcdn\\.io$"},
		{"edge-ab.fastcdn.io", ActionProxy, "default"},
	}
	for _, tc := range cases {
		act, by := pe.MatchDomain(tc.host)
		if act != tc.act || by != tc.by {
			t.Errorf("MatchDomain(%q) = (%s, %q), want (%s, %q)", tc.host, act, by, tc.act, tc.by)
		}
	}
}

func TestRouterOSStaticDNSSpecsConflictSafety(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(20)
	pe := NewPolicyEngine(dir, nil, NewGeoStore(dir, logger), nil, logger)
	raw := strings.Join([]string{
		"DIRECT,geosite:tld-ru",
		"DIRECT,geoip:ru",
		"PROXY,*.pionex.com",
		"DIRECT,full:auth.guarded.io",
		"PROXY,*.guarded.io",
		"PROXY,*kword*",
	}, "\n")
	if _, err := pe.SaveRules(raw); err != nil {
		t.Fatal(err)
	}

	specs := pe.RouterOSStaticDNSSpecs()
	if len(specs) != 3 {
		t.Fatalf("expected 3 specs, got %d: %+v", len(specs), specs)
	}
	// *.pionex.com should NOT be marked conflicted by unrelated tld-ru / geoip:ru
	if specs[0].Name != "pionex.com" || !specs[0].MatchSubdomain || !specs[0].AllowAddrList {
		t.Fatalf("unexpected spec[0] for *.pionex.com: %+v", specs[0])
	}
	// *.guarded.io has higher DIRECT,full:auth.guarded.io so AllowAddrList must be false (FWD still enabled!)
	if specs[1].Name != "guarded.io" || !specs[1].MatchSubdomain || specs[1].AllowAddrList {
		t.Fatalf("unexpected spec[1] for *.guarded.io: %+v", specs[1])
	}
	// *kword* uses POSIX ERE regexp and respects higher DIRECT geosite:tld-ru
	if specs[2].Regexp != "^.*kword.*$" || specs[2].AllowAddrList {
		t.Fatalf("unexpected spec[2] for *kword*: %+v", specs[2])
	}
}

func TestGeoSiteCrossCategoryWildcardSearch(t *testing.T) {
	dir := t.TempDir()
	geoDir := filepath.Join(dir, "geo")
	dom := func(kind uint64, val string) []byte {
		var b []byte
		b = append(b, pbTagVarint(1, kind)...)
		b = append(b, pbTagBytes(2, []byte(val))...)
		return b
	}
	var siteBlob []byte
	addCat := func(name string, hosts ...string) {
		entry := pbTagBytes(1, []byte(name))
		for _, h := range hosts {
			entry = append(entry, pbTagBytes(2, dom(2, h))...)
		}
		siteBlob = append(siteBlob, pbTagBytes(1, entry)...)
	}
	addCat("unloaded-crypto", "pionex.com", "pionex.us", "otherexchange.com")
	addCat("geolocation-!cn", "api.pionex.com", "google.com")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeTestFile(filepath.Join(geoDir, "geosite.dat"), string(siteBlob)); err != nil {
		t.Fatal(err)
	}

	geo := NewGeoStore(dir, NewRingLogger(20))
	if err := geo.Reload(map[string]bool{}, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEngine(dir, nil, geo, nil, NewRingLogger(20))
	if _, err := pe.SaveRules("PROXY,*pionex*\n"); err != nil {
		t.Fatal(err)
	}

	hits := geo.SearchMatchingDomains(func(host string) bool {
		act, by := pe.MatchDomain(host)
		return act == ActionProxy && by != "default"
	}, 50)
	want := map[string]bool{"pionex.com": false, "pionex.us": false, "api.pionex.com": false}
	for _, h := range hits {
		if _, ok := want[h]; ok {
			want[h] = true
		} else {
			t.Fatalf("unexpected match in SearchMatchingDomains: %q", h)
		}
	}
	for k, ok := range want {
		if !ok {
			t.Fatalf("expected %q in SearchMatchingDomains, got %v", k, hits)
		}
	}
}

func TestDomainDiscovererFullPipelineWithROSStaticDNSAndCache(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(100)
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Mock CT + webpage external providers
	ctSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/certspotter":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"dns_names": []string{"*.pionex.com", "ws.pionex.com", "unrelated.org"}},
			})
		case "/crtsh":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name_value": "futures.pionex.com\nauth.pionex.com\napi.pionex.com"},
			})
		case "/subcenter":
			_ = json.NewEncoder(w).Encode([]string{"pay.pionex.com"})
		case "/anubis":
			_ = json.NewEncoder(w).Encode([]string{"static.pionex.com"})
		case "/":
			w.Header().Set("Content-Security-Policy", "connect-src 'self' https://socket.pionex.com")
			_, _ = w.Write([]byte(`<script src="https://cdn-h5.pionex.com/bundle.js"></script><img src="https://ads.thirdparty.net/x.png">`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctSrv.Close()

	// Mock RouterOS REST + DNS static + DNS cache + address-list
	var rosMu sync.Mutex
	addrRows := []map[string]any{}
	staticDNSRows := []map[string]any{}
	nextID := 1
	rosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rest/ip/firewall/address-list" && r.Method == http.MethodGet:
			rosMu.Lock()
			cp := append([]map[string]any{}, addrRows...)
			rosMu.Unlock()
			_ = json.NewEncoder(w).Encode(cp)
		case r.URL.Path == "/rest/ip/firewall/address-list" && r.Method == http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			rosMu.Lock()
			body[".id"] = "*" + strconv.Itoa(nextID)
			nextID++
			addrRows = append(addrRows, body)
			rosMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/firewall/address-list/")
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			rosMu.Lock()
			for i, row := range addrRows {
				if strField(row, ".id") == id {
					for k, v := range patch {
						addrRows[i][k] = v
					}
					_ = json.NewEncoder(w).Encode(addrRows[i])
					rosMu.Unlock()
					return
				}
			}
			rosMu.Unlock()
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/firewall/address-list/")
			rosMu.Lock()
			for i, row := range addrRows {
				if strField(row, ".id") == id {
					addrRows = append(addrRows[:i], addrRows[i+1:]...)
					break
				}
			}
			rosMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/rest/ip/dns/cache" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name": "cached.pionex.com", "type": "CNAME", "data": "pionex.cdn.example", "ttl": "30s"},
				{"name": "pionex.cdn.example", "type": "A", "data": "198.51.100.77", "ttl": "1m"},
				{"name": "direct.other.com", "type": "A", "data": "203.0.113.99", "ttl": "1m"},
			})
		case r.URL.Path == "/rest/ip/dns/static" && r.Method == http.MethodGet:
			rosMu.Lock()
			cp := append([]map[string]any{}, staticDNSRows...)
			rosMu.Unlock()
			_ = json.NewEncoder(w).Encode(cp)
		case r.URL.Path == "/rest/ip/dns/static" && r.Method == http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			rosMu.Lock()
			body[".id"] = "*d" + strconv.Itoa(nextID)
			nextID++
			staticDNSRows = append(staticDNSRows, body)
			rosMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case strings.HasPrefix(r.URL.Path, "/rest/ip/dns/static/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/dns/static/")
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			rosMu.Lock()
			for i, row := range staticDNSRows {
				if strField(row, ".id") == id {
					for k, v := range patch {
						staticDNSRows[i][k] = v
					}
					_ = json.NewEncoder(w).Encode(staticDNSRows[i])
					rosMu.Unlock()
					return
				}
			}
			rosMu.Unlock()
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/rest/ip/dns/static/") && r.Method == http.MethodDelete:
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/dns/static/")
			rosMu.Lock()
			for i, row := range staticDNSRows {
				if strField(row, ".id") == id {
					staticDNSRows = append(staticDNSRows[:i], staticDNSRows[i+1:]...)
					break
				}
			}
			rosMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer rosSrv.Close()

	_, err = st.Update(SettingsUpdate{AppSettings: AppSettings{
		DefaultPolicy:      "direct",
		ROSURL:             rosSrv.URL,
		ROSUser:            "admin",
		ROSMode:            ROSModeAddressList,
		ROSContainerIP:     "172.19.0.98",
		ROSAddressList:     "zapresenka",
		ROSAddressListSync: rosAddrListSyncAPI,
		ROSDynamicTimeout:  "12:00:00",
		ROSSyncPolicyCIDRs: true,
		ROSSyncDomains:     true,
		ROSUseBinaryAPI:    false,
	}})
	if err != nil {
		t.Fatal(err)
	}

	geo := NewGeoStore(dir, logger)
	pol := NewPolicyEngine(dir, st, geo, nil, logger)
	disc := NewDomainDiscoverer(dir, geo, pol, nil, nil, logger)
	disc.enableExternal = true
	disc.directClient = ctSrv.Client()
	disc.certSpotterTmpl = ctSrv.URL + "/certspotter?d=%s"
	disc.crtShTmpl = ctSrv.URL + "/crtsh?d=%s"
	disc.subCenterTmpl = ctSrv.URL + "/subcenter?d=%s"
	disc.anubisTmpl = ctSrv.URL + "/anubis/%s"
	disc.pageScanTmpl = ctSrv.URL + "/?h=%s"

	ros := NewROSClient(dir, logger)
	defer ros.Close()
	ros.SetPolicy(pol)
	ros.SetDiscoverer(disc)
	ros.Configure(st.Get())
	ros.resolveSeedFn = func(_ context.Context, domain string) []netip.Addr {
		ipMap := map[string]string{
			"pionex.com":         "104.18.10.1",
			"www.pionex.com":     "104.18.10.2",
			"ws.pionex.com":      "104.18.10.3",
			"futures.pionex.com": "104.18.10.4",
			"pay.pionex.com":     "104.18.10.5",
			"static.pionex.com":  "104.18.10.6",
			"cdn-h5.pionex.com":  "104.18.10.7",
			"socket.pionex.com":  "104.18.10.8",
			"api.pionex.com":     "104.18.10.9",
			"auth.pionex.com":    "104.18.10.99", // Must be blocked by DIRECT,full:auth.pionex.com
		}
		if s, ok := ipMap[domain]; ok {
			return []netip.Addr{netip.MustParseAddr(s)}
		}
		return nil
	}

	ws := &WebServer{
		settings:   st,
		policy:     pol,
		geo:        geo,
		ros:        ros,
		discoverer: disc,
		logger:     logger,
	}

	req := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"raw":"DIRECT,full:auth.pionex.com\nPROXY,*.pionex.com\n","default_policy":"direct"}`))
	rec := httptest.NewRecorder()
	ws.handleSaveRules(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rules failed: %d %s", rec.Code, rec.Body.String())
	}

	var saveResp struct {
		OK            bool                                 `json:"ok"`
		WildcardStats map[string]WildcardRuleDiscoveryStat `json:"wildcard_stats"`
		ROS           ROSSyncStatus                        `json:"ros"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saveResp); err != nil {
		t.Fatal(err)
	}
	if !saveResp.OK {
		t.Fatalf("expected save OK, got %s", rec.Body.String())
	}

	rosMu.Lock()
	pushedByIP := make(map[string]string)
	for _, row := range addrRows {
		pushedByIP[strField(row, "address")] = strField(row, "comment")
	}
	staticSnapshot := append([]map[string]any(nil), staticDNSRows...)
	rosMu.Unlock()

	expectedHosts := map[string]string{
		"104.18.10.1":   "awg-ctl:dyn:pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.2":   "awg-ctl:dyn:www.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.3":   "awg-ctl:dyn:ws.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.4":   "awg-ctl:dyn:futures.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.5":   "awg-ctl:dyn:pay.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.6":   "awg-ctl:dyn:static.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.7":   "awg-ctl:dyn:cdn-h5.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.8":   "awg-ctl:dyn:socket.pionex.com | rule=wildcard:*.pionex.com",
		"104.18.10.9":   "awg-ctl:dyn:api.pionex.com | rule=wildcard:*.pionex.com",
		"198.51.100.77": "awg-ctl:dyn:cached.pionex.com | rule=wildcard:*.pionex.com",
	}
	for ip, wantComment := range expectedHosts {
		if got := pushedByIP[ip]; got != wantComment {
			t.Errorf("address-list %s comment = %q, want %q", ip, got, wantComment)
		}
	}
	if _, leakedDirect := pushedByIP["104.18.10.99"]; leakedDirect {
		t.Fatalf("DIRECT rule auth.pionex.com leaked into address-list!")
	}
	if _, leakedOther := pushedByIP["203.0.113.99"]; leakedOther {
		t.Fatalf("default-direct ROS DNS cache host leaked into address-list!")
	}

	if len(staticSnapshot) != 1 {
		t.Fatalf("expected 1 static DNS FWD rule synced to RouterOS, got %+v", staticSnapshot)
	}
	if strField(staticSnapshot[0], "name") != "pionex.com" || strField(staticSnapshot[0], "type") != "FWD" || strField(staticSnapshot[0], "match-subdomain") != "true" {
		t.Fatalf("unexpected static DNS rule: %+v", staticSnapshot[0])
	}

	wcStat, hasStat := saveResp.WildcardStats["wildcard:*.pionex.com"]
	if !hasStat || wcStat.ResolvedIPs < 10 || wcStat.ResolvedHosts < 10 {
		t.Fatalf("expected wildcard stats for *.pionex.com >=10 hosts/IPs, got %+v (all=%+v)", wcStat, saveResp.WildcardStats)
	}
	if _, err := os.Stat(filepath.Join(dir, wildcardCacheFile)); err != nil {
		t.Fatalf("expected persisted wildcard cache file: %v", err)
	}

	// Verify /ip/dns/static receives address-list=zapresenka when there is no higher overlapping DIRECT rule
	reqClean := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"raw":"DIRECT,geosite:tld-ru\nPROXY,*.pionex.com\n","default_policy":"direct"}`))
	recClean := httptest.NewRecorder()
	ws.handleSaveRules(recClean, reqClean)
	if recClean.Code != http.StatusOK {
		t.Fatalf("second POST /api/rules failed: %d %s", recClean.Code, recClean.Body.String())
	}
	rosMu.Lock()
	var updatedFWD map[string]any
	for _, row := range staticDNSRows {
		if strField(row, "name") == "pionex.com" {
			updatedFWD = row
		}
	}
	rosMu.Unlock()
	if updatedFWD == nil || strField(updatedFWD, "address-list") != "zapresenka" {
		t.Fatalf("expected /ip/dns/static FWD rule to include address-list=zapresenka when no DIRECT conflict exists, got %+v", updatedFWD)
	}
}

func TestWildcardDiscoveryPromotesCoreProbesAndSharedCloudflareDomains(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(50)
	geo := NewGeoStore(dir, logger)
	pol := NewPolicyEngine(dir, nil, geo, nil, logger)
	if _, err := pol.SaveRules("PROXY,*.pionex.com\nPROXY,*.x.com\n"); err != nil {
		t.Fatal(err)
	}

	var ctNames []string
	for i := 1; i <= 180; i++ {
		ctNames = append(ctNames, strconv.Itoa(i)+".pionex.com")
	}
	ctNames = append(ctNames, "api.pionex.com", "www.pionex.com") // Intentionally omit ws.pionex.com from CT!

	ctSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/certspotter" && strings.Contains(r.URL.RawQuery, "pionex.com"):
			_ = json.NewEncoder(w).Encode([]map[string]any{{"dns_names": ctNames}})
		case strings.HasPrefix(r.URL.Path, "/"):
			// Include escaped HTML/JSON artifact like u003ewww.pionex.com to confirm cleanup.
			_, _ = w.Write([]byte(`{"url":"https:\/\/api.pionex.com\u003ewww.pionex.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctSrv.Close()

	disc := NewDomainDiscoverer(dir, geo, pol, nil, nil, logger)
	disc.enableExternal = true
	disc.directClient = ctSrv.Client()
	disc.certSpotterTmpl = ctSrv.URL + "/certspotter?d=%s"
	disc.crtShTmpl = ""
	disc.subCenterTmpl = ""
	disc.anubisTmpl = ""
	disc.pageScanTmpl = ctSrv.URL + "/?h=%s"

	candidates, _, verified := disc.DiscoverExplicitSeedCandidates(context.Background(), true)
	for _, c := range candidates {
		if strings.Contains(c, "u003e") {
			t.Fatalf("escaped HTML junk leaked into candidates: %q", c)
		}
	}
	wsIdx := -1
	apiIdx := -1
	noisyIdx := -1
	for i, c := range candidates {
		switch c {
		case "ws.pionex.com":
			wsIdx = i
		case "api.pionex.com":
			apiIdx = i
		case "2.pionex.com":
			if noisyIdx < 0 {
				noisyIdx = i
			}
		}
	}
	if wsIdx < 0 || apiIdx < 0 {
		t.Fatalf("expected both ws.pionex.com (%d) and api.pionex.com (%d) in candidates", wsIdx, apiIdx)
	}
	if noisyIdx >= 0 && (wsIdx > noisyIdx || apiIdx > noisyIdx) {
		t.Fatalf("expected core service domains (ws=%d, api=%d) before numeric CT noise (2.pionex.com=%d)", wsIdx, apiIdx, noisyIdx)
	}

	// Simulate shared Cloudflare IPv4s returned for pionex.com, www.pionex.com, api.pionex.com, ws.pionex.com.
	store := NewDynIPStore("", nil)
	defer store.Close()
	ros := &ROSClient{
		rosMode:  ROSModeBGP,
		policy:   pol,
		dynStore: store,
		discoverer: disc,
		resolveSeedFn: func(_ context.Context, domain string) []netip.Addr {
			switch domain {
			case "pionex.com", "www.pionex.com", "api.pionex.com", "ws.pionex.com":
				return []netip.Addr{netip.MustParseAddr("104.18.2.190"), netip.MustParseAddr("104.18.3.190")}
			case "docs.pionex.com":
				return []netip.Addr{netip.MustParseAddr("104.18.40.47")}
			default:
				return nil
			}
		},
	}
	ros.syncBackfillAndSeedDomains(context.Background(), nil, true)

	snap := store.Snapshot()
	shared, ok := snap[netip.MustParseAddr("104.18.2.190")]
	if !ok || len(shared.Domains) < 4 {
		t.Fatalf("expected all 4 shared Cloudflare hostnames preserved on 104.18.2.190, got %+v", shared)
	}
	if got := disc.RuleStats()["wildcard:*.pionex.com"]; got.ResolvedHosts < 4 || got.ResolvedIPs < 2 || got.DiscoveredDomains < verified["wildcard:*.pionex.com"] {
		t.Fatalf("unexpected shared-IP wildcard stats: %+v (verified=%d)", got, verified["wildcard:*.pionex.com"])
	}
}

func TestProgressiveSeedingPrioritizesUnseededAndSkipsCleanNegativesInBackground(t *testing.T) {
	dir := t.TempDir()
	logger := NewRingLogger(20)
	pol := NewPolicyEngine(dir, nil, nil, nil, logger)
	if _, err := pol.SaveRules("PROXY,*.example.test\n"); err != nil {
		t.Fatal(err)
	}
	disc := NewDomainDiscoverer(dir, nil, pol, nil, nil, logger)
	disc.EnableExternalDiscovery(true)

	deadA, deadB := "nx1.example.test", "nx2.example.test"
	liveAlready := "www.example.test"
	liveNew := "ws.example.test"

	disc.mu.Lock()
	disc.buckets["root:example.test"] = discoveryCacheBucket{
		Domains:   []string{"example.test", liveAlready, deadA, deadB, liveNew},
		UpdatedAt: time.Now().UTC(),
	}
	disc.mu.Unlock()

	revBefore := disc.Revision()
	disc.mergeAndStoreBucket("root:example.test", true, disc.buckets["root:example.test"], []string{"example.test", liveAlready, deadA, deadB, liveNew, "api.example.test"}, []string{"test"})
	if disc.Revision() <= revBefore {
		t.Fatalf("expected DomainDiscoverer revision to increment on bucket change (%d -> %d)", revBefore, disc.Revision())
	}

	store := NewDynIPStore("", nil)
	defer store.Close()
	now := time.Now()
	store.mu.Lock()
	store.entries["203.0.113.10"] = DynEntry{
		Domain: liveAlready, Domains: []string{liveAlready},
		Rule: "wildcard:*.example.test", UpdatedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}
	store.mu.Unlock()

	var probedBg []string
	var probedMu sync.Mutex
	allowNew := false
	ros := &ROSClient{
		rosMode:    ROSModeBGP,
		policy:     pol,
		dynStore:   store,
		discoverer: disc,
		resolveSeedFn: func(_ context.Context, domain string) []netip.Addr {
			probedMu.Lock()
			probedBg = append(probedBg, domain)
			probedMu.Unlock()
			switch domain {
			case liveAlready, "example.test", "api.example.test":
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}
			case liveNew:
				if allowNew {
					return []netip.Addr{netip.MustParseAddr("203.0.113.20")}
				}
				return nil
			default:
				return nil
			}
		},
	}

	// Pass 1 (background): clean negatives recorded; www.example.test comes AFTER unseeded candidates.
	ros.syncBackfillAndSeedDomains(context.Background(), nil, false)

	probedMu.Lock()
	firstRun := append([]string(nil), probedBg...)
	probedBg = nil
	probedMu.Unlock()
	if len(firstRun) == 0 {
		t.Fatal("expected probes in first background run")
	}

	// Pass 2 (background): clean NXDOMAINs (deadA, deadB, liveNew) are in negative cache and skipped.
	allowNew = true
	ros.syncBackfillAndSeedDomains(context.Background(), nil, false)
	probedMu.Lock()
	secondRun := append([]string(nil), probedBg...)
	probedBg = nil
	probedMu.Unlock()
	for _, h := range secondRun {
		if h == deadA || h == deadB || h == liveNew {
			t.Fatalf("expected clean negative %q to be skipped in background continuation, probed=%v", h, secondRun)
		}
	}

	// Pass 3 (forced manual/policy change): ignores negative cache and discovers newly resolving liveNew.
	ros.syncBackfillAndSeedDomains(context.Background(), nil, true)
	if _, ok := store.Snapshot()[netip.MustParseAddr("203.0.113.20")]; !ok {
		t.Fatal("expected forced discovery pass to bypass negative cache and install ws.example.test IP")
	}
}
