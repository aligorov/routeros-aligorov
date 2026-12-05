package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	wildcardCacheFile      = "wildcard-cache.json"
	wildcardCacheTTL       = 6 * time.Hour
	wildcardForcedMinGap   = 45 * time.Second
	maxDiscoveryPerRoot    = 260
	maxDiscoveryTotalHosts = 480
	maxDiscoveryBodyBytes  = 4 << 20
	maxWebScanBodyBytes    = 512 << 10
)

var commonSubdomainPrefixes = []string{
	"www", "api", "api2", "api-v2", "openapi", "v1", "v2", "v3",
	"app", "m", "mobile", "web", "h5",
	"ws", "wss", "socket", "stream", "push", "live", "feed",
	"quote", "quotes", "market", "markets", "trade", "trading", "spot", "futures", "margin", "earn", "wallet",
	"pay", "payment", "checkout", "deposit", "withdraw", "p2p", "otc", "buy", "shop", "store",
	"cdn", "static", "assets", "img", "images", "media", "files", "dl", "download", "upload", "s3", "storage",
	"auth", "login", "sso", "oauth", "id", "account", "accounts", "user", "users", "kyc", "verify", "sec", "security", "captcha",
	"portal", "dash", "dashboard", "admin", "console", "panel",
	"docs", "doc", "help", "support", "faq", "status", "blog", "news", "community", "forum",
	"mail", "webmail", "smtp", "imap", "pop", "mx",
	"gateway", "gw", "edge", "proxy", "vpn", "rpc", "grpc", "graphql", "bot",
	"dev", "staging", "beta", "test", "sandbox", "preview",
	"eu", "us", "asia", "sg", "jp", "hk", "uk", "de", "fr", "ru", "tr", "global", "intl",
	"events", "analytics", "metrics", "telemetry",
}

var commonWildcardTLDs = []string{
	"com", "net", "org", "io", "app", "ai", "us", "sg", "pro", "co", "xyz", "me", "dev", "tv", "info", "live", "cloud",
}

var discoveryStopTokens = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "io": true, "app": true,
	"ai": true, "us": true, "ru": true, "uk": true, "de": true, "fr": true, "cn": true,
	"co": true, "xyz": true, "me": true, "dev": true, "tv": true, "info": true, "pro": true,
	"www": true, "http": true, "https": true, "api": true, "cdn": true, "static": true,
}

var hostExtractRe = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)

// WildcardRuleDiscoveryStat summarizes discovered domains and resolved RouterOS IPs for one policy rule.
type WildcardRuleDiscoveryStat struct {
	Line              int      `json:"line"`
	Rule              string   `json:"rule"`
	DiscoveredDomains int      `json:"discovered_domains"`
	ResolvedHosts     int      `json:"resolved_hosts"`
	ResolvedIPs       int      `json:"resolved_ips"`
	Sources           []string `json:"sources,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

type discoveryCacheBucket struct {
	Domains   []string  `json:"domains"`
	Sources   []string  `json:"sources,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type discoveryCacheDisk struct {
	Buckets map[string]discoveryCacheBucket `json:"buckets"`
}

// DomainDiscoverer expands explicit wildcard/domain/keyword/regexp PROXY rules via
// GeoSite scan, Certificate Transparency logs, homepage headers/links, and curated DNS probes.
type DomainDiscoverer struct {
	cachePath string
	geo       *GeoStore
	policy    *PolicyEngine
	mgr       *TunnelManager
	dns       *DNSForwarder
	logger    *RingLogger

	enableExternal bool
	directClient   *http.Client
	tunClient      *http.Client

	// Endpoint templates (overridable in unit tests)
	certSpotterTmpl string
	crtShTmpl       string
	crtShKWTmpl     string
	subCenterTmpl   string
	anubisTmpl      string
	pageScanTmpl    string

	mu        sync.Mutex
	buckets   map[string]discoveryCacheBucket
	ruleStats map[string]WildcardRuleDiscoveryStat
	lastRun   time.Time
}

func NewDomainDiscoverer(cfgDir string, geo *GeoStore, pol *PolicyEngine, mgr *TunnelManager, dns *DNSForwarder, logger *RingLogger) *DomainDiscoverer {
	path := ""
	if strings.TrimSpace(cfgDir) != "" {
		path = filepath.Join(cfgDir, wildcardCacheFile)
	}
	d := &DomainDiscoverer{
		cachePath:       path,
		geo:             geo,
		policy:          pol,
		mgr:             mgr,
		dns:             dns,
		logger:          logger,
		certSpotterTmpl: "https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		crtShTmpl:       "https://crt.sh/?q=%%25.%s&output=json",
		crtShKWTmpl:     "https://crt.sh/?q=%%25%s%%25&output=json",
		subCenterTmpl:   "https://api.subdomain.center/?domain=%s",
		anubisTmpl:      "https://anubisdb.com/subdomains/%s",
		pageScanTmpl:    "https://%s/",
		buckets:         make(map[string]discoveryCacheBucket),
		ruleStats:       make(map[string]WildcardRuleDiscoveryStat),
	}
	d.loadCache()
	return d
}

// EnableExternalDiscovery activates live CT-log and homepage HTTP scans using tunnel/direct clients.
func (d *DomainDiscoverer) EnableExternalDiscovery(enabled bool) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enableExternal = enabled
	if enabled {
		if d.directClient == nil {
			d.directClient = NewMarkedHTTPClient(0, 5*time.Second, d.dns)
		}
		if d.tunClient == nil {
			d.tunClient = NewMarkedHTTPClient(ProxyDNSFwmark, 5*time.Second, d.dns)
		}
	}
}

func (d *DomainDiscoverer) loadCache() {
	if d.cachePath == "" {
		return
	}
	raw, err := os.ReadFile(d.cachePath)
	if err != nil {
		return
	}
	var disk discoveryCacheDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return
	}
	now := time.Now().UTC()
	for k, b := range disk.Buckets {
		if b.UpdatedAt.IsZero() || now.Sub(b.UpdatedAt) > wildcardCacheTTL*2 {
			continue
		}
		d.buckets[k] = b
	}
}

// Reload reloads the persistent wildcard discovery cache from disk (e.g. after backup import).
func (d *DomainDiscoverer) Reload() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.buckets = make(map[string]discoveryCacheBucket)
	d.ruleStats = make(map[string]WildcardRuleDiscoveryStat)
	d.lastRun = time.Time{}
	d.loadCache()
	d.mu.Unlock()
}

func (d *DomainDiscoverer) saveCacheLocked() {
	if d.cachePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(d.cachePath), 0o700)
	disk := discoveryCacheDisk{Buckets: d.buckets}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return
	}
	tmp := d.cachePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		if err := os.Rename(tmp, d.cachePath); err != nil {
			_ = os.Remove(tmp)
		}
	}
}

func isValidDiscoveryHostname(h string) bool {
	h = normalizeDomain(h)
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func isNoisySubdomainCandidate(h string) bool {
	if isNoisySeedPrefix(h) {
		return true
	}
	for _, pfx := range []string{"cpanel.", "webdisk.", "whm.", "autodiscover.", "autoconfig.", "cpcontacts.", "cpcalendars."} {
		if strings.HasPrefix(h, pfx) {
			return true
		}
	}
	first := h
	if dot := strings.IndexByte(h, '.'); dot > 0 {
		first = h[:dot]
	}
	if len(first) >= 28 && !strings.Contains(first, "-") {
		return true
	}
	return false
}

func rankDiscoveredDomains(list []string, root string) []string {
	if len(list) <= 1 {
		return list
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a == root {
			return true
		}
		if b == root {
			return false
		}
		na, nb := isNoisySubdomainCandidate(a), isNoisySubdomainCandidate(b)
		if na != nb {
			return !na
		}
		da, db := strings.Count(a, "."), strings.Count(b, ".")
		if da != db {
			return da < db
		}
		if len(a) != len(b) {
			return len(a) < len(b)
		}
		return a < b
	})
	return list
}

func ruleKeyForDiscovery(r PolicyRule) string {
	return string(r.Kind) + ":" + r.Value
}

func wildcardRuleSearchTokens(r PolicyRule) (rootDomain string, keywords []string) {
	switch r.Kind {
	case RuleFull:
		return r.Value, nil
	case RuleDomain:
		return r.Value, nil
	case RuleWildcard:
		_, _, _, _, root, ok := compileWildcardRule(r.Value)
		if ok && root != "" {
			rootDomain = root
		}
		for _, tok := range strings.FieldsFunc(strings.ToLower(r.Value), func(c rune) bool {
			return c == '.' || c == '*' || c == '?' || c == '-' || c == '_'
		}) {
			if len(tok) >= 3 && !discoveryStopTokens[tok] {
				keywords = append(keywords, tok)
			}
		}
	case RuleKeyword:
		tok := strings.ToLower(strings.TrimSpace(r.Value))
		if len(tok) >= 3 && !discoveryStopTokens[tok] {
			keywords = append(keywords, tok)
		}
	case RuleRegexp:
		for _, tok := range strings.FieldsFunc(strings.ToLower(r.Value), func(c rune) bool {
			return !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')
		}) {
			tok = strings.Trim(tok, "-")
			if len(tok) >= 4 && !discoveryStopTokens[tok] {
				keywords = append(keywords, tok)
			}
		}
	}
	return rootDomain, keywords
}

func (d *DomainDiscoverer) activeTunnelUp() bool {
	if d.mgr == nil {
		return false
	}
	return d.mgr.PrimaryInterface() != ""
}

func (d *DomainDiscoverer) httpGetBounded(ctx context.Context, rawURL string, maxBytes int64) (status int, headers http.Header, body []byte, finalURL string, err error) {
	d.mu.Lock()
	enabled := d.enableExternal
	dirCli := d.directClient
	tunCli := d.tunClient
	d.mu.Unlock()
	if !enabled {
		return 0, nil, nil, "", fmt.Errorf("external discovery disabled")
	}

	var order []*http.Client
	if d.activeTunnelUp() && tunCli != nil {
		order = append(order, tunCli)
	}
	if dirCli != nil {
		order = append(order, dirCli)
	}
	if len(order) == 0 {
		return 0, nil, nil, "", fmt.Errorf("no HTTP client configured")
	}

	var lastErr error
	for _, cli := range order {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rErr != nil {
			return 0, nil, nil, "", rErr
		}
		req.Header.Set("User-Agent", "AmneziaWG-Mikrotik/"+AppVersion)
		req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
		resp, doErr := cli.Do(req)
		if doErr != nil {
			lastErr = doErr
			continue
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		final := rawURL
		if resp.Request != nil && resp.Request.URL != nil {
			final = resp.Request.URL.String()
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		return resp.StatusCode, resp.Header.Clone(), b, final, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("request failed")
	}
	return 0, nil, nil, "", lastErr
}

func (d *DomainDiscoverer) fetchCTSubdomainsForRoot(ctx context.Context, root string) ([]string, []string) {
	outMap := make(map[string]struct{})
	addRaw := func(raw string) {
		for _, line := range strings.Split(strings.ReplaceAll(raw, ",", "\n"), "\n") {
			h := normalizeDomain(line)
			if isValidDiscoveryHostname(h) && (h == root || strings.HasSuffix(h, "."+root)) {
				outMap[h] = struct{}{}
			}
		}
	}

	var mu sync.Mutex
	var sources []string
	var wg sync.WaitGroup

	d.mu.Lock()
	csTmpl := d.certSpotterTmpl
	crtTmpl := d.crtShTmpl
	subTmpl := d.subCenterTmpl
	anuTmpl := d.anubisTmpl
	pageTmpl := d.pageScanTmpl
	d.mu.Unlock()

	runProvider := func(name, urlStr string, fn func([]byte, http.Header, string)) {
		if urlStr == "" {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
			defer cancel()
			maxB := int64(maxDiscoveryBodyBytes)
			if name == "web" {
				maxB = maxWebScanBodyBytes
			}
			code, hdrs, body, finalURL, err := d.httpGetBounded(pCtx, urlStr, maxB)
			if err != nil || code < 200 || code >= 400 || len(body) == 0 {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			before := len(outMap)
			fn(body, hdrs, finalURL)
			if len(outMap) > before {
				sources = append(sources, name)
			}
		}()
	}

	if csTmpl != "" {
		runProvider("certspotter", fmt.Sprintf(csTmpl, url.QueryEscape(root)), func(b []byte, _ http.Header, _ string) {
			var rows []struct {
				DNSNames []string `json:"dns_names"`
			}
			if json.Unmarshal(b, &rows) == nil {
				for _, r := range rows {
					for _, dn := range r.DNSNames {
						addRaw(dn)
					}
				}
			}
		})
	}

	if crtTmpl != "" {
		runProvider("crt.sh", fmt.Sprintf(crtTmpl, url.QueryEscape(root)), func(b []byte, _ http.Header, _ string) {
			var rows []struct {
				NameValue  string `json:"name_value"`
				CommonName string `json:"common_name"`
			}
			if json.Unmarshal(b, &rows) == nil {
				for _, r := range rows {
					addRaw(r.NameValue)
					addRaw(r.CommonName)
				}
			}
		})
	}

	if subTmpl != "" {
		runProvider("subdomain-center", fmt.Sprintf(subTmpl, url.QueryEscape(root)), func(b []byte, _ http.Header, _ string) {
			var names []string
			if json.Unmarshal(b, &names) == nil {
				for _, n := range names {
					addRaw(n)
				}
			}
		})
	}

	if anuTmpl != "" {
		runProvider("anubis", fmt.Sprintf(anuTmpl, url.PathEscape(root)), func(b []byte, _ http.Header, _ string) {
			var names []string
			if json.Unmarshal(b, &names) == nil {
				for _, n := range names {
					addRaw(n)
				}
			}
		})
	}

	if pageTmpl != "" {
		scanPage := func(targetHost string) {
			runProvider("web", fmt.Sprintf(pageTmpl, targetHost), func(b []byte, hdrs http.Header, finalURL string) {
				if u, err := url.Parse(finalURL); err == nil && u.Host != "" {
					h, _, _ := strings.Cut(u.Host, ":")
					addRaw(h)
				}
				if hdrs != nil {
					for _, vals := range hdrs {
						for _, v := range vals {
							for _, m := range hostExtractRe.FindAllString(v, -1) {
								addRaw(m)
							}
						}
					}
				}
				for _, m := range hostExtractRe.FindAll(b, 500) {
					addRaw(string(m))
				}
			})
		}
		scanPage(root)
		scanPage("www." + root)
	}

	wg.Wait()

	list := make([]string, 0, len(outMap))
	for h := range outMap {
		list = append(list, h)
	}
	rankDiscoveredDomains(list, root)
	if len(list) > maxDiscoveryPerRoot {
		list = list[:maxDiscoveryPerRoot]
	}
	sort.Strings(sources)
	return list, sources
}

func (d *DomainDiscoverer) fetchCTKeywordDomains(ctx context.Context, kw string) ([]string, []string) {
	if len(kw) < 5 || discoveryStopTokens[kw] {
		return nil, nil
	}
	d.mu.Lock()
	enabled := d.enableExternal
	kwTmpl := d.crtShKWTmpl
	d.mu.Unlock()
	if !enabled || kwTmpl == "" {
		return nil, nil
	}

	pCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()
	code, _, body, _, err := d.httpGetBounded(pCtx, fmt.Sprintf(kwTmpl, url.QueryEscape(kw)), maxDiscoveryBodyBytes)
	if err != nil || code < 200 || code >= 400 || len(body) == 0 {
		return nil, nil
	}
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if json.Unmarshal(body, &rows) != nil {
		return nil, nil
	}
	outMap := make(map[string]struct{})
	add := func(raw string) {
		for _, line := range strings.Split(strings.ReplaceAll(raw, ",", "\n"), "\n") {
			h := normalizeDomain(line)
			if isValidDiscoveryHostname(h) && strings.Contains(h, kw) {
				outMap[h] = struct{}{}
			}
		}
	}
	for _, r := range rows {
		add(r.NameValue)
		add(r.CommonName)
		if len(outMap) >= maxDiscoveryPerRoot {
			break
		}
	}
	if len(outMap) == 0 {
		return nil, nil
	}
	list := make([]string, 0, len(outMap))
	for h := range outMap {
		list = append(list, h)
	}
	rankDiscoveredDomains(list, "")
	if len(list) > maxDiscoveryPerRoot {
		list = list[:maxDiscoveryPerRoot]
	}
	return list, []string{"crt.sh-kw"}
}

func (d *DomainDiscoverer) getOrFetchBucket(ctx context.Context, key string, force bool, fetchFn func() ([]string, []string)) ([]string, []string) {
	now := time.Now().UTC()
	d.mu.Lock()
	b, ok := d.buckets[key]
	recentForceGap := now.Sub(d.lastRun) < wildcardForcedMinGap
	d.mu.Unlock()

	if ok && now.Sub(b.UpdatedAt) < wildcardCacheTTL && (!force || recentForceGap || len(b.Domains) > 0 && now.Sub(b.UpdatedAt) < 10*time.Minute) {
		return append([]string(nil), b.Domains...), append([]string(nil), b.Sources...)
	}

	doms, srcs := fetchFn()
	// Merge with cached live entries so a transient CT API rate-limit does not erase previously discovered hosts.
	if ok && len(b.Domains) > 0 {
		merged := make(map[string]struct{}, len(doms)+len(b.Domains))
		for _, h := range doms {
			merged[h] = struct{}{}
		}
		for _, h := range b.Domains {
			merged[h] = struct{}{}
		}
		doms = make([]string, 0, len(merged))
		for h := range merged {
			doms = append(doms, h)
		}
		rootHint := strings.TrimPrefix(key, "root:")
		if rootHint == key {
			rootHint = ""
		}
		rankDiscoveredDomains(doms, rootHint)
		if len(doms) > maxDiscoveryPerRoot {
			doms = doms[:maxDiscoveryPerRoot]
		}
	}
	if len(doms) > 0 || !ok {
		d.mu.Lock()
		d.buckets[key] = discoveryCacheBucket{
			Domains:   doms,
			Sources:   srcs,
			UpdatedAt: now,
		}
		d.saveCacheLocked()
		d.mu.Unlock()
	}
	return doms, srcs
}

// RecordLiveDiscovery merges freshly observed matching hosts (from DNS/RouterOS cache) into cache.
func (d *DomainDiscoverer) RecordLiveDiscovery(domain string) {
	if d == nil {
		return
	}
	h := normalizeDomain(domain)
	if !isValidDiscoveryHostname(h) {
		return
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return
	}
	root := strings.Join(parts[len(parts)-2:], ".")
	key := "live:" + root

	d.mu.Lock()
	b := d.buckets[key]
	for _, cur := range b.Domains {
		if cur == h {
			d.mu.Unlock()
			return
		}
	}
	if len(b.Domains) >= maxDiscoveryPerRoot {
		d.mu.Unlock()
		return
	}
	b.Domains = append(b.Domains, h)
	b.UpdatedAt = time.Now().UTC()
	d.buckets[key] = b
	d.mu.Unlock()
}

// DiscoverExplicitSeedCandidates collects candidate domains across:
//  1) explicit rules themselves + known live/recentDNS/cache subdomains
//  2) full geosite.dat scan across all categories
//  3) CT logs + homepage links (when external discovery is enabled)
//  4) curated common subdomain dictionary + multi-TLD keyword probes
// All returned candidates are verified to match an explicit PROXY rule and not be overridden by DIRECT/DROP.
func (d *DomainDiscoverer) DiscoverExplicitSeedCandidates(ctx context.Context, forceExternal bool, seedExtras ...[]string) (candidates []string, ruleSources map[string][]string, verifiedCounts map[string]int) {
	if d == nil || d.policy == nil {
		return nil, nil, nil
	}
	rules := d.policy.RulesSnapshot()
	var explicitRules []PolicyRule
	roots := make(map[string]struct{})
	kws := make(map[string]struct{})

	for _, r := range rules {
		if r.Action != ActionProxy {
			continue
		}
		switch r.Kind {
		case RuleFull, RuleDomain, RuleWildcard, RuleKeyword, RuleRegexp:
			explicitRules = append(explicitRules, r)
			rt, ks := wildcardRuleSearchTokens(r)
			if rt != "" && isValidDiscoveryHostname(rt) {
				roots[rt] = struct{}{}
			}
			for _, k := range ks {
				kws[k] = struct{}{}
			}
		}
	}
	if len(explicitRules) == 0 {
		return nil, nil, nil
	}

	d.mu.Lock()
	extEnabled := d.enableExternal
	d.lastRun = time.Now().UTC()
	d.mu.Unlock()

	ruleSources = make(map[string][]string)
	ruleBuckets := make(map[string][]string)
	ruleSeen := make(map[string]map[string]struct{})
	verifiedHost := make(map[string]bool)
	addCandidate := func(h, src string, verified bool) {
		h = normalizeDomain(h)
		if !isValidDiscoveryHostname(h) {
			return
		}
		if verified {
			verifiedHost[h] = true
		}
		act, by, _ := d.policy.MatchDomainTarget(h)
		if act != ActionProxy || by == "" || by == "default" || strings.HasPrefix(by, "geosite:") {
			return
		}
		if ruleSeen[by] == nil {
			ruleSeen[by] = make(map[string]struct{})
		}
		if _, dup := ruleSeen[by][h]; !dup {
			ruleSeen[by][h] = struct{}{}
			ruleBuckets[by] = append(ruleBuckets[by], h)
		}
		if src != "" {
			hasSrc := false
			for _, s := range ruleSources[by] {
				if s == src {
					hasSrc = true
					break
				}
			}
			if !hasSrc {
				ruleSources[by] = append(ruleSources[by], src)
			}
		}
	}

	// 1. Base domains + live/extra seeds (e.g. recentDNS, RouterOS DNS cache, dynStore)
	for _, rt := range keysSorted(roots) {
		addCandidate(rt, "rule", true)
	}
	for _, list := range seedExtras {
		for _, h := range list {
			addCandidate(h, "cache", true)
		}
	}
	d.mu.Lock()
	for k, b := range d.buckets {
		if strings.HasPrefix(k, "live:") {
			for _, h := range b.Domains {
				addCandidate(h, "live", true)
			}
		}
	}
	d.mu.Unlock()

	// 2. Scan geosite.dat across ALL categories for matching explicit rules
	if d.geo != nil {
		geoMatches := d.geo.SearchMatchingDomains(func(host string) bool {
			act, by, _ := d.policy.MatchDomainTarget(host)
			return act == ActionProxy && by != "" && by != "default" && !strings.HasPrefix(by, "geosite:")
		}, 400)
		for _, h := range geoMatches {
			addCandidate(h, "geosite", true)
		}
	}

	// 3. External CT logs & root webpage headers/links (parallel over discovered roots)
	if extEnabled {
		rootList := keysSorted(roots)
		if len(rootList) > 10 {
			rootList = rootList[:10]
		}
		var wg sync.WaitGroup
		var ctMu sync.Mutex
		for _, rt := range rootList {
			wg.Add(1)
			go func(root string) {
				defer wg.Done()
				doms, srcs := d.getOrFetchBucket(ctx, "root:"+root, forceExternal, func() ([]string, []string) {
					return d.fetchCTSubdomainsForRoot(ctx, root)
				})
				ctMu.Lock()
				for _, h := range doms {
					srcTag := "ct"
					if len(srcs) > 0 {
						srcTag = strings.Join(srcs, "+")
					}
					addCandidate(h, srcTag, true)
				}
				ctMu.Unlock()
			}(rt)
		}
		// Keyword / multi-TLD CT lookup when no fixed root domain exists
		if len(rootList) == 0 {
			kwList := keysSorted(kws)
			if len(kwList) > 4 {
				kwList = kwList[:4]
			}
			for _, kw := range kwList {
				wg.Add(1)
				go func(token string) {
					defer wg.Done()
					doms, _ := d.getOrFetchBucket(ctx, "kw:"+token, forceExternal, func() ([]string, []string) {
						return d.fetchCTKeywordDomains(ctx, token)
					})
					ctMu.Lock()
					for _, h := range doms {
						addCandidate(h, "ct-kw", true)
					}
					ctMu.Unlock()
				}(kw)
			}
		}
		wg.Wait()
	}

	// 4. Built-in high-frequency subdomain dictionary & multi-TLD probes
	for _, rt := range keysSorted(roots) {
		for _, pfx := range commonSubdomainPrefixes {
			addCandidate(pfx+"."+rt, "dict", false)
		}
		// Also probe numbered variants for wildcard prefixes like ws-*.pionex.com / api-*.pionex.com
		for _, r := range explicitRules {
			if r.Kind != RuleWildcard || !strings.Contains(r.Value, "*") {
				continue
			}
			if _, _, _, pureRoot, _, ok := compileWildcardRule(r.Value); ok && !pureRoot {
				for _, n := range []string{"1", "2", "3", "us", "eu", "sg", "hk", "jp", "v1", "v2"} {
					cand := strings.ReplaceAll(r.Value, "*", n)
					cand = strings.ReplaceAll(cand, "?", "1")
					addCandidate(cand, "dict", false)
				}
			}
		}
	}
	for _, kw := range keysSorted(kws) {
		for _, tld := range commonWildcardTLDs {
			base := kw + "." + tld
			addCandidate(base, "tld-probe", false)
			addCandidate("www."+base, "tld-probe", false)
			addCandidate("api."+base, "tld-probe", false)
			addCandidate("ws."+base, "tld-probe", false)
			addCandidate("app."+base, "tld-probe", false)
			addCandidate("cdn."+base, "tld-probe", false)
		}
	}

	// Round-robin prioritize verified domains first, then dictionary probes, keeping order balanced across rules.
	ruleNames := keysSorted(ruleBuckets)
	perRuleSorted := make([][]string, len(ruleNames))
	verifiedCounts = make(map[string]int, len(ruleNames))
	for i, rn := range ruleNames {
		list := ruleBuckets[rn]
		rootHint := ""
		if strings.HasPrefix(rn, "domain:") {
			rootHint = strings.TrimPrefix(rn, "domain:")
		} else if strings.HasPrefix(rn, "wildcard:") {
			rootHint = extractWildcardRootDomain(strings.TrimPrefix(rn, "wildcard:"))
		}
		var verList, probeList []string
		for _, h := range list {
			if verifiedHost[h] {
				verList = append(verList, h)
			} else {
				probeList = append(probeList, h)
			}
		}
		rankDiscoveredDomains(verList, rootHint)
		rankDiscoveredDomains(probeList, rootHint)
		verifiedCounts[rn] = len(verList)
		combined := append(verList, probeList...)
		if len(combined) > maxDiscoveryPerRoot {
			combined = combined[:maxDiscoveryPerRoot]
		}
		perRuleSorted[i] = combined
	}

	globalSeen := make(map[string]struct{}, maxDiscoveryTotalHosts)
	out := make([]string, 0, min(maxDiscoveryTotalHosts, 256))
	for round := 0; len(out) < maxDiscoveryTotalHosts; round++ {
		progressed := false
		for i := range perRuleSorted {
			if round < len(perRuleSorted[i]) {
				progressed = true
				h := perRuleSorted[i][round]
				if _, dup := globalSeen[h]; !dup {
					globalSeen[h] = struct{}{}
					out = append(out, h)
					if len(out) >= maxDiscoveryTotalHosts {
						break
					}
				}
			}
		}
		if !progressed {
			break
		}
	}
	return out, ruleSources, verifiedCounts
}

// UpdateStats computes live resolved host/IP counts per rule from DynIPStore and recentDNS.
func (d *DomainDiscoverer) UpdateStats(pol *PolicyEngine, dynStore *DynIPStore, ruleSources map[string][]string, discoveredByRule map[string]int) {
	if d == nil || pol == nil {
		return
	}
	rules := pol.RulesSnapshot()
	type agg struct {
		hosts map[string]struct{}
		ips   map[string]struct{}
	}
	byRule := make(map[string]*agg)
	ensureAgg := func(ruleKey string) *agg {
		a := byRule[ruleKey]
		if a == nil {
			a = &agg{
				hosts: make(map[string]struct{}),
				ips:   make(map[string]struct{}),
			}
			byRule[ruleKey] = a
		}
		return a
	}

	if dynStore != nil {
		for ipAddr, ent := range dynStore.Snapshot() {
			if ent.Rule == "" {
				continue
			}
			a := ensureAgg(ent.Rule)
			if ent.Domain != "" {
				a.hosts[normalizeDomain(ent.Domain)] = struct{}{}
			}
			a.ips[ipAddr.String()] = struct{}{}
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	nextStats := make(map[string]WildcardRuleDiscoveryStat)
	for _, r := range rules {
		if r.Action != ActionProxy {
			continue
		}
		switch r.Kind {
		case RuleFull, RuleDomain, RuleWildcard, RuleKeyword, RuleRegexp:
			rk := ruleKeyForDiscovery(r)
			a := byRule[rk]
			st := WildcardRuleDiscoveryStat{
				Line:      r.LineNo,
				Rule:      rk,
				UpdatedAt: nowStr,
			}
			if ruleSources != nil {
				st.Sources = append([]string(nil), ruleSources[rk]...)
			}
			if discoveredByRule != nil {
				st.DiscoveredDomains = discoveredByRule[rk]
			}
			if a != nil {
				st.ResolvedHosts = len(a.hosts)
				st.ResolvedIPs = len(a.ips)
				if st.DiscoveredDomains < st.ResolvedHosts {
					st.DiscoveredDomains = st.ResolvedHosts
				}
			}
			nextStats[rk] = st
		}
	}

	d.mu.Lock()
	// Preserve DiscoveredDomains/Sources if called on lightweight refresh without full discovery map
	for rk, st := range nextStats {
		if prev, ok := d.ruleStats[rk]; ok {
			if st.DiscoveredDomains == 0 && prev.DiscoveredDomains > st.ResolvedHosts {
				st.DiscoveredDomains = prev.DiscoveredDomains
			}
			if len(st.Sources) == 0 && len(prev.Sources) > 0 {
				st.Sources = append([]string(nil), prev.Sources...)
			}
			nextStats[rk] = st
		}
	}
	d.ruleStats = nextStats
	d.mu.Unlock()
}

// RuleStats returns current per-rule discovery & address-list resolution statistics.
func (d *DomainDiscoverer) RuleStats() map[string]WildcardRuleDiscoveryStat {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]WildcardRuleDiscoveryStat, len(d.ruleStats))
	for k, v := range d.ruleStats {
		out[k] = v
	}
	return out
}

func keysSorted[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
