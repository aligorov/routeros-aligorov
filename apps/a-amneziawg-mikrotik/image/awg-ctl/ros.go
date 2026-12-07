package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultROSContainerIP = "192.168.253.2"
	rosPeriodicDriftEvery = 10 * time.Minute
	rosErrorLogRepeat     = 15 * time.Minute
	rosMaxErrorBodyRunes  = 180
	rosMaxResponseBytes   = 32 << 20
)

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	htmlH1Re    = regexp.MustCompile(`(?is)<h1[^>]*>(.*?)</h1>`)
	htmlTagRe   = regexp.MustCompile(`(?s)<[^>]+>`)
)

// ROSSyncStatus describes the current state of RouterOS integration.
type ROSSyncStatus struct {
	Enabled             bool                                 `json:"enabled"`
	Mode                string                               `json:"mode,omitempty"`
	ModePending         bool                                 `json:"routing_mode_pending,omitempty"`
	Transport           string                               `json:"transport,omitempty"`
	URL                 string                               `json:"url,omitempty"`
	GatewayIP           string                               `json:"gateway_ip,omitempty"`
	AutoGatewayIP       string                               `json:"auto_gateway_ip,omitempty"`
	RouteTable          string                               `json:"route_table,omitempty"`
	AddressList         string                               `json:"address_list,omitempty"`
	AddressListSync     string                               `json:"address_list_sync,omitempty"`
	AddressListNext     string                               `json:"address_list_next_sync,omitempty"`
	AddressListPending  int                                  `json:"address_list_pending,omitempty"`
	RouterName          string                               `json:"router_name,omitempty"`
	RouterOSVer         string                               `json:"routeros_version,omitempty"`
	LastSync            string                               `json:"last_sync,omitempty"`
	LastSyncRequests    int                                  `json:"last_sync_requests,omitempty"`
	LastSyncWrites      int                                  `json:"last_sync_writes,omitempty"`
	LastRouterWrite     string                               `json:"last_router_write,omitempty"`
	LastError           string                               `json:"last_error,omitempty"`
	IPSyncError         string                               `json:"container_ip_sync_error,omitempty"`
	Routes              int                                  `json:"routes_synced"`
	Domains             int                                  `json:"domains_synced"`
	StaticSynced        int                                  `json:"static_cidrs_synced"`
	StaticDesired       int                                  `json:"static_cidrs_desired"`
	StaticDNSSynced     int                                  `json:"static_dns_synced,omitempty"`
	StaticDNSLastSync   string                               `json:"static_dns_last_sync,omitempty"`
	StaticDNSError      string                               `json:"static_dns_error,omitempty"`
	StaticManualCovered int                                  `json:"static_manual_covered,omitempty"`
	StaticExcluded      int                                  `json:"static_excluded,omitempty"`
	StaticDeduped       int                                  `json:"static_deduped,omitempty"`
	DisabledConflicts   int                                  `json:"disabled_conflicts,omitempty"`
	SkippedRules        []string                             `json:"skipped_rules,omitempty"`
	DynSynced           int                                  `json:"dynamic_ips_synced"`
	DynDesired          int                                  `json:"dynamic_ips_desired"`
	DroppedByLimit      int                                  `json:"dropped_by_limit,omitempty"`
	WildcardStats       map[string]WildcardRuleDiscoveryStat `json:"wildcard_stats,omitempty"`
	BGPState            string                               `json:"bgp_state,omitempty"`
	BGPRoutes           int                                  `json:"bgp_routes"`
	BGPDesiredRoutes    int                                  `json:"bgp_desired_routes"`
	BGPPending          bool                                 `json:"bgp_pending,omitempty"`
	BGPPathError        string                               `json:"bgp_path_error,omitempty"`
	BGPCommentError     string                               `json:"bgp_comment_error,omitempty"`
	BGPPeer             string                               `json:"bgp_peer,omitempty"`
	BGPLastError        string                               `json:"bgp_last_error,omitempty"`
	BGPNextHop          string                               `json:"bgp_next_hop,omitempty"`
	ConsecFailures      int                                  `json:"consecutive_failures,omitempty"`
	NextRetryAt         string                               `json:"next_retry_at,omitempty"`
}

// ROSTestResult is returned by POST /api/ros/test with RouterOS diagnostics.
type ROSTestResult struct {
	OK          bool   `json:"ok"`
	URL         string `json:"url,omitempty"`
	GatewayIP   string `json:"gateway_ip,omitempty"`
	Identity    string `json:"identity,omitempty"`
	Board       string `json:"board,omitempty"`
	Version     string `json:"version,omitempty"`
	Hint        string `json:"hint,omitempty"`
	Error       string `json:"error,omitempty"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	BinAPIAddr  string `json:"bin_api_addr,omitempty"`
	BinAPIOK    bool   `json:"bin_api_ok,omitempty"`
	BinAPIError string `json:"bin_api_error,omitempty"`
}

type rosConnConfig struct {
	baseURL           string
	urlErr            string
	user              string
	pass              string
	insecure          bool
	gatewayIP         string
	routeTable        string
	forwardDNS        string
	addrList          string
	addrListSync      string
	client            *http.Client
	syncDomains       bool
	mode              string
	useBinAPI         bool
	binCfg            rosBinConfig
	dynamicTimeout    string
	dynamicLifetime   time.Duration
	syncPolicyCIDRs   bool
	staticPrefixLimit int
	bgpLocalAS        uint32
	bgpRemoteAS       uint32
	bgpPeerIP         string
	bgpRouteTable     string
}

type rosHTTPError struct {
	Method     string
	Path       string
	StatusCode int
	Summary    string
	Hint       string
}

func (e *rosHTTPError) Error() string {
	msg := fmt.Sprintf("REST %s %s -> HTTP %d", e.Method, e.Path, e.StatusCode)
	if e.Summary != "" {
		msg += ": " + e.Summary
	}
	return msg
}

func newROSHTTPClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec
		},
	}
}

// rosOperationMutex permits a queued API operation to leave when its request ends.
type rosOperationMutex struct {
	once sync.Once
	slot chan struct{}
}

func (m *rosOperationMutex) queue() chan struct{} {
	m.once.Do(func() { m.slot = make(chan struct{}, 1) })
	return m.slot
}

func (m *rosOperationMutex) Lock() {
	m.queue() <- struct{}{}
}

func (m *rosOperationMutex) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.queue() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *rosOperationMutex) TryLock() bool {
	select {
	case m.queue() <- struct{}{}:
		return true
	default:
		return false
	}
}

func (m *rosOperationMutex) Unlock() {
	<-m.slot
}

type rosSyncTraceKey struct{}

type rosSyncTrace struct {
	mu        sync.Mutex
	requests  int
	writes    int
	lastWrite string
}

func recordROSRequest(ctx context.Context, command string, write, acknowledged bool) {
	trace, ok := ctx.Value(rosSyncTraceKey{}).(*rosSyncTrace)
	if !ok {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.requests++
	if write && acknowledged {
		trace.writes++
		trace.lastWrite = command
	}
}

// ROSClient manages RouterOS integration (Binary API, REST API, Address-List, BGP, routes/DNS).
type ROSClient struct {
	baseURL           string
	urlErr            string
	user              string
	pass              string
	insecure          bool
	gatewayOverride   string
	routeTable        string
	forwardDNS        string
	addrList          string
	addrListSync      string
	syncRoutes        bool
	syncDomains       bool
	rosMode           string
	useBinAPI         bool
	apiPort           int
	apiTLS            bool
	dynamicTimeout    string
	dynamicLifetime   time.Duration
	syncPolicyCIDRs   bool
	staticPrefixLimit int
	bgpLocalAS        uint32
	bgpRemoteAS       uint32
	bgpPeerIP         string
	bgpRouteTable     string
	httpClient        *http.Client
	domainsFile       string
	logger            *RingLogger
	autoGatewayFn     func() string
	noAddrListURL     string
	bgpHealthChecked  bool

	binSync    *ROSBinClient
	binLive    *ROSBinClient
	bgpSpeaker *ROSBGPSpeaker
	bgpPlanMu  sync.Mutex
	dynStore   *DynIPStore
	policy     *PolicyEngine
	mgr        *TunnelManager
	dns        *DNSForwarder
	discoverer *DomainDiscoverer
	tg         *TGNotifier

	resolveSeedFn func(ctx context.Context, domain string) []netip.Addr

	liveBreakerMu    sync.Mutex
	liveBreakerUntil time.Time

	syncMu                  rosOperationMutex
	bgpCommentRuleKey       string    // guarded by syncMu
	bgpCommentRuleNextCheck time.Time // guarded by syncMu
	bgpCommentPolicyKey     string    // guarded by syncMu
	bgpDNSCommentNextWrite  time.Time // guarded by syncMu
	rscNext                 time.Time            // guarded by syncMu
	rscBlockedUntil         time.Time            // guarded by syncMu
	rscJournalError         error                // guarded by syncMu
	lastRenewProbe          map[string]time.Time // guarded by syncMu
	mu                      sync.Mutex
	status                  ROSSyncStatus
	lastFingerprint         string
	lastFullSyncAt          time.Time
	lastStaticDNSSyncAt     time.Time
	lastAttemptedLiveIP     string
	verifyManagedMode       bool
	lastWildcardRefreshAt   time.Time
	seedPending             bool
	lastSeedDiscRev         uint64
	seedNegativeAt          map[string]time.Time
	consecutiveFailures     int
	bgpDownStreak           int
	nextRetryAt             time.Time
	lastLoggedErr           string
	lastLoggedErrAt         time.Time
	hadSuccess              bool
}

func (c *ROSClient) SetTGNotifier(tg *TGNotifier) {
	c.mu.Lock()
	c.tg = tg
	c.mu.Unlock()
}

// NewROSClient builds a RouterOS client initialized from the local configuration.
func NewROSClient(cfgDir string, logger *RingLogger) *ROSClient {
	baseURL := normalizeROSBaseURL(configValue("ROS_URL", ""))
	user := strings.TrimSpace(configValue("ROS_USER", ""))
	pass := configValue("ROS_PASS", "")
	insecure := configValue("ROS_TLS_INSECURE", "true") == "true"
	urlErr := validateROSBaseURL(baseURL)

	rawMode := strings.TrimSpace(configValue("ROS_MODE", ""))
	if rawMode == "" && baseURL != "" {
		rawMode = ROSModeManual
	}
	mode := normalizeROSMode(rawMode)

	useBinAPI := configValue("ROS_USE_BINARY_API", "true") == "true"
	apiTLS := configValue("ROS_API_TLS", "false") == "true"
	apiPort := 8728
	if apiTLS {
		apiPort = 8729
	}

	dynStorePath := ""
	if strings.TrimSpace(cfgDir) != "" {
		dynStorePath = filepath.Join(cfgDir, "ros-dynamic.json")
	}

	c := &ROSClient{
		baseURL:           baseURL,
		urlErr:            urlErr,
		user:              user,
		pass:              pass,
		insecure:          insecure,
		gatewayOverride:   normalizeROSContainerIP(configValue("ROS_CONTAINER_IP", "")),
		routeTable:        strings.TrimSpace(configValue("ROS_ROUTE_TABLE", "")),
		forwardDNS:        configValue("ROS_FORWARD_DNS", "AmneziaWGRoS"),
		addrList:          configValue("ROS_ADDRESS_LIST", "AmneziaWGRoS"),
		syncRoutes:        configValue("ROS_SYNC_ROUTES", "on") == "on",
		syncDomains:       configValue("ROS_SYNC_DOMAINS", "on") == "on",
		rosMode:           mode,
		useBinAPI:         useBinAPI,
		apiPort:           apiPort,
		apiTLS:            apiTLS,
		dynamicTimeout:    normalizeROSDynamicTimeout(configValue("ROS_DYNAMIC_TIMEOUT", "")),
		dynamicLifetime:   dynamicRouteLifetime(""),
		syncPolicyCIDRs:   configValue("ROS_SYNC_POLICY_CIDRS", "true") == "true",
		staticPrefixLimit: 2500,
		bgpLocalAS:        65511,
		bgpRemoteAS:       65510,
		bgpPeerIP:         normalizeROSContainerIP(configValue("ROS_BGP_PEER_IP", "")),
		bgpRouteTable:     configValue("ROS_BGP_ROUTE_TABLE", "main"),
		domainsFile:       filepath.Join(cfgDir, "domains.txt"),
		logger:            logger,
		httpClient:        newROSHTTPClient(insecure),
		binSync:           NewROSBinClient(),
		binLive:           NewROSBinClient(),
		bgpSpeaker:        NewROSBGPSpeaker(logger),
		dynStore:          NewDynIPStore(dynStorePath, logger),
	}
	c.refreshStatusLocked()
	c.dynStore.setExpiryHandler(c.refreshBGPDesiredPrefixes)
	c.bgpSpeaker.SetAnnouncementHandler(c.confirmBGPAnnouncements)
	return c
}

// SetAutoGatewayFn registers a callback returning the container's live veth IPv4.
func (c *ROSClient) SetAutoGatewayFn(fn func() string) {
	c.mu.Lock()
	c.autoGatewayFn = fn
	c.mu.Unlock()
	c.configureBGPFromState()
}

// SetPolicy attaches PolicyEngine for address_list and bgp rule synchronization.
func (c *ROSClient) SetPolicy(p *PolicyEngine) {
	c.mu.Lock()
	c.policy = p
	c.mu.Unlock()
	c.refreshBGPDesiredPrefixes()
}

// SetManager attaches TunnelManager for WireGuard endpoint exclusion during ROS sync.
func (c *ROSClient) SetManager(m *TunnelManager) {
	c.mu.Lock()
	c.mgr = m
	c.mu.Unlock()
}

// SetDNS attaches DNSForwarder so policy updates can proactively seed domain rules.
func (c *ROSClient) SetDNS(d *DNSForwarder) {
	c.mu.Lock()
	c.dns = d
	c.mu.Unlock()
}

// Close shuts down persistent Binary API sockets, BGP speaker, and flushes dynamic IP store.
func (c *ROSClient) Close() {
	if c == nil {
		return
	}
	if c.bgpSpeaker != nil {
		c.bgpSpeaker.Close()
	}
	if c.binSync != nil {
		c.binSync.Close()
	}
	if c.binLive != nil {
		c.binLive.Close()
	}
	if c.dynStore != nil {
		c.dynStore.Close()
	}
}

// OnPolicyChanged should be invoked after policy rules or Geo databases update.
func (c *ROSClient) OnPolicyChanged() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.lastFingerprint = ""
	mode := c.rosMode
	c.mu.Unlock()

	if mode == ROSModeBGP || mode == ROSModeAddressList {
		go func() {
			_ = c.OnPolicyChangedSync(nil)
		}()
	}
}

// OnPolicyChangedSync backfills recently observed DNS answers, proactively resolves representative
// domains for active PROXY rules, and immediately synchronizes RouterOS state.
func (c *ROSClient) OnPolicyChangedSync(mgr *TunnelManager) error {
	return c.OnPolicyChangedSyncContext(context.Background(), mgr)
}

func (c *ROSClient) OnPolicyChangedSyncContext(ctx context.Context, mgr *TunnelManager) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.lastFingerprint = ""
	c.lastStaticDNSSyncAt = time.Time{}
	if c.rosMode == ROSModeAddressList && c.addrListSync == rosAddrListSyncRSC {
		c.lastWildcardRefreshAt = time.Time{}
	}
	if mgr == nil {
		mgr = c.mgr
	}
	c.mu.Unlock()
	if err := c.syncMu.LockContext(ctx); err != nil {
		return err
	}
	defer c.syncMu.Unlock()
	c.mu.Lock()
	mode := c.rosMode
	addrListSync := c.addrListSync
	c.mu.Unlock()

	if mode == ROSModeBGP || mode == ROSModeAddressList {
		if mode != ROSModeAddressList || (addrListSync != rosAddrListSyncRSC && addrListSync != rosAddrListSyncPaused) {
			seedCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			c.syncBackfillAndSeedDomains(seedCtx, mgr, true)
			cancel()
			c.mu.Lock()
			c.lastWildcardRefreshAt = time.Now()
			c.mu.Unlock()
		}
		return c.syncLocked(ctx, mgr, false)
	}
	return nil
}

// EnableManagedModeReconciliation verifies the saved routing mode after startup.
func (c *ROSClient) EnableManagedModeReconciliation() {
	c.mu.Lock()
	c.verifyManagedMode = true
	c.status.ModePending = true
	c.mu.Unlock()
}

// Configure applies runtime AppSettings and resets backoff on credential/URL changes.
func (c *ROSClient) Configure(s AppSettings) {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	baseURL := normalizeROSBaseURL(s.ROSURL)
	user := strings.TrimSpace(s.ROSUser)
	urlErr := validateROSBaseURL(baseURL)
	gwOverride := normalizeROSContainerIP(s.ROSContainerIP)
	routeTable := strings.TrimSpace(s.ROSRouteTable)

	rawMode := strings.TrimSpace(s.ROSMode)
	if rawMode == "" && (s.ROSSyncRoutes || s.ROSSyncDomains || baseURL != "") {
		rawMode = ROSModeManual
	}
	mode := normalizeROSMode(rawMode)

	apiPort := s.ROSAPIPort
	if apiPort <= 0 || apiPort > 65535 {
		if s.ROSAPITLS {
			apiPort = 8729
		} else {
			apiPort = 8728
		}
	}
	dynTimeout := normalizeROSDynamicTimeout(s.ROSDynamicTimeout)
	prefixLimit := s.ROSStaticPrefixLimit
	if prefixLimit <= 0 {
		prefixLimit = 2500
	}
	localAS := s.ROSBGPLocalAS
	if localAS == 0 {
		localAS = 65511
	}
	remoteAS := s.ROSBGPRemoteAS
	if remoteAS == 0 {
		remoteAS = 65510
	}
	bgpPeerIP := normalizeROSContainerIP(s.ROSBGPPeerIP)
	bgpTable := strings.TrimSpace(s.ROSBGPRouteTable)
	if bgpTable == "" {
		bgpTable = "main"
	}

	var oldClient *http.Client

	c.mu.Lock()
	if c.verifyManagedMode && (c.rosMode != mode || c.routeTable != routeTable || c.addrList != strings.TrimSpace(s.ROSAddressList) || c.bgpRouteTable != bgpTable || c.baseURL != baseURL) {
		c.status.ModePending = true
	}
	rscTargetChanged := c.baseURL != baseURL || c.addrListSync != s.ROSAddressListSync || c.rosMode != mode
	connChanged := c.baseURL != baseURL ||
		c.user != user ||
		c.pass != s.ROSPass ||
		c.insecure != s.ROSTLSSkipVerify ||
		c.gatewayOverride != gwOverride ||
		c.routeTable != routeTable ||
		c.addrList != strings.TrimSpace(s.ROSAddressList) ||
		c.syncRoutes != s.ROSSyncRoutes ||
		c.syncDomains != s.ROSSyncDomains ||
		c.rosMode != mode ||
		c.useBinAPI != s.ROSUseBinaryAPI ||
		c.apiPort != apiPort ||
		c.apiTLS != s.ROSAPITLS ||
		c.dynamicTimeout != dynTimeout ||
		c.syncPolicyCIDRs != s.ROSSyncPolicyCIDRs ||
		c.addrListSync != s.ROSAddressListSync ||
		c.staticPrefixLimit != prefixLimit

	if c.baseURL != baseURL {
		c.noAddrListURL = ""
		c.status.RouterName = ""
		c.status.RouterOSVer = ""
		c.status.LastSyncRequests = 0
		c.status.LastSyncWrites = 0
		c.status.LastRouterWrite = ""
	}
	c.baseURL = baseURL
	c.urlErr = urlErr
	c.user = user
	c.pass = s.ROSPass
	c.gatewayOverride = gwOverride
	c.routeTable = routeTable
	if v := strings.TrimSpace(s.ROSForwardDNS); v != "" {
		c.forwardDNS = v
	}
	if v := strings.TrimSpace(s.ROSAddressList); v != "" {
		c.addrList = v
	}
	c.syncRoutes = s.ROSSyncRoutes
	c.syncDomains = s.ROSSyncDomains
	c.rosMode = mode
	c.useBinAPI = s.ROSUseBinaryAPI
	c.apiPort = apiPort
	c.apiTLS = s.ROSAPITLS
	c.dynamicTimeout = dynTimeout
	c.dynamicLifetime = dynamicRouteLifetime(s.ROSDynamicRouteLifetime)
	c.syncPolicyCIDRs = s.ROSSyncPolicyCIDRs
	c.addrListSync = s.ROSAddressListSync
	c.status.AddressListSync = s.ROSAddressListSync
	if rscTargetChanged {
		c.restoreRSCWindow(baseURL)
		c.status.AddressListPending = 0
		c.status.StaticDesired = 0
	}
	c.staticPrefixLimit = prefixLimit
	c.bgpLocalAS = localAS
	c.bgpRemoteAS = remoteAS
	c.bgpPeerIP = bgpPeerIP
	c.bgpRouteTable = bgpTable

	if c.httpClient == nil || c.insecure != s.ROSTLSSkipVerify {
		oldClient = c.httpClient
		c.httpClient = newROSHTTPClient(s.ROSTLSSkipVerify)
		c.insecure = s.ROSTLSSkipVerify
	}

	if connChanged {
		if c.dynStore != nil {
			c.dynStore.resetAcknowledgements()
		}
		c.consecutiveFailures = 0
		c.nextRetryAt = time.Time{}
		c.lastLoggedErr = ""
		c.lastFingerprint = ""
		c.lastStaticDNSSyncAt = time.Time{}
		c.lastAttemptedLiveIP = ""
		c.status.StaticDNSLastSync = ""
		c.status.StaticDNSError = ""
		c.status.BGPPathError = ""
		c.bgpHealthChecked = false
		if c.binSync != nil {
			c.binSync.Close()
		}
		if c.binLive != nil {
			c.binLive.Close()
		}
	}
	c.refreshStatusLocked()
	c.mu.Unlock()

	c.liveBreakerMu.Lock()
	c.liveBreakerUntil = time.Time{}
	c.liveBreakerMu.Unlock()

	if oldClient != nil {
		oldClient.CloseIdleConnections()
	}

	c.restoreAddressListPolicy()
	c.refreshBGPPathHealth()
	c.refreshBGPDesiredPrefixes()
	c.configureBGPFromState()
}

// Check tunnel health outside the synchronous DNS request path.
func (c *ROSClient) refreshBGPPathHealth() {
	c.mu.Lock()
	mode, pending, mgr, speaker := c.rosMode, c.status.ModePending, c.mgr, c.bgpSpeaker
	c.mu.Unlock()
	if mgr == nil || speaker == nil || (mode != ROSModeBGP && (!pending || !speaker.IsRunning())) {
		return
	}
	_, err := mgr.PrimaryPathHealthy(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rosMode != mode || c.mgr != mgr {
		return
	}
	c.bgpHealthChecked = true
	c.status.BGPPathError = ""
	if err != nil {
		c.status.BGPPathError = err.Error()
		speaker.SetDesiredPrefixes(nil)
	}
}

func (c *ROSClient) configureBGPFromState() {
	if c == nil || c.bgpSpeaker == nil {
		return
	}
	conn := c.connSnapshot()
	if conn.mode != ROSModeBGP {
		c.mu.Lock()
		pending := c.status.ModePending
		c.mu.Unlock()
		if pending && c.bgpSpeaker.IsRunning() {
			return
		}
		c.bgpSpeaker.Configure(ROSBGPConfig{Enabled: false})
		return
	}
	peerIP := firstNonEmpty(conn.bgpPeerIP, rosURLHost(conn.baseURL))
	nh, _ := netip.ParseAddr(conn.gatewayIP)
	c.mu.Lock()
	requireLiveIP := c.autoGatewayFn != nil
	c.mu.Unlock()
	if requireLiveIP {
		nh, _ = netip.ParseAddr(c.liveContainerIPv4())
	}
	c.bgpSpeaker.Configure(ROSBGPConfig{
		Enabled:  peerIP != "" && nh.IsValid() && nh.Is4(),
		PeerIP:   peerIP,
		LocalAS:  conn.bgpLocalAS,
		RemoteAS: conn.bgpRemoteAS,
		NextHop:  nh,
		RouterID: nh,
	})
}

func (c *ROSClient) reconcilePendingRoutingMode(ctx context.Context, conn rosConnConfig) error {
	c.mu.Lock()
	pending := c.status.ModePending
	c.mu.Unlock()
	if !pending {
		return nil
	}
	table := firstNonEmpty(conn.routeTable, "AmneziaWGRoS")
	if table == "main" && (conn.mode == ROSModeGateway || conn.mode == ROSModeAddressList) {
		table = "AmneziaWGRoS"
	}
	if conn.mode == ROSModeBGP {
		table = firstNonEmpty(conn.bgpRouteTable, "main")
	}
	list := firstNonEmpty(conn.addrList, "AmneziaWGRoS")
	if err := c.reconcileManagedRoutingMode(ctx, conn, conn.mode, table, list); err != nil {
		return fmt.Errorf("verify routing mode %s: %w", conn.mode, err)
	}
	c.mu.Lock()
	c.status.ModePending = false
	c.mu.Unlock()
	c.configureBGPFromState()
	return nil
}

func (c *ROSClient) refreshBGPDesiredPrefixes() {
	if c == nil || c.bgpSpeaker == nil {
		return
	}
	c.bgpPlanMu.Lock()
	defer c.bgpPlanMu.Unlock()
	conn := c.connSnapshot()
	if conn.mode != ROSModeBGP {
		return
	}
	c.mu.Lock()
	pol := c.policy
	dynStore := c.dynStore
	mgr := c.mgr
	c.mu.Unlock()

	var exclude []netip.Addr
	if pol != nil {
		exclude = rosExcludedHostAddrs(conn, mgr)
	}

	communities := rosBGPRouteCommunities(rosProxyRuleComments(pol.RulesSnapshot()))
	ruleCommunityIDs := make(map[bgpRuleCommunity]struct{}, len(communities))
	for _, community := range communities {
		ruleCommunityIDs[community] = struct{}{}
	}
	all := make(map[netip.Prefix]bgpRouteCommunities)

	if pol != nil && conn.syncPolicyCIDRs {
		plan := pol.ComputeRouterOSPrefixes(conn.staticPrefixLimit, exclude...)
		for _, pfx := range plan.Prefixes {
			m := pfx.Masked()
			if _, ok := all[m]; !ok {
				all[m] = bgpRouteCommunities{Rule: communities[plan.PrefixRules[m]]}
			}
		}
		c.mu.Lock()
		c.status.StaticSynced = len(plan.Prefixes)
		c.status.StaticManualCovered = 0
		c.status.StaticExcluded = plan.ExcludedCount
		c.status.StaticDeduped = plan.DedupedCount
		c.status.DisabledConflicts = 0
		c.status.SkippedRules = append([]string(nil), plan.SkippedRules...)
		c.status.DroppedByLimit = plan.DroppedByLimit
		c.mu.Unlock()
	} else {
		c.mu.Lock()
		c.status.StaticSynced = 0
		c.status.StaticManualCovered = 0
		c.status.StaticExcluded = 0
		c.status.StaticDeduped = 0
		c.status.DisabledConflicts = 0
		c.status.SkippedRules = nil
		c.status.DroppedByLimit = 0
		c.mu.Unlock()
	}
	if dynStore != nil {
		if pol != nil {
			dynStore.Revalidate(func(domain string, ip netip.Addr) (bool, string) {
				return pol.RevalidateDynamicHostIP(domain, ip, exclude...)
			})
		}
		for addr, entry := range c.bgpDynamicLeases(dynStore) {
			pfx := netip.PrefixFrom(addr, 32)
			if _, ok := all[pfx]; !ok {
				labels := bgpRouteCommunities{Rule: communities[entry.Rule]}
				if labels.Rule != 0 {
					dns := bgpDNSCommunity(entry.Rule, entry.Domain)
					if _, reserved := ruleCommunityIDs[dns]; !reserved {
						labels.DNS = dns
					}
				}
				all[pfx] = labels
			}
		}
		c.mu.Lock()
		c.status.DynSynced = dynStore.Count()
		c.mu.Unlock()
	}
	c.mu.Lock()
	if c.rosMode == ROSModeBGP {
		if mgr != nil && (!c.bgpHealthChecked || c.status.BGPPathError != "") {
			all = nil
		}
		c.bgpSpeaker.SetDesiredRouteCommunities(all)
	}
	c.mu.Unlock()
}

func (c *ROSClient) refreshStatusLocked() {
	c.status.Enabled = c.baseURL != "" && c.user != "" && c.urlErr == ""
	c.status.Mode = c.rosMode
	c.status.URL = c.baseURL
	c.status.RouteTable = c.routeTable
	c.status.AddressList = c.addrList
	c.status.ConsecFailures = c.consecutiveFailures
	if c.nextRetryAt.IsZero() {
		c.status.NextRetryAt = ""
	} else {
		c.status.NextRetryAt = c.nextRetryAt.UTC().Format(time.RFC3339)
	}
	if !c.status.Enabled {
		c.status.LastError = c.urlErr
	}
}

// Status returns a snapshot of the current RouterOS integration status.
func (c *ROSClient) Status() ROSSyncStatus {
	c.mu.Lock()
	override := c.gatewayOverride
	st := c.status
	bgp := c.bgpSpeaker
	dyn := c.dynStore
	disc := c.discoverer
	mode := c.rosMode
	userConfigured := c.user != ""
	c.mu.Unlock()

	if disc != nil {
		st.WildcardStats = disc.RuleStats()
	}

	autoIP := c.liveContainerIPv4()
	st.AutoGatewayIP = autoIP
	if autoIP != "" {
		st.GatewayIP = autoIP
	} else if override != "" {
		st.GatewayIP = override
	} else {
		st.GatewayIP = defaultROSContainerIP
	}
	if dyn != nil && (mode == ROSModeAddressList || mode == ROSModeBGP) {
		st.DynDesired = dyn.Count()
	}
	if bgp != nil {
		bst := bgp.Status()
		st.BGPState = bst.State
		st.BGPRoutes = bst.AnnouncedRoutes
		st.BGPDesiredRoutes = bst.DesiredRoutes
		st.BGPPeer = bst.Peer
		st.BGPLastError = bst.LastError
		st.BGPNextHop = bst.NextHop
		if mode == ROSModeBGP {
			st.Enabled = bst.Enabled || (st.URL != "" && userConfigured)
			st.BGPPending = bst.AnnouncementsPending
		}
	}
	return st
}

func (c *ROSClient) autoOrDefaultGatewayIP() string {
	if ip := c.liveContainerIPv4(); ip != "" {
		return ip
	}
	return defaultROSContainerIP
}

// liveContainerIPv4 never returns a configured or hardcoded fallback.
func (c *ROSClient) liveContainerIPv4() string {
	c.mu.Lock()
	fn := c.autoGatewayFn
	c.mu.Unlock()
	if fn != nil {
		if ip, err := netip.ParseAddr(normalizeROSContainerIP(fn())); err == nil && ip.Is4() && ip.IsGlobalUnicast() {
			return ip.String()
		}
	}
	return ""
}

func (c *ROSClient) connSnapshot() rosConnConfig {
	c.mu.Lock()
	binCfg, _ := rosBinEndpointFromSettings(AppSettings{
		ROSURL:           c.baseURL,
		ROSUser:          c.user,
		ROSPass:          c.pass,
		ROSTLSSkipVerify: c.insecure,
		ROSUseBinaryAPI:  c.useBinAPI,
		ROSAPIPort:       c.apiPort,
		ROSAPITLS:        c.apiTLS,
	})
	conn := rosConnConfig{
		baseURL:           c.baseURL,
		urlErr:            c.urlErr,
		user:              c.user,
		pass:              c.pass,
		insecure:          c.insecure,
		gatewayIP:         c.gatewayOverride,
		routeTable:        c.routeTable,
		forwardDNS:        c.forwardDNS,
		addrList:          c.addrList,
		addrListSync:      c.addrListSync,
		client:            c.httpClient,
		syncDomains:       c.syncDomains,
		mode:              c.rosMode,
		useBinAPI:         c.useBinAPI,
		binCfg:            binCfg,
		dynamicTimeout:    c.dynamicTimeout,
		dynamicLifetime:   c.dynamicLifetime,
		syncPolicyCIDRs:   c.syncPolicyCIDRs,
		staticPrefixLimit: c.staticPrefixLimit,
		bgpLocalAS:        c.bgpLocalAS,
		bgpRemoteAS:       c.bgpRemoteAS,
		bgpPeerIP:         c.bgpPeerIP,
		bgpRouteTable:     c.bgpRouteTable,
	}
	c.mu.Unlock()

	if liveIP := c.liveContainerIPv4(); liveIP != "" {
		conn.gatewayIP = liveIP
	} else if conn.gatewayIP == "" {
		conn.gatewayIP = defaultROSContainerIP
	}
	return conn
}

// ReadDomains loads deduplicated domain names from domains.txt.
func (c *ROSClient) ReadDomains() ([]string, error) {
	b, err := loadLegacyRecord(c.domainsFile, "domains", nil)
	if err != nil {
		return nil, err
	}
	return normalizeDomainLines(string(b)), nil
}

// SaveDomains validates, deduplicates, and writes domains.txt.
func (c *ROSClient) SaveDomains(raw string) error {
	clean := normalizeDomainLines(raw)
	if err := os.MkdirAll(filepath.Dir(c.domainsFile), 0o700); err != nil {
		return err
	}
	data := strings.Join(clean, "\n")
	if data != "" {
		data += "\n"
	}
	if err := writeConfigRecord(filepath.Dir(c.domainsFile), "domains", []byte(data)); err != nil {
		return err
	}
	c.mu.Lock()
	c.lastFingerprint = ""
	c.mu.Unlock()
	return nil
}

func normalizeDomainLines(raw string) []string {
	var clean []string
	seen := map[string]bool{}
	for _, line := range strings.Split(normalizeLF(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSuffix(strings.ToLower(line), ".")
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		clean = append(clean, line)
	}
	return clean
}

func (c *ROSClient) do(method, path string, body any) ([]byte, int, error) {
	return c.doWithConn(c.connSnapshot(), method, path, body)
}

func (c *ROSClient) doWithConn(conn rosConnConfig, method, path string, body any) ([]byte, int, error) {
	return c.doWithConnContext(context.Background(), conn, method, path, body)
}

func (c *ROSClient) doWithConnContext(ctx context.Context, conn rosConnConfig, method, path string, body any) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if conn.urlErr != "" {
		return nil, 0, errors.New(conn.urlErr)
	}
	if conn.baseURL == "" || conn.user == "" {
		return nil, 0, errors.New("ROS_URL и ROS_USER не настроены")
	}

	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(b)
	}
	endpoint := conn.baseURL + "/rest" + path
	req, err := http.NewRequestWithContext(ctx, method, endpoint, r)
	if err != nil {
		return nil, 0, err
	}
	req.SetBasicAuth(conn.user, conn.pass)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := conn.client.Do(req)
	readOnly := method == http.MethodGet || (method == http.MethodPost && strings.HasSuffix(path, "/print"))
	tracePath, _, _ := strings.Cut(path, "?")
	recordROSRequest(ctx, "REST "+method+" "+tracePath, !readOnly, err == nil && resp.StatusCode < 300)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, rosMaxResponseBytes+1))
	if readErr != nil {
		return nil, resp.StatusCode, fmt.Errorf("REST %s %s read response: %w", method, path, readErr)
	}
	if len(data) > rosMaxResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("REST %s %s read response: limit %d bytes exceeded", method, path, rosMaxResponseBytes)
	}
	if resp.StatusCode >= 300 {
		return data, resp.StatusCode, formatROSError(conn.baseURL, method, path, resp.StatusCode, data)
	}
	return data, resp.StatusCode, nil
}

func (c *ROSClient) listResources(conn rosConnConfig, path string, proplist, query []string) ([]map[string]any, error) {
	return c.listResourcesWithContext(context.Background(), conn, path, proplist, query)
}

func (c *ROSClient) listResourcesWithContext(ctx context.Context, conn rosConnConfig, path string, proplist, query []string) ([]map[string]any, error) {
	reqBody := map[string]any{}
	if len(proplist) > 0 {
		reqBody[".proplist"] = proplist
	}
	if len(query) > 0 {
		reqBody[".query"] = query
	}
	raw, status, err := c.doWithConnContext(ctx, conn, http.MethodPost, path+"/print", reqBody)
	if err != nil {
		var apiErr *rosHTTPError
		if errors.As(err, &apiErr) && (status == http.StatusBadRequest || status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented) {
			params := make(url.Values)
			if len(proplist) > 0 {
				params.Set(".proplist", strings.Join(proplist, ","))
			}
			for _, filter := range query {
				key, value, ok := strings.Cut(filter, "=")
				if !ok || key == "" {
					return nil, fmt.Errorf("REST %s GET cannot apply filter %q: %w", path, filter, err)
				}
				params.Add(key, value)
			}
			getPath := path
			if encoded := params.Encode(); encoded != "" {
				getPath += "?" + encoded
			}
			raw, _, err = c.doWithConnContext(ctx, conn, http.MethodGet, getPath, nil)
		}
		if err != nil {
			return nil, err
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("REST %s read response: empty list body", path)
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("REST %s read response: null list body", path)
	}
	var out []map[string]any
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, fmt.Errorf("REST %s JSON decode: %w", path, err)
	}
	return out, nil
}

// SyncAll synchronizes routes and DNS domains immediately, serializing concurrent callers.
func (c *ROSClient) SyncAll(mgr *TunnelManager) error {
	return c.SyncAllContext(context.Background(), mgr)
}

func (c *ROSClient) SyncAllContext(ctx context.Context, mgr *TunnelManager) error {
	if err := c.syncMu.LockContext(ctx); err != nil {
		return err
	}
	defer c.syncMu.Unlock()
	return c.syncLocked(ctx, mgr, false)
}

// SyncPeriodic runs on background ticks: honors exponential backoff on errors and avoids redundant polls.
func (c *ROSClient) SyncPeriodic(mgr *TunnelManager) error {
	if !c.syncMu.TryLock() {
		return nil
	}
	defer c.syncMu.Unlock()
	return c.syncLocked(context.Background(), mgr, true)
}

func (c *ROSClient) syncLocked(parent context.Context, mgr *TunnelManager, isPeriodic bool) (syncErr error) {
	if err := parent.Err(); err != nil {
		return err
	}
	trace := &rosSyncTrace{}
	ctx, cancel := context.WithTimeout(context.WithValue(parent, rosSyncTraceKey{}, trace), 5*time.Minute)
	defer cancel()
	defer func() {
		trace.mu.Lock()
		requests, writes, lastWrite := trace.requests, trace.writes, trace.lastWrite
		trace.mu.Unlock()
		if requests == 0 {
			return
		}
		c.mu.Lock()
		c.status.LastSyncRequests = requests
		c.status.LastSyncWrites = writes
		if lastWrite != "" {
			c.status.LastRouterWrite = lastWrite
		}
		c.mu.Unlock()
		if c.logger != nil && (syncErr != nil || writes > 0) {
			c.logger.Logf("ROS sync request summary (requests=%d, confirmed_writes=%d, last_confirmed=%q)", requests, writes, lastWrite)
		}
	}()
	recordSyncError := func(err error) { c.recordFailure(err.Error(), parent.Err() == nil, isPeriodic) }
	c.mu.Lock()
	if mgr == nil {
		mgr = c.mgr
	}
	mode := c.rosMode
	enabled := c.baseURL != "" && c.user != "" && c.urlErr == ""
	urlErr := c.urlErr
	syncRoutes := c.syncRoutes
	syncDomains := c.syncDomains
	nextRetry := c.nextRetryAt
	lastErr := c.status.LastError
	lastFP := c.lastFingerprint
	lastFull := c.lastFullSyncAt
	lastStaticDNS := c.lastStaticDNSSyncAt
	lastAttemptedIP := c.lastAttemptedLiveIP
	hasAutoIP := c.autoGatewayFn != nil
	c.mu.Unlock()

	conn := c.connSnapshot()
	c.refreshBGPPathHealth()
	if mode == ROSModeBGP {
		c.configureBGPFromState()
		c.refreshBGPDesiredPrefixes()
	}
	retryWaiting := isPeriodic && !nextRetry.IsZero() && time.Now().Before(nextRetry)
	if enabled && hasAutoIP {
		liveIP := c.liveContainerIPv4()
		if retryWaiting && (liveIP == "" || liveIP == lastAttemptedIP) {
			return nil
		}
		if liveIP == "" {
			err := errors.New("RouterOS: не удалось определить текущий IPv4 контейнера; синхронизация отложена")
			recordSyncError(err)
			return err
		}
		c.mu.Lock()
		c.lastAttemptedLiveIP = liveIP
		c.mu.Unlock()
		conn.gatewayIP = liveIP
		ipCtx, ipCancel := context.WithTimeout(ctx, 15*time.Second)
		coreErr := c.reconcileCoreManagedContainerIP(ipCtx, conn, liveIP)
		auxErr := c.reconcileManagedAuxiliaryIP(ipCtx, conn, netip.MustParseAddr(liveIP))
		auxErr = errors.Join(auxErr, c.reconcileManagedDNSIP(ipCtx, conn, liveIP))
		var unmanagedGateway *rosUnmanagedGatewayError
		if errors.As(coreErr, &unmanagedGateway) {
			auxErr = errors.Join(auxErr, coreErr)
			coreErr = nil
		}
		if mgr != nil && (mode == ROSModeGateway || mode == ROSModeAddressList) {
			auxErr = errors.Join(auxErr, c.reconcileManagedContainerIPv6(ipCtx, conn, liveIP, mgr.LanIface()))
		}
		ipCancel()
		c.setContainerIPSyncError(auxErr)
		if coreErr != nil {
			recordSyncError(coreErr)
			return coreErr
		}
	}
	if retryWaiting && mode != ROSModeGateway {
		return nil
	}

	if mode == ROSModeGateway {
		if enabled {
			if err := c.reconcilePendingRoutingMode(ctx, conn); err != nil {
				recordSyncError(err)
				return err
			}
			c.recordModeSuccess(conn, "", 0, 0, 0, 0, 0, "", isPeriodic)
		}
		return nil
	}

	if mode == ROSModeBGP {
		c.mu.Lock()
		pol := c.policy
		disc := c.discoverer
		dynStore := c.dynStore
		lastWC := c.lastWildcardRefreshAt
		seedPending := c.seedPending
		lastSeedRev := c.lastSeedDiscRev
		discRev := disc.Revision()
		needWC := isPeriodic && (seedPending || discRev != lastSeedRev || time.Since(lastWC) >= 15*time.Minute)
		if needWC {
			c.lastWildcardRefreshAt = time.Now()
		}
		c.mu.Unlock()
		if isPeriodic && pol != nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			c.renewExpiringDynamicRoutes(rCtx, mgr)
			rCancel()
		}
		if needWC && pol != nil {
			bCtx, bCancel := context.WithTimeout(ctx, 25*time.Second)
			c.syncBackfillAndSeedDomains(bCtx, mgr, false)
			bCancel()
		}
		var dnsErr error
		if enabled && pol != nil {
			hCtx, hCancel := context.WithTimeout(ctx, 5*time.Second)
			c.harvestROSDNSCache(hCtx, conn, mgr)
			hCancel()
			if conn.syncDomains && (!isPeriodic || time.Since(lastStaticDNS) >= rosPeriodicDriftEvery) {
				dnsErr = c.syncPolicyStaticDNSWithConn(ctx, conn, pol)
			}
		}
		c.recheckPendingBGP(ctx)
		if enabled && pol != nil {
			var leases map[netip.Addr]DynEntry
			if dynStore != nil {
				leases = dynStore.Snapshot()
			}
			c.syncBGPRouteComments(ctx, conn, pol, leases)
		}
		c.refreshBGPDesiredPrefixes()
		if enabled && dnsErr == nil {
			dnsErr = c.reconcilePendingRoutingMode(ctx, conn)
		}
		if disc != nil && pol != nil {
			disc.UpdateStats(pol, dynStore, nil, nil)
		}
		st := c.bgpSpeaker.Status()
		if dnsErr != nil {
			recordSyncError(dnsErr)
		} else {
			c.recordModeSuccess(conn, "bgp", 0, 0, 0, 0, 0, "bgp", isPeriodic)
		}
		c.mu.Lock()
		tg := c.tg
		if st.State == "established" {
			c.bgpDownStreak = 0
			c.mu.Unlock()
			if tg != nil {
				tg.ResolveIncident("ros:bgp", "BGP-сессия с RouterOS установлена",
					fmt.Sprintf("Peer: <code>%s</code> · маршрутов: %d", html.EscapeString(st.Peer), st.AnnouncedRoutes))
			}
		} else if isPeriodic && (st.LastError != "" || st.Peer != "") {
			c.bgpDownStreak++
			streak := c.bgpDownStreak
			c.mu.Unlock()
			if streak >= 3 && tg != nil {
				tg.OpenIncident("ros:bgp", TGKindWarn, "BGP-сессия с RouterOS не установлена",
					fmt.Sprintf("Peer: <code>%s</code> · Состояние: <code>%s</code>\n<code>%s</code>",
						html.EscapeString(st.Peer), html.EscapeString(st.State), html.EscapeString(truncateUTF8(st.LastError, 240))))
			}
		} else {
			c.bgpDownStreak = 0
			c.mu.Unlock()
		}
		return dnsErr
	}

	if !enabled {
		if urlErr != "" {
			c.recordFailure(urlErr, false, isPeriodic)
			return errors.New(urlErr)
		}
		return nil
	}

	now := time.Now()

	if mode == ROSModeAddressList {
		if conn.addrListSync == rosAddrListSyncPaused {
			return nil
		}
		if conn.addrListSync == rosAddrListSyncRSC {
			if now.Before(c.rscNext) {
				return nil
			}
			c.rscNext = now.Add(rosAddrListRSCInterval)
			c.mu.Lock()
			c.status.AddressListNext = c.rscNext.UTC().Format(time.RFC3339)
			c.mu.Unlock()
		} else {
			if now.Before(c.rscBlockedUntil) {
				return errors.New("RouterOS address-list waiting for reconciliation after an unconfirmed import")
			}
			if isPeriodic && lastErr == "" && lastFP == "address_list" && !lastFull.IsZero() && now.Sub(lastFull) < 55*time.Second {
				return nil
			}
		}
		c.mu.Lock()
		pol := c.policy
		disc := c.discoverer
		dynStore := c.dynStore
		discRev := disc.Revision()
		needWCRefresh := (isPeriodic || conn.addrListSync == rosAddrListSyncRSC) &&
			(c.seedPending || discRev != c.lastSeedDiscRev || now.Sub(c.lastWildcardRefreshAt) >= 15*time.Minute)
		if needWCRefresh {
			c.lastWildcardRefreshAt = now
		}
		c.mu.Unlock()
		if isPeriodic && pol != nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			c.renewExpiringDynamicRoutes(rCtx, mgr)
			rCancel()
		}
		if needWCRefresh && pol != nil {
			bCtx, bCancel := context.WithTimeout(ctx, 25*time.Second)
			c.syncBackfillAndSeedDomains(bCtx, mgr, false)
			bCancel()
		} else if pol != nil {
			hCtx, hCancel := context.WithTimeout(ctx, 3*time.Second)
			c.harvestROSDNSCache(hCtx, conn, mgr)
			hCancel()
		}
		var alRes addrListSyncResult
		var err error
		if conn.addrListSync == rosAddrListSyncRSC {
			alRes, err = c.syncAddressListRSC(ctx, conn, mgr)
		} else {
			alRes, err = c.syncPolicyAddressListWithConn(ctx, conn, mgr)
		}
		if err != nil {
			if h := extractROSHint(err); h != "" && !strings.Contains(err.Error(), h) {
				err = fmt.Errorf("%w — %s", err, h)
			}
			recordSyncError(err)
			return err
		}
		var dnsErr error
		if conn.syncDomains && pol != nil {
			dnsErr = c.syncPolicyStaticDNSWithConn(ctx, conn, pol)
		}
		if disc != nil && pol != nil {
			disc.UpdateStats(pol, dynStore, nil, nil)
		}
		c.mu.Lock()
		if dnsErr != nil {
			c.status.StaticSynced = alRes.staticSynced
			c.status.DynSynced = alRes.dynSynced
			c.status.DroppedByLimit = alRes.droppedByLimit
		}
		c.status.StaticManualCovered = alRes.staticManualCovered
		c.status.StaticExcluded = alRes.staticExcluded
		c.status.StaticDeduped = alRes.staticDeduped
		c.status.DisabledConflicts = alRes.disabledConflicts
		c.status.SkippedRules = append([]string(nil), alRes.skippedRules...)
		c.mu.Unlock()
		if dnsErr == nil {
			dnsErr = c.reconcilePendingRoutingMode(ctx, conn)
		}
		if dnsErr != nil {
			recordSyncError(dnsErr)
			return dnsErr
		}
		c.recordModeSuccess(conn, "address_list", 0, 0, alRes.staticSynced, alRes.dynSynced, alRes.droppedByLimit, alRes.transport, isPeriodic)
		return nil
	}

	// Legacy ROSModeManual (domains.txt + AllowedIPs)
	if err := c.reconcilePendingRoutingMode(ctx, conn); err != nil {
		recordSyncError(err)
		return err
	}
	var byIface map[string][]string
	var readRoutesErr error
	if syncRoutes {
		if mgr == nil {
			readRoutesErr = errors.New("tunnel manager unavailable")
		} else {
			byIface, readRoutesErr = mgr.AllNonDefaultAllowedIPs()
		}
	}
	var domains []string
	var readDomErr error
	if syncDomains {
		domains, readDomErr = c.ReadDomains()
	}

	fp := buildROSFingerprint(conn, syncRoutes, syncDomains, byIface, domains)
	if isPeriodic && lastErr == "" && readRoutesErr == nil && readDomErr == nil && fp == lastFP && !lastFull.IsZero() && now.Sub(lastFull) < rosPeriodicDriftEvery {
		return nil
	}

	var routesCount, domainsCount int
	var errs []string
	var hint string
	fatal := false

	if readRoutesErr != nil {
		errs = append(errs, "read source AllowedIPs: "+readRoutesErr.Error())
	} else if syncRoutes {
		n, err := c.syncAllowedRoutesWithConn(ctx, conn, byIface)
		routesCount = n
		if err != nil {
			errs = append(errs, err.Error())
			if h := extractROSHint(err); h != "" {
				hint = h
			}
			if isFatalROSError(err) {
				fatal = true
			}
		}
	}

	if syncDomains && !fatal {
		if readDomErr != nil {
			errs = append(errs, readDomErr.Error())
		} else {
			n, err := c.syncDNSDomainsWithConn(ctx, conn, domains)
			domainsCount = n
			if err != nil {
				errs = append(errs, err.Error())
				if h := extractROSHint(err); h != "" && hint == "" {
					hint = h
				}
			}
		}
	}

	if len(errs) > 0 {
		errText := strings.Join(errs, "; ")
		if hint != "" && !strings.Contains(errText, hint) {
			errText += " — " + hint
		}
		err := errors.New(errText)
		recordSyncError(err)
		return err
	}

	c.recordModeSuccess(conn, fp, routesCount, domainsCount, 0, 0, 0, "rest", isPeriodic)
	return nil
}

func (c *ROSClient) setContainerIPSyncError(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	c.mu.Lock()
	changed := c.status.IPSyncError != msg
	c.status.IPSyncError = msg
	c.mu.Unlock()
	if changed && c.logger != nil && msg != "" {
		c.logger.Logf("ROS container IP reconciliation error: %s", msg)
	}
}

func (c *ROSClient) recordFailure(errText string, applyBackoff, isPeriodic bool) {
	now := time.Now()
	shouldLog := false

	var failCount int
	var tg *TGNotifier
	var modeStr string
	c.mu.Lock()
	c.status.LastSync = now.UTC().Format(time.RFC3339)
	c.status.LastError = errText
	if applyBackoff {
		c.consecutiveFailures++
		c.nextRetryAt = now.Add(rosBackoffDuration(c.consecutiveFailures))
	}
	failCount = c.consecutiveFailures
	tg = c.tg
	modeStr = c.rosMode
	c.refreshStatusLocked()
	if !isPeriodic || errText != c.lastLoggedErr || now.Sub(c.lastLoggedErrAt) >= rosErrorLogRepeat {
		c.lastLoggedErr = errText
		c.lastLoggedErrAt = now
		shouldLog = true
	}
	c.mu.Unlock()

	if applyBackoff && failCount >= 3 && tg != nil {
		tg.OpenIncident("ros:sync", TGKindWarn, "Синхронизация MikroTik RouterOS не завершена",
			fmt.Sprintf("Режим: <code>%s</code> · Ошибок подряд: %d\n<code>%s</code>",
				html.EscapeString(modeStr), failCount, html.EscapeString(truncateUTF8(errText, 240))))
	}
	if shouldLog && c.logger != nil {
		c.logger.Logf("ROS sync error: %s", errText)
	}
}

func (c *ROSClient) recordModeSuccess(conn rosConnConfig, fp string, routesCount, domainsCount, staticSynced, dynSynced, dropped int, transport string, isPeriodic bool) {
	now := time.Now()
	c.mu.Lock()
	tg := c.tg
	prevRoutes := c.status.Routes
	prevDomains := c.status.Domains
	prevStatic := c.status.StaticSynced
	prevDyn := c.status.DynSynced
	hadErr := c.status.LastError != "" || !c.hadSuccess

	c.status.LastSync = now.UTC().Format(time.RFC3339)
	c.status.LastError = ""
	c.status.Routes = routesCount
	c.status.Domains = domainsCount
	if conn.mode != ROSModeBGP {
		c.status.StaticSynced = staticSynced
		c.status.DynSynced = dynSynced
		c.status.DroppedByLimit = dropped
		if conn.mode != ROSModeAddressList {
			c.status.StaticManualCovered = 0
			c.status.StaticExcluded = 0
			c.status.StaticDeduped = 0
			c.status.DisabledConflicts = 0
			c.status.SkippedRules = nil
		}
	}
	if transport != "" {
		c.status.Transport = transport
	}
	c.status.GatewayIP = conn.gatewayIP
	c.status.RouteTable = conn.routeTable
	c.consecutiveFailures = 0
	c.nextRetryAt = time.Time{}
	c.lastLoggedErr = ""
	c.lastFingerprint = fp
	c.lastFullSyncAt = now
	c.hadSuccess = true
	c.refreshStatusLocked()
	manualCovered := c.status.StaticManualCovered
	skipped := len(c.status.SkippedRules)
	bgpStatic, bgpDynamic := c.status.StaticSynced, c.status.DynSynced
	c.mu.Unlock()

	if tg != nil {
		tg.ResolveIncident("ros:sync", "Связь с MikroTik RouterOS восстановлена", "Режим: <code>"+html.EscapeString(conn.mode)+"</code>")
		if conn.mode != ROSModeBGP {
			tg.ResolveIncident("ros:bgp", "Режим BGP отключён", "")
		}
	}

	if c.logger == nil {
		return
	}
	switch conn.mode {
	case ROSModeAddressList:
		if !isPeriodic || hadErr || staticSynced != prevStatic || dynSynced != prevDyn {
			c.logger.Logf("ROS address-list sync OK (list=%s, static=%d, dyn=%d, manual=%d, skipped=%d, via=%s, gw=%s)",
				conn.addrList, staticSynced, dynSynced, manualCovered, skipped, transport, conn.gatewayIP)
		}
	case ROSModeBGP:
		if !isPeriodic || hadErr {
			c.logger.Logf("ROS BGP routes updated (desired_static=%d, dyn=%d, next_hop=%s)",
				bgpStatic, bgpDynamic, conn.gatewayIP)
		}
	case ROSModeGateway:
		if !isPeriodic {
			c.logger.Logf("ROS gateway mode active (gw=%s)", conn.gatewayIP)
		}
	default:
		if !isPeriodic || hadErr || routesCount != prevRoutes || domainsCount != prevDomains {
			c.logger.Logf("ROS sync OK (routes=%d, domains=%d, gw=%s)", routesCount, domainsCount, conn.gatewayIP)
		}
	}
}

func rosBackoffDuration(failures int) time.Duration {
	if failures <= 1 {
		return time.Minute
	}
	shift := min(failures-1, 4)
	d := time.Minute << shift
	if d > 15*time.Minute {
		return 15 * time.Minute
	}
	return d
}

// TestConnection probes /system/resource, /system/identity (REST) and optionally Binary API (:8728/:8729).
func (c *ROSClient) TestConnection(override *AppSettings) ROSTestResult {
	conn := c.connSnapshot()
	if override != nil {
		baseURL := normalizeROSBaseURL(override.ROSURL)
		urlErr := validateROSBaseURL(baseURL)
		user := strings.TrimSpace(override.ROSUser)
		pass := override.ROSPass
		if pass == "" {
			if conn.pass != "" && (baseURL != conn.baseURL || user != conn.user) {
				return ROSTestResult{
					OK:    false,
					Error: "for security, re-enter ros_pass when changing ros_url or ros_user",
				}
			}
			pass = conn.pass
		}
		gw := normalizeROSContainerIP(override.ROSContainerIP)
		if liveIP := c.liveContainerIPv4(); liveIP != "" {
			gw = liveIP
		} else if gw == "" {
			gw = defaultROSContainerIP
		}
		ovCopy := *override
		ovCopy.ROSURL = baseURL
		ovCopy.ROSUser = user
		ovCopy.ROSPass = pass
		binCfg, _ := rosBinEndpointFromSettings(ovCopy)
		conn = rosConnConfig{
			baseURL:    baseURL,
			urlErr:     urlErr,
			user:       ovCopy.ROSUser,
			pass:       pass,
			insecure:   override.ROSTLSSkipVerify,
			gatewayIP:  gw,
			routeTable: strings.TrimSpace(override.ROSRouteTable),
			client:     newROSHTTPClient(override.ROSTLSSkipVerify),
			useBinAPI:  override.ROSUseBinaryAPI,
			binCfg:     binCfg,
		}
		defer conn.client.CloseIdleConnections()
	}

	res := ROSTestResult{
		URL:        conn.baseURL,
		GatewayIP:  conn.gatewayIP,
		BinAPIAddr: conn.binCfg.Addr,
	}

	if conn.useBinAPI && conn.binCfg.Addr != "" && conn.urlErr == "" && conn.user != "" {
		probe := NewROSBinClient()
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		rows, bErr := probe.Exec(ctx, conn.binCfg, "/system/identity/print")
		cancel()
		probe.Close()
		if bErr == nil {
			res.BinAPIOK = true
			if len(rows) > 0 && res.Identity == "" {
				res.Identity = rows[0]["name"]
			}
		} else {
			res.BinAPIError = bErr.Error()
		}
	}

	raw, status, err := c.doWithConn(conn, http.MethodGet, "/system/resource", nil)
	if err != nil {
		res.HTTPStatus = status
		res.Error = err.Error()
		res.Hint = extractROSHint(err)
		if res.Hint == "" {
			res.Hint = rosNetworkHint(conn.baseURL, err)
		}
		return res
	}

	var resource map[string]any
	if json.Unmarshal(raw, &resource) == nil {
		res.Board = strField(resource, "board-name")
		res.Version = strField(resource, "version")
	}

	if idRaw, _, idErr := c.doWithConn(conn, http.MethodGet, "/system/identity", nil); idErr == nil {
		var ident map[string]any
		if json.Unmarshal(idRaw, &ident) == nil {
			res.Identity = strField(ident, "name")
		}
	}

	res.OK = true

	// Cache detected router metadata if testing the active configuration.
	c.mu.Lock()
	if override == nil || (conn.baseURL == c.baseURL && conn.user == c.user) {
		c.status.RouterName = res.Identity
		c.status.RouterOSVer = res.Version
	}
	c.mu.Unlock()

	return res
}

// CleanupManaged deletes all routes, DNS records, and managed address-list entries created by awg-ctl on RouterOS.
func (c *ROSClient) CleanupManaged() (routesDeleted, dnsDeleted int, err error) {
	return c.CleanupManagedContext(context.Background())
}

func (c *ROSClient) CleanupManagedContext(parent context.Context) (routesDeleted, dnsDeleted int, err error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	if err := c.syncMu.LockContext(ctx); err != nil {
		return 0, 0, err
	}
	defer c.syncMu.Unlock()

	conn := c.connSnapshot()
	if !c.Status().Enabled {
		return 0, 0, errors.New("ROS_URL и ROS_USER не настроены")
	}

	var routesByPath = make(map[string][]map[string]any)
	for _, path := range []string{"/ip/route", "/ipv6/route"} {
		routes, err := c.listResourcesWithContext(ctx, conn, path, []string{".id", "comment"}, nil)
		if err != nil {
			if path == "/ipv6/route" && isMissingROSMenu(err) {
				continue
			}
			return 0, 0, fmt.Errorf("cleanup read %s: %w", path, err)
		}
		routesByPath[path] = routes
	}

	dnsList, err := c.listResourcesWithContext(ctx, conn, "/ip/dns/static", []string{".id", "comment"}, []string{"comment=awg-ctl"})
	if err != nil {
		return routesDeleted, dnsDeleted, err
	}
	var addresses []addrListRow
	if conn.mode == ROSModeAddressList && conn.addrList != "" {
		var transport string
		addresses, transport, err = c.listAddressList(ctx, conn, c.binSync, conn.addrList)
		if err != nil {
			return 0, 0, fmt.Errorf("cleanup read address-list: %w", err)
		}
		if transport == "rest" {
			conn.useBinAPI = false
		}
	}
	for _, path := range keysSorted(routesByPath) {
		for _, r := range routesByPath[path] {
			if !strings.HasPrefix(strField(r, "comment"), "awg-ctl:") {
				continue
			}
			if id := strField(r, ".id"); id != "" {
				if _, _, err := c.doWithConnContext(ctx, conn, http.MethodDelete, path+"/"+id, nil); err != nil {
					return routesDeleted, dnsDeleted, err
				}
				routesDeleted++
			}
		}
	}
	for _, r := range dnsList {
		if strField(r, "comment") != "awg-ctl" {
			continue
		}
		if id := strField(r, ".id"); id != "" {
			if _, _, delErr := c.doWithConnContext(ctx, conn, http.MethodDelete, "/ip/dns/static/"+id, nil); delErr != nil {
				return routesDeleted, dnsDeleted, delErr
			}
			dnsDeleted++
		}
	}

	addrDeleted := 0
	for _, row := range addresses {
		if isManagedROSComment(row.Comment) && row.ID != "" {
			if err := c.removeAddressListEntry(ctx, conn, c.binSync, row.ID); err != nil {
				return routesDeleted, dnsDeleted, fmt.Errorf("cleanup remove address-list row %s: %w", row.ID, err)
			}
			addrDeleted++
		}
	}

	if c.dynStore != nil {
		c.dynStore.Clear()
	}
	if conn.mode == ROSModeBGP {
		c.refreshBGPDesiredPrefixes()
	}

	c.mu.Lock()
	c.status.Routes = 0
	c.status.Domains = 0
	c.status.StaticSynced = 0
	c.status.DynSynced = 0
	c.status.LastError = ""
	c.lastFingerprint = ""
	c.mu.Unlock()

	if c.logger != nil {
		c.logger.Logf("ROS cleanup OK (routes_deleted=%d, dns_deleted=%d, addr_list_deleted=%d)", routesDeleted, dnsDeleted, addrDeleted)
	}
	return routesDeleted, dnsDeleted, nil
}

func (c *ROSClient) syncAllowedRoutes(byIface map[string][]string) (int, error) {
	return c.syncAllowedRoutesWithConn(context.Background(), c.connSnapshot(), byIface)
}

func (c *ROSClient) syncAllowedRoutesWithConn(ctx context.Context, conn rosConnConfig, byIface map[string][]string) (int, error) {
	v4 := make(map[string]string)
	v6 := make(map[string]string)
	for _, iface := range keysSorted(byIface) {
		for _, cidr := range byIface[iface] {
			pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
			if err != nil || pfx.Bits() == 0 {
				continue
			}
			desired := v4
			if pfx.Addr().Is6() {
				desired = v6
			}
			key := pfx.Masked().String()
			if _, exists := desired[key]; !exists {
				desired[key] = "awg-ctl:" + iface
			}
		}
	}

	fields := []string{".id", "dst-address", "gateway", "comment", "routing-table", "disabled"}
	const v4Path = "/ip/route"
	const v6Path = "/ipv6/route"
	var ipv6Path *rosIPv6Path
	var err error
	var existingV6 []map[string]any
	if len(v6) > 0 {
		ipv6Path, err = c.resolveROSIPv6Path(ctx, conn)
		if err != nil {
			return 0, fmt.Errorf("verify manual IPv6 AllowedIPs route: %w", err)
		}
		if ipv6Path == nil {
			return 0, errors.New("manual IPv6 AllowedIPs require a verified RouterOS IPv6 next hop")
		}
	}
	c.mu.Lock()
	checkManagedModes := c.verifyManagedMode
	c.mu.Unlock()
	if ipv6Path != nil || checkManagedModes {
		existingV6, err = c.listResourcesWithContext(ctx, conn, v6Path, fields, nil)
		if err != nil && (ipv6Path != nil || !isMissingROSMenu(err)) {
			return 0, fmt.Errorf("read manual IPv6 routes: %w", err)
		}
	}
	existingV4, err := c.listResourcesWithContext(ctx, conn, v4Path, fields, nil)
	if err != nil {
		return 0, fmt.Errorf("read manual IPv4 routes: %w", err)
	}
	v6Gateway := ""
	if ipv6Path != nil {
		v6Gateway = ipv6Path.container.Addr().String()
		if err := c.ensureROSIPv6Path(ctx, conn, *ipv6Path); err != nil {
			return 0, fmt.Errorf("prepare manual IPv6 gateway: %w", err)
		}
	}
	n, err := c.reconcileAllowedRouteFamily(ctx, conn, v4Path, conn.gatewayIP, existingV4, v4)
	if err != nil || (len(v6) == 0 && len(existingV6) == 0) {
		return n, err
	}
	n6, err := c.reconcileAllowedRouteFamily(ctx, conn, v6Path, v6Gateway, existingV6, v6)
	return n + n6, err
}

func (c *ROSClient) reconcileAllowedRouteFamily(ctx context.Context, conn rosConnConfig, path, gateway string, existing []map[string]any, desired map[string]string) (int, error) {
	kept := make(map[string]bool, len(desired))
	var obsolete []string
	for _, r := range existing {
		comment := strField(r, "comment")
		if !strings.HasPrefix(comment, "awg-ctl:") {
			continue
		}
		id := strField(r, ".id")
		dst := normalizeRouterCIDR(strField(r, "dst-address"))
		if id == "" {
			return len(kept), fmt.Errorf("managed %s route %s has no RouterOS ID", path, dst)
		}
		wantComment, wanted := desired[dst]
		if !wanted || kept[dst] {
			obsolete = append(obsolete, id)
			continue
		}
		if wantComment != comment || stripIfaceScope(strField(r, "gateway")) != gateway ||
			!routeTableMatches(strField(r, "routing-table"), conn.routeTable) || isTruthyROS(r["disabled"]) {
			patch := map[string]any{"gateway": gateway, "comment": wantComment, "disabled": "false"}
			if conn.routeTable != "" {
				patch["routing-table"] = conn.routeTable
			}
			if _, _, err := c.doWithConnContext(ctx, conn, http.MethodPatch, path+"/"+id, patch); err != nil {
				return len(kept), fmt.Errorf("update AllowedIPs route %s: %w", dst, err)
			}
		}
		kept[dst] = true
	}

	for _, dst := range keysSorted(desired) {
		if kept[dst] {
			continue
		}
		payload := map[string]any{"dst-address": dst, "gateway": gateway, "comment": desired[dst]}
		if conn.routeTable != "" {
			payload["routing-table"] = conn.routeTable
		}
		if _, _, err := c.doWithConnContext(ctx, conn, http.MethodPut, path, payload); err != nil {
			return len(kept), err
		}
		kept[dst] = true
	}
	for _, id := range obsolete {
		if _, _, err := c.doWithConnContext(ctx, conn, http.MethodDelete, path+"/"+id, nil); err != nil {
			return len(kept), err
		}
	}
	return len(kept), nil
}

func (c *ROSClient) syncDNSDomains(domains []string) (int, error) {
	return c.syncDNSDomainsWithConn(context.Background(), c.connSnapshot(), domains)
}

func (c *ROSClient) syncDNSDomainsWithConn(ctx context.Context, conn rosConnConfig, domains []string) (int, error) {
	cleanDomains := normalizeDomainLines(strings.Join(domains, "\n"))
	existing, err := c.listResourcesWithContext(
		ctx,
		conn,
		"/ip/dns/static",
		[]string{".id", "name", "type", "forward-to", "address-list", "match-subdomain", "comment", "disabled"},
		[]string{"comment=awg-ctl"},
	)
	if err != nil {
		return 0, err
	}

	desired := make(map[string]bool, len(cleanDomains))
	for _, d := range cleanDomains {
		desired[d] = true
	}

	c.mu.Lock()
	skipAddrList := conn.addrList == "" || c.noAddrListURL == conn.baseURL
	c.mu.Unlock()

	kept := map[string]bool{}
	for _, r := range existing {
		if strField(r, "comment") != "awg-ctl" {
			continue
		}
		id := strField(r, ".id")
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strField(r, "name"))), ".")
		typ := strings.ToUpper(strings.TrimSpace(strField(r, "type")))
		fwd := strField(r, "forward-to")
		al := strField(r, "address-list")
		sub := isTruthyROS(r["match-subdomain"])
		disabled := isTruthyROS(r["disabled"])

		if desired[name] && !kept[name] {
			addrListOK := skipAddrList || al == conn.addrList
			if typ == "FWD" && fwd == conn.gatewayIP && sub && !disabled && addrListOK {
				kept[name] = true
				continue
			}
			if id != "" {
				patch := map[string]any{
					"type":            "FWD",
					"forward-to":      conn.gatewayIP,
					"match-subdomain": "true",
					"disabled":        "false",
				}
				if !skipAddrList {
					patch["address-list"] = conn.addrList
				}
				_, _, pErr := c.doWithConnContext(ctx, conn, http.MethodPatch, "/ip/dns/static/"+id, patch)
				if !skipAddrList && isROSAddrListUnsupportedErr(pErr) {
					delete(patch, "address-list")
					if _, _, pErr2 := c.doWithConnContext(ctx, conn, http.MethodPatch, "/ip/dns/static/"+id, patch); pErr2 == nil {
						c.markNoAddrList(conn.baseURL)
						skipAddrList = true
						pErr = nil
					} else {
						pErr = pErr2
					}
				}
				if pErr == nil {
					kept[name] = true
					continue
				}
				return len(kept), fmt.Errorf("update legacy FWD rule %s: %w", name, pErr)
			}
			return len(kept), fmt.Errorf("managed legacy FWD rule %s has no RouterOS ID", name)
		}
		if id != "" {
			if _, _, delErr := c.doWithConnContext(ctx, conn, http.MethodDelete, "/ip/dns/static/"+id, nil); delErr != nil {
				return len(kept), delErr
			}
		}
	}

	for _, name := range cleanDomains {
		if kept[name] {
			continue
		}
		payload := map[string]any{
			"name":            name,
			"type":            "FWD",
			"forward-to":      conn.gatewayIP,
			"match-subdomain": "true",
			"comment":         "awg-ctl",
		}
		if !skipAddrList {
			payload["address-list"] = conn.addrList
		}
		_, _, err := c.doWithConnContext(ctx, conn, http.MethodPut, "/ip/dns/static", payload)
		if !skipAddrList && isROSAddrListUnsupportedErr(err) {
			// Fallback for RouterOS < 7.15 without address-list on FWD
			delete(payload, "address-list")
			if _, _, err2 := c.doWithConnContext(ctx, conn, http.MethodPut, "/ip/dns/static", payload); err2 != nil {
				return len(kept), err2
			}
			c.markNoAddrList(conn.baseURL)
			skipAddrList = true
		} else if err != nil {
			return len(kept), err
		}
		kept[name] = true
	}
	return len(cleanDomains), nil
}

func (c *ROSClient) SetDiscoverer(d *DomainDiscoverer) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.discoverer = d
	c.mu.Unlock()
}

// ReloadDynStore reloads ros-dynamic.json from disk into memory (e.g. after full backup restore).
func (c *ROSClient) ReloadDynStore() {
	if c == nil {
		return
	}
	c.mu.Lock()
	ds := c.dynStore
	c.mu.Unlock()
	if ds != nil {
		ds.Reload()
		c.restoreAddressListPolicy()
	}
}

// FlushDynStore writes any pending dynamic DNS entries to disk cleanly before backup export.
func (c *ROSClient) FlushDynStore() {
	if c == nil {
		return
	}
	c.mu.Lock()
	ds := c.dynStore
	c.mu.Unlock()
	if ds != nil {
		ds.Flush()
	}
}

// syncPolicyStaticDNSWithConn records successful FWD reconciliation independently from other RouterOS stages.
func (c *ROSClient) syncPolicyStaticDNSWithConn(parent context.Context, conn rosConnConfig, pol *PolicyEngine) error {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	synced, err := c.reconcilePolicyStaticDNS(ctx, conn, pol.RouterOSStaticDNSSpecs())
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.StaticDNSSynced = synced
	if err != nil {
		err = fmt.Errorf("RouterOS DNS FWD: %w", err)
		c.status.StaticDNSError = err.Error()
		return err
	}
	c.lastStaticDNSSyncAt = time.Now()
	c.status.StaticDNSLastSync = c.lastStaticDNSSyncAt.UTC().Format(time.RFC3339)
	c.status.StaticDNSError = ""
	return nil
}

func (c *ROSClient) reconcilePolicyStaticDNS(ctx context.Context, conn rosConnConfig, specs []ROSStaticDNSSpec) (int, error) {
	const path = "/ip/dns/static"
	existing, err := c.rosPrint(ctx, conn, path,
		[]string{".id", "name", "regexp", "type", "forward-to", "address-list", "match-subdomain", "comment", "disabled"},
		"comment=awg-ctl",
	)
	if err != nil {
		return 0, fmt.Errorf("read managed records: %w", err)
	}

	c.mu.Lock()
	// With the AWG resolver attached, it owns the lifetime of its DNS IPs.
	// A native FWD address-list entry would instead occupy the key for its DNS TTL.
	skipAddrList := c.dns != nil || conn.addrList == "" || conn.mode != ROSModeAddressList || c.noAddrListURL == conn.baseURL
	c.mu.Unlock()

	type rowKey struct{ name, regexp string }
	desired := make(map[rowKey]ROSStaticDNSSpec, len(specs))
	for _, sp := range specs {
		desired[rowKey{name: sp.Name, regexp: sp.Regexp}] = sp
	}

	writeRecord := func(id string, fields map[string]string) error {
		write := func() error {
			if id == "" {
				return c.rosAdd(ctx, conn, path, fields)
			}
			return c.rosSet(ctx, conn, path, id, fields)
		}
		err := write()
		if fields["address-list"] != "" && isROSAddrListUnsupportedErr(err) {
			delete(fields, "address-list")
			if err = write(); err == nil {
				c.markNoAddrList(conn.baseURL)
				skipAddrList = true
			}
		}
		return err
	}

	synced := 0
	seen := make(map[rowKey]bool, len(specs))
	var obsoleteIDs []string
	for _, r := range existing {
		if strField(r, "comment") != "awg-ctl" {
			continue
		}
		id := strField(r, ".id")
		key := rowKey{name: normalizeDomain(strField(r, "name")), regexp: strings.TrimSpace(strField(r, "regexp"))}
		if key.regexp != "" {
			key.name = ""
		}
		sp, wanted := desired[key]
		if id == "" {
			return synced, errors.New("managed FWD row has no RouterOS ID")
		}
		if !wanted || seen[key] {
			obsoleteIDs = append(obsoleteIDs, id)
			continue
		}
		seen[key] = true

		wantList := ""
		if !skipAddrList && sp.AllowAddrList {
			wantList = conn.addrList
		}
		fields := policyFWDFields(sp, conn, wantList)
		haveList := strings.TrimSpace(strField(r, "address-list"))
		if wantList == "" && haveList != "" {
			fields["address-list"] = ""
		}
		subMatches := sp.Name == "" || isTruthyROS(r["match-subdomain"]) == sp.MatchSubdomain
		if !strings.EqualFold(strField(r, "type"), "FWD") || strField(r, "forward-to") != conn.gatewayIP ||
			!subMatches || isTruthyROS(r["disabled"]) || haveList != wantList {
			if err := writeRecord(id, fields); err != nil {
				return synced, fmt.Errorf("update managed record %s: %w", id, err)
			}
		}
		synced++
	}

	for _, sp := range specs {
		key := rowKey{name: sp.Name, regexp: sp.Regexp}
		if seen[key] || (key.name == "" && key.regexp == "") {
			continue
		}
		wantList := ""
		if !skipAddrList && sp.AllowAddrList {
			wantList = conn.addrList
		}
		fields := policyFWDFields(sp, conn, wantList)
		fields["comment"] = "awg-ctl"
		if key.name != "" {
			fields["name"] = key.name
		} else {
			fields["regexp"] = key.regexp
		}
		if err := writeRecord("", fields); err != nil {
			return synced, fmt.Errorf("add managed record for %s: %w", sp.Rule, err)
		}
		seen[key] = true
		synced++
	}

	for _, id := range obsoleteIDs {
		if err := c.rosRemove(ctx, conn, path, id); err != nil {
			return synced, fmt.Errorf("remove obsolete managed record %s: %w", id, err)
		}
	}
	return synced, nil
}

func policyFWDFields(spec ROSStaticDNSSpec, conn rosConnConfig, addressList string) map[string]string {
	fields := map[string]string{"type": "FWD", "forward-to": conn.gatewayIP, "disabled": "false"}
	if spec.Name != "" {
		fields["match-subdomain"] = strconv.FormatBool(spec.MatchSubdomain)
	}
	if addressList != "" {
		fields["address-list"] = addressList
	}
	return fields
}

func isROSAddrListUnsupportedErr(err error) bool {
	var he *rosHTTPError
	var trap *rosBinTrapError
	var message string
	switch {
	case errors.As(err, &he) && he.StatusCode == http.StatusBadRequest:
		message = he.Summary
	case errors.As(err, &trap):
		message = trap.Message
	default:
		return false
	}
	message = strings.ToLower(message)
	return strings.Contains(message, "address-list") &&
		(strings.Contains(message, "unknown") || strings.Contains(message, "not supported") || strings.Contains(message, "unexpected"))
}

func (c *ROSClient) markNoAddrList(baseURL string) {
	c.mu.Lock()
	c.noAddrListURL = baseURL
	c.mu.Unlock()
}

// normalizeROSBaseURL canonicalizes ROS_URL, defaults missing scheme to https://, and strips trailing /rest.
func normalizeROSBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.TrimRight(s, "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	cleanPath := strings.TrimRight(u.Path, "/")
	if strings.EqualFold(cleanPath, "/rest") {
		cleanPath = ""
	} else if len(cleanPath) > len("/rest") && strings.EqualFold(cleanPath[len(cleanPath)-len("/rest"):], "/rest") {
		cleanPath = cleanPath[:len(cleanPath)-len("/rest")]
	}
	u.Path = cleanPath
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

func validateROSBaseURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Sprintf("неверный ROS_URL %q: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Sprintf("неподдерживаемая схема ROS_URL %q (допустимо http:// или https://)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Sprintf("в ROS_URL %q не указан хост", raw)
	}
	return ""
}

// normalizeROSContainerIP strips CIDR masks and treats "auto" as empty (auto-detect).
func normalizeROSContainerIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "auto") {
		return ""
	}
	if ip, _, err := net.ParseCIDR(s); err == nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return s
}

func detectInterfaceIPv4(ifaceName string) string {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return ""
	}
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	return uniqueInterfaceIPv4(addrs)
}

// Refuse to guess when an interface has more than one usable IPv4 address.
func uniqueInterfaceIPv4(addrs []net.Addr) string {
	var selected netip.Addr
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP.To4())
		if !ok || !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
			continue
		}
		if selected.IsValid() && selected != ip {
			return ""
		}
		selected = ip
	}
	if !selected.IsValid() {
		return ""
	}
	return selected.String()
}

func detectInterfaceIPv6(ifaceName string) string {
	ifaceName = strings.TrimSpace(ifaceName)
	if ifaceName == "" {
		return ""
	}
	ifc, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
			if ipn.IP.To4() == nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return ipn.IP.String()
			}
		}
	}
	return ""
}

// deriveDualStackULA derives deterministic RFC 4193 ULA IPv6 addresses from an IPv4 address.
// Example: 172.19.0.99 -> container: fd00:172:19::99, router: fd00:172:19::1, subnet: fd00:172:19::/64
func deriveDualStackULA(v4 string) (containerULA, routerULA, ulaSubnet string) {
	v4 = normalizeROSContainerIP(v4)
	ip := net.ParseIP(v4)
	if ip == nil {
		return "", "", ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", "", ""
	}
	containerULA = fmt.Sprintf("fd00:%d:%d:%d::%d", ip4[0], ip4[1], ip4[2], ip4[3])
	routerULA = fmt.Sprintf("fd00:%d:%d:%d::1", ip4[0], ip4[1], ip4[2])
	ulaSubnet = fmt.Sprintf("fd00:%d:%d:%d::/64", ip4[0], ip4[1], ip4[2])
	return containerULA, routerULA, ulaSubnet
}

func formatROSError(baseURL, method, path string, statusCode int, data []byte) error {
	summary := extractROSErrorBody(data)
	if summary == "" {
		summary = http.StatusText(statusCode)
	}
	return &rosHTTPError{
		Method:     method,
		Path:       path,
		StatusCode: statusCode,
		Summary:    summary,
		Hint:       rosHTTPStatusHint(baseURL, statusCode),
	}
}

func extractROSErrorBody(data []byte) string {
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "{") {
		var obj map[string]any
		if json.Unmarshal(data, &obj) == nil {
			msg := strings.TrimSpace(strField(obj, "message"))
			detail := strings.TrimSpace(strField(obj, "detail"))
			errStr := strings.TrimSpace(strField(obj, "error"))
			var parts []string
			for _, p := range []string{msg, detail, errStr} {
				if p != "" {
					parts = append(parts, p)
				}
			}
			if len(parts) > 0 {
				return collapseAndTruncate(strings.Join(parts, ": "), rosMaxErrorBodyRunes)
			}
		}
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype") || strings.Contains(lower, "<title") {
		if m := htmlH1Re.FindStringSubmatch(raw); len(m) == 2 {
			if t := collapseAndTruncate(htmlTagRe.ReplaceAllString(m[1], " "), rosMaxErrorBodyRunes); t != "" {
				return t
			}
		}
		if m := htmlTitleRe.FindStringSubmatch(raw); len(m) == 2 {
			if t := collapseAndTruncate(htmlTagRe.ReplaceAllString(m[1], " "), rosMaxErrorBodyRunes); t != "" {
				return t
			}
		}
		return collapseAndTruncate(htmlTagRe.ReplaceAllString(raw, " "), rosMaxErrorBodyRunes)
	}
	return collapseAndTruncate(raw, rosMaxErrorBodyRunes)
}

func collapseAndTruncate(s string, maxRunes int) string {
	clean := strings.Join(strings.Fields(s), " ")
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	return string(runes[:maxRunes]) + "…"
}

func rosHTTPStatusHint(baseURL string, statusCode int) string {
	switch statusCode {
	case http.StatusForbidden:
		if strings.HasPrefix(strings.ToLower(baseURL), "http://") {
			return "На RouterOS 7.21+ может быть выключен /ip/service/webserver rest-plain=yes (перейдите на https://...), либо IP контейнера не входит в address= сервиса/пользователя, либо у группы нет политики rest-api"
		}
		return "Проверьте /ip/service www-ssl (disabled=no, address= подсеть контейнера), /ip/service/webserver rest-secure=yes и политику rest-api в /user/group"
	case http.StatusUnauthorized:
		return "Проверьте логин ROS_USER, пароль ROS_PASS и разрешённый address= в /user"
	case http.StatusNotFound:
		return "Проверьте ROS_URL (без /rest) и версию RouterOS (REST API требует v7+)"
	default:
		return ""
	}
}

func rosNetworkHint(baseURL string, err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return "Таймаут подключения: проверьте адрес шлюза в ROS_URL и правило /ip/firewall/filter input (пакеты из подсети контейнера не должны попадать под drop !LAN)"
	case strings.Contains(msg, "connection refused"):
		return "Соединение отклонено: включите нужный сервис (/ip/service www-ssl для https или www для http)"
	case strings.Contains(msg, "x509") || strings.Contains(msg, "tls"):
		return "Ошибка TLS-сертификата: включите галку «Пропускать проверку TLS»"
	case strings.HasPrefix(strings.ToLower(baseURL), "http://"):
		return "Проверьте доступность порта 80 и rest-plain=yes"
	default:
		return ""
	}
}

func extractROSHint(err error) string {
	var he *rosHTTPError
	if errors.As(err, &he) {
		return he.Hint
	}
	return ""
}

func isFatalROSError(err error) bool {
	if err == nil {
		return false
	}
	var he *rosHTTPError
	if errors.As(err, &he) {
		return he.StatusCode == http.StatusUnauthorized ||
			he.StatusCode == http.StatusForbidden ||
			he.StatusCode == http.StatusNotFound ||
			he.StatusCode >= http.StatusInternalServerError
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

func buildROSFingerprint(conn rosConnConfig, syncRoutes, syncDomains bool, byIface map[string][]string, domains []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%v|%v\n",
		conn.baseURL, conn.user, conn.gatewayIP, conn.routeTable, conn.forwardDNS, conn.addrList, syncRoutes, syncDomains)
	ifaces := make([]string, 0, len(byIface))
	for k := range byIface {
		ifaces = append(ifaces, k)
	}
	sort.Strings(ifaces)
	for _, ifc := range ifaces {
		cidrs := append([]string(nil), byIface[ifc]...)
		sort.Strings(cidrs)
		fmt.Fprintf(h, "R:%s=%s\n", ifc, strings.Join(cidrs, ","))
	}
	for _, d := range domains {
		fmt.Fprintf(h, "D:%s\n", d)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeRouterCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Masked().String()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	return s
}

func stripIfaceScope(gw string) string {
	s := strings.TrimSpace(gw)
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	return s
}

func routeTableMatches(actual, want string) bool {
	a := strings.TrimSpace(actual)
	w := strings.TrimSpace(want)
	if w == "" || w == "main" {
		return a == "" || a == "main"
	}
	return a == w
}

func isTruthyROS(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "true" || s == "yes"
	default:
		return false
	}
}

func isROSBlackholeRoute(row map[string]any) bool {
	value, exists := row["blackhole"]
	// RouterOS serializes a present CLI flag without a value as an empty string.
	if flag, ok := value.(string); exists && ok && flag == "" {
		return true
	}
	return isTruthyROS(value)
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
