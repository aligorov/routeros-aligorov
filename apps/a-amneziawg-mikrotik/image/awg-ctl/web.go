package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

//go:embed ui.html
var uiHTML []byte

var (
	uiETag     string
	uiHTMLGzip []byte
)

func init() {
	sum := sha256.Sum256(uiHTML)
	uiETag = `"` + hex.EncodeToString(sum[:8]) + `"`
	var buf bytes.Buffer
	if gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression); err == nil {
		_, _ = gz.Write(uiHTML)
		_ = gz.Close()
		uiHTMLGzip = buf.Bytes()
	}
}

const (
	sessionCookieName = "awg_session"
	sessionTTL        = 24 * time.Hour
	maxWebSessions    = 256
	authMaxFailures   = 5
	authFailWindow    = 2 * time.Minute
	authBlockDuration = 60 * time.Second
	authMaxTrackIPs   = 4096
)

type webSession struct {
	user      string
	expiresAt time.Time
}

type authFailureState struct {
	count        int
	windowStart  time.Time
	blockedUntil time.Time
}

type WebServer struct {
	listenAddr string
	healthAddr string
	uiUser     string
	maxHSAge   int64
	mgr        *TunnelManager
	dns        *DNSForwarder
	ros        *ROSClient
	settings   *SettingsStore
	geo        *GeoStore
	policy     *PolicyEngine
	discoverer *DomainDiscoverer
	term       *TermRunner
	failover   *FailoverMonitor
	tg         *TGNotifier
	subMgr     *SubscriptionManager
	vpsFleet   *VPSFleetManager
	logger     *RingLogger

	sessMu   sync.Mutex
	sessions map[string]webSession

	authMu    sync.Mutex
	authFails map[string]authFailureState
	setupMu   sync.Mutex
}

func (w *WebServer) SetIntegrations(fo *FailoverMonitor, tg *TGNotifier) {
	w.failover = fo
	w.tg = tg
}

func (w *WebServer) SetSubscriptionManager(sm *SubscriptionManager) {
	w.subMgr = sm
}

func (w *WebServer) SetVPSFleet(vf *VPSFleetManager) {
	w.vpsFleet = vf
}

func (w *WebServer) SetDiscoverer(d *DomainDiscoverer) {
	w.discoverer = d
}

func (w *WebServer) wildcardStatsPayload() map[string]WildcardRuleDiscoveryStat {
	if w.discoverer != nil {
		return w.discoverer.RuleStats()
	}
	if w.ros != nil {
		st := w.ros.Status()
		return st.WildcardStats
	}
	return nil
}

func NewWebServer(listenAddr string, mgr *TunnelManager, dns *DNSForwarder, ros *ROSClient, settings *SettingsStore, geo *GeoStore, policy *PolicyEngine, logger *RingLogger) *WebServer {
	maxHS, _ := strconv.ParseInt(configValue("AWG_HEALTH_MAX_HANDSHAKE_SEC", "0"), 10, 64)
	srcDir := ""
	if mgr != nil {
		srcDir = mgr.srcDir
	}
	return &WebServer{
		listenAddr: listenAddr,
		healthAddr: configValue("HEALTH_LISTEN", ":8081"),
		uiUser:     configValue("UI_USER", "admin"),
		maxHSAge:   maxHS,
		mgr:        mgr,
		dns:        dns,
		ros:        ros,
		settings:   settings,
		geo:        geo,
		policy:     policy,
		term:       NewTermRunner(srcDir),
		logger:     logger,
		sessions:   make(map[string]webSession),
		authFails:  make(map[string]authFailureState),
	}
}

func (w *WebServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", w.handleReady)
	mux.HandleFunc("GET /", w.handleIndex)
	mux.HandleFunc("GET /api/auth/status", w.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/setup", w.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/restore-backup", w.handleAuthRestoreBackup)
	mux.HandleFunc("POST /api/auth/login", w.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", w.handleAuthLogout)
	mux.HandleFunc("POST /api/auth/password", w.withAuth(w.handleAuthPassword))
	mux.HandleFunc("GET /api/backup/export", w.withAuth(w.handleBackupExport))
	mux.HandleFunc("POST /api/backup/import", w.withAuth(w.handleBackupImport))
	mux.HandleFunc("POST /api/backup/telegram", w.withAuth(w.handleBackupTelegram))
	mux.HandleFunc("GET /api/status", w.withAuth(w.handleStatus))
	mux.HandleFunc("GET /api/configs/{name}", w.withAuth(w.handleGetConfig))
	mux.HandleFunc("POST /api/configs/plan", w.withAuth(w.handleSaveTunnelPlan))
	mux.HandleFunc("POST /api/configs/{name}", w.withAuth(w.handleSaveConfig))
	mux.HandleFunc("DELETE /api/configs/{name}", w.withAuth(w.handleDeleteConfig))
	mux.HandleFunc("POST /api/configs/{name}/activate", w.withAuth(w.handleActivateConfig))
	mux.HandleFunc("GET /api/subscriptions", w.withAuth(w.handleGetSubscriptions))
	mux.HandleFunc("POST /api/subscriptions/{name}", w.withAuth(w.handleSaveSubscription))
	mux.HandleFunc("DELETE /api/subscriptions/{name}", w.withAuth(w.handleDeleteSubscription))
	mux.HandleFunc("POST /api/subscriptions/{name}/sync", w.withAuth(w.handleSyncSubscription))
	mux.HandleFunc("POST /api/subscriptions/import", w.withAuth(w.handleImportSubscription))
	mux.HandleFunc("POST /api/tunnel/up", w.withAuth(w.handleTunnelUp))
	mux.HandleFunc("POST /api/tunnel/down", w.withAuth(w.handleTunnelDown))
	mux.HandleFunc("POST /api/tunnel/restart", w.withAuth(w.handleTunnelRestart))
	mux.HandleFunc("GET /api/failover", w.withAuth(w.handleFailoverStatus))
	mux.HandleFunc("POST /api/failover/check", w.withAuth(w.handleFailoverCheck))
	mux.HandleFunc("POST /api/failover/switch", w.withAuth(w.handleFailoverSwitch))
	mux.HandleFunc("POST /api/failover/ping", w.withAuth(w.handleFailoverPing))
	mux.HandleFunc("POST /api/telegram/test", w.withAuth(w.handleTelegramTest))
	mux.HandleFunc("POST /api/keygen", w.withAuth(w.handleKeygen))
	mux.HandleFunc("POST /api/qr", w.withAuth(w.handleQR))
	mux.HandleFunc("GET /api/settings", w.withAuth(w.handleGetSettings))
	mux.HandleFunc("POST /api/settings", w.withAuth(w.handleSaveSettings))
	mux.HandleFunc("GET /api/rules", w.withAuth(w.handleGetRules))
	mux.HandleFunc("POST /api/rules", w.withAuth(w.handleSaveRules))
	mux.HandleFunc("GET /api/rules/test", w.withAuth(w.handleTestRule))
	mux.HandleFunc("GET /api/geo/status", w.withAuth(w.handleGeoStatus))
	mux.HandleFunc("POST /api/geo/update", w.withAuth(w.handleGeoUpdate))
	mux.HandleFunc("GET /api/domains", w.withAuth(w.handleGetDomains))
	mux.HandleFunc("POST /api/domains", w.withAuth(w.handleSaveDomains))
	mux.HandleFunc("POST /api/ros/sync", w.withAuth(w.handleROSSync))
	mux.HandleFunc("POST /api/ros/test", w.withAuth(w.handleROSTest))
	mux.HandleFunc("POST /api/ros/cleanup", w.withAuth(w.handleROSCleanup))
	mux.HandleFunc("GET /api/ros/schema", w.withAuth(w.handleROSSchema))
	mux.HandleFunc("POST /api/ros/provision", w.withAuth(w.handleROSProvision))
	mux.HandleFunc("POST /api/ros/mode", w.withAuth(w.handleROSMode))
	mux.HandleFunc("POST /api/term/exec", w.withAuth(w.handleTermExec))
	mux.HandleFunc("POST /api/term/kill", w.withAuth(w.handleTermKill))
	mux.HandleFunc("GET /api/vps", w.withAuth(w.handleVPSFleetView))
	mux.HandleFunc("POST /api/vps", w.withAuth(w.handleVPSUpsert))
	mux.HandleFunc("DELETE /api/vps/{id}", w.withAuth(w.handleVPSDelete))
	mux.HandleFunc("POST /api/vps/{id}/refresh", w.withAuth(w.handleVPSRefresh))
	mux.HandleFunc("POST /api/vps/{id}/endpoint", w.withAuth(w.handleVPSEndpoint))
	mux.HandleFunc("POST /api/vps/{id}/preset", w.withAuth(w.handleVPSPreset))
	mux.HandleFunc("POST /api/vps/{id}/rotate", w.withAuth(w.handleVPSRotate))
	mux.HandleFunc("POST /api/vps/{id}/clients", w.withAuth(w.handleVPSCreateClient))
	mux.HandleFunc("GET /api/vps/{id}/clients/{name}", w.withAuth(w.handleVPSGetClient))
	mux.HandleFunc("PATCH /api/vps/{id}/clients/{name}", w.withAuth(w.handleVPSUpdateClient))
	mux.HandleFunc("DELETE /api/vps/{id}/clients/{name}", w.withAuth(w.handleVPSDeleteClient))
	mux.HandleFunc("POST /api/vps/{id}/clients/{name}/send-tg", w.withAuth(w.handleVPSSendClientTG))
	mux.HandleFunc("POST /api/vps/{id}/clients/{name}/reset-tg", w.withAuth(w.handleVPSResetClientTG))
	mux.HandleFunc("POST /api/vps/{id}/clients/{name}/import-local", w.withAuth(w.handleVPSImportClientLocal))
	mux.HandleFunc("POST /api/tg/contacts", w.withAuth(w.handleTGContactUpsert))
	mux.HandleFunc("DELETE /api/tg/contacts/{id}", w.withAuth(w.handleTGContactDelete))
	return w.buildHTTPHandler(mux)
}

func (w *WebServer) Start() error {
	if w.healthAddr != "" {
		hmux := http.NewServeMux()
		hmux.HandleFunc("GET /", w.handleHealth)
		hmux.HandleFunc("GET /health", w.handleHealth)
		hsrv := &http.Server{
			Addr:              w.healthAddr,
			Handler:           hmux,
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		go func() {
			w.logger.Logf("Health probe listening on %s (for RouterOS netwatch)", w.healthAddr)
			if err := hsrv.ListenAndServe(); err != nil {
				w.logger.Logf("WARN: health probe stopped: %v", err)
			}
		}()
	}

	configured, src, _, _ := w.authState()
	w.logger.Logf("WebUI listening on %s (auth_configured=%v, source=%s, term=%v)", w.listenAddr, configured, src, w.isTermEnabled())
	srv := &http.Server{
		Addr:              w.listenAddr,
		Handler:           w.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.ListenAndServe()
}

func (w *WebServer) buildHTTPHandler(mux http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, http.StatusForbidden, map[string]string{"error": "cross-origin request blocked (CSRF protection)"})
	}))
	return w.securityHeadersMiddleware(w.gzipMiddleware(cop.Handler(w.rejectFormPOSTMiddleware(mux))))
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw *gzip.Writer
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	return g.gw.Write(p)
}

func (g *gzipResponseWriter) Flush() {
	_ = g.gw.Flush()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *WebServer) gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		// Pre-compressed uiHTML handles "/", QR PNG shouldn't be re-compressed,
		// and /api/term/exec uses chunked streaming without buffering.
		if r.URL.Path == "/" || r.URL.Path == "/api/qr" || strings.HasPrefix(r.URL.Path, "/api/term/") || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(rw, r)
			return
		}
		rw.Header().Add("Vary", "Accept-Encoding")
		rw.Header().Set("Content-Encoding", "gzip")
		rw.Header().Del("Content-Length")
		gz, err := gzip.NewWriterLevel(rw, gzip.BestSpeed)
		if err != nil {
			next.ServeHTTP(rw, r)
			return
		}
		defer gz.Close()
		next.ServeHTTP(&gzipResponseWriter{ResponseWriter: rw, gw: gz}, r)
	})
}

func (w *WebServer) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("X-Frame-Options", "DENY")
		rw.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		rw.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(rw, r)
	})
}

func (w *WebServer) rejectFormPOSTMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if ct != "" && (strings.HasPrefix(ct, "application/x-www-form-urlencoded") ||
				strings.HasPrefix(ct, "multipart/form-data") ||
				strings.HasPrefix(ct, "text/plain")) {
				writeJSON(rw, http.StatusUnsupportedMediaType, map[string]string{
					"error": "form content-type not allowed; send application/json",
				})
				return
			}
		}
		next.ServeHTTP(rw, r)
	})
}

func (w *WebServer) activeUIUser() string {
	if w.settings != nil {
		if u := strings.TrimSpace(w.settings.Get().UIUser); u != "" {
			return u
		}
	}
	if u := strings.TrimSpace(w.uiUser); u != "" {
		return u
	}
	return "admin"
}

func (w *WebServer) authState() (configured bool, source, user, passHash string) {
	user = w.activeUIUser()
	if w.settings != nil {
		st := w.settings.Get()
		if st.UIPassHash != "" {
			return true, "setup", user, st.UIPassHash
		}
	}
	return false, "", user, ""
}

func (w *WebServer) isTermEnabled() bool {
	if terminalPolicy() == "off" {
		return false
	}
	if w.settings != nil {
		return w.settings.Get().TermEnabled
	}
	return terminalPolicy() == "on"
}

func clientIPFromRequest(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		return host
	}
	if addr == "" {
		return "unknown"
	}
	return addr
}

func (w *WebServer) checkAuthRateLimit(ip string) (bool, int) {
	now := time.Now()
	w.authMu.Lock()
	defer w.authMu.Unlock()
	if w.authFails == nil {
		return false, 0
	}
	st, ok := w.authFails[ip]
	if !ok {
		return false, 0
	}
	if !st.blockedUntil.IsZero() && now.Before(st.blockedUntil) {
		sec := int(st.blockedUntil.Sub(now).Seconds()) + 1
		if sec < 1 {
			sec = 1
		}
		return true, sec
	}
	if now.Sub(st.windowStart) > authFailWindow {
		delete(w.authFails, ip)
	}
	return false, 0
}

func (w *WebServer) recordAuthFailure(ip string) (bool, int) {
	now := time.Now()
	w.authMu.Lock()
	defer w.authMu.Unlock()
	if w.authFails == nil {
		w.authFails = make(map[string]authFailureState)
	}
	if len(w.authFails) >= authMaxTrackIPs {
		for k, v := range w.authFails {
			if (v.blockedUntil.IsZero() || now.After(v.blockedUntil)) && now.Sub(v.windowStart) > authFailWindow {
				delete(w.authFails, k)
			}
		}
		if len(w.authFails) >= authMaxTrackIPs {
			w.authFails = make(map[string]authFailureState)
		}
	}
	st := w.authFails[ip]
	if st.windowStart.IsZero() || now.Sub(st.windowStart) > authFailWindow {
		st = authFailureState{windowStart: now}
	}
	st.count++
	if st.count >= authMaxFailures {
		st.blockedUntil = now.Add(authBlockDuration)
		w.authFails[ip] = st
		return true, int(authBlockDuration.Seconds())
	}
	w.authFails[ip] = st
	return false, 0
}

func (w *WebServer) clearAuthFailure(ip string) {
	w.authMu.Lock()
	delete(w.authFails, ip)
	w.authMu.Unlock()
}

func sessionTokenHash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (w *WebServer) issueSessionCookie(rw http.ResponseWriter, r *http.Request, user string) error {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(raw[:])
	key := sessionTokenHash(token)
	now := time.Now()

	w.sessMu.Lock()
	if w.sessions == nil {
		w.sessions = make(map[string]webSession)
	}
	for k, s := range w.sessions {
		if now.After(s.expiresAt) {
			delete(w.sessions, k)
		}
	}
	if len(w.sessions) >= maxWebSessions {
		for k := range w.sessions {
			delete(w.sessions, k)
			if len(w.sessions) < maxWebSessions {
				break
			}
		}
	}
	w.sessions[key] = webSession{user: user, expiresAt: now.Add(sessionTTL)}
	w.sessMu.Unlock()

	http.SetCookie(rw, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
	return nil
}

func (w *WebServer) validSessionUser(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return "", false
	}
	key := sessionTokenHash(strings.TrimSpace(c.Value))
	now := time.Now()
	w.sessMu.Lock()
	defer w.sessMu.Unlock()
	if w.sessions == nil {
		return "", false
	}
	s, ok := w.sessions[key]
	if !ok {
		return "", false
	}
	if now.After(s.expiresAt) {
		delete(w.sessions, key)
		return "", false
	}
	return s.user, true
}

func (w *WebServer) revokeSessionFromRequest(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return
	}
	key := sessionTokenHash(strings.TrimSpace(c.Value))
	w.sessMu.Lock()
	delete(w.sessions, key)
	w.sessMu.Unlock()
}

func (w *WebServer) clearAllSessions() {
	w.sessMu.Lock()
	w.sessions = make(map[string]webSession)
	w.sessMu.Unlock()
}

func (w *WebServer) verifyCredentials(user, pass string) (bool, string) {
	configured, _, expectUser, passHash := w.authState()
	if !configured {
		return false, ""
	}
	uMatch := subtle.ConstantTimeCompare([]byte(user), []byte(expectUser)) == 1
	pMatch := VerifyPasswordHash(passHash, pass)
	if uMatch && pMatch {
		return true, expectUser
	}
	return false, ""
}

func (w *WebServer) authenticateRequest(r *http.Request) (authed bool, via string, user string, hadInvalidCreds bool) {
	if sUser, ok := w.validSessionUser(r); ok {
		return true, "cookie", sUser, false
	}
	if u, p, ok := r.BasicAuth(); ok {
		if valid, matchedUser := w.verifyCredentials(u, p); valid {
			return true, "basic", matchedUser, false
		}
		return false, "", "", true
	}
	return false, "", "", false
}

func (w *WebServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		configured, _, _, _ := w.authState()
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if !configured {
			if isAPI {
				writeJSON(rw, http.StatusUnauthorized, map[string]any{
					"error":       "первичная настройка пароля WebUI не завершена",
					"needs_setup": true,
				})
				return
			}
			rw.Header().Set("WWW-Authenticate", `Basic realm="AmneziaWG"`)
			http.Error(rw, "Unauthorized", http.StatusUnauthorized)
			return
		}

		ip := clientIPFromRequest(r)
		if blocked, retryAfter := w.checkAuthRateLimit(ip); blocked {
			rw.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(rw, http.StatusTooManyRequests, map[string]any{
				"error":       fmt.Sprintf("слишком много попыток входа, повторите через %d сек", retryAfter),
				"retry_after": retryAfter,
			})
			return
		}

		authed, _, _, hadInvalidBasic := w.authenticateRequest(r)
		if authed {
			next(rw, r)
			return
		}
		if hadInvalidBasic {
			w.recordAuthFailure(ip)
		}

		if isAPI {
			writeJSON(rw, http.StatusUnauthorized, map[string]any{
				"error":       "требуется авторизация",
				"needs_setup": false,
			})
			return
		}
		rw.Header().Set("WWW-Authenticate", `Basic realm="AmneziaWG"`)
		http.Error(rw, "Unauthorized", http.StatusUnauthorized)
	}
}

func (w *WebServer) handleAuthStatus(rw http.ResponseWriter, r *http.Request) {
	configured, src, expectUser, _ := w.authState()
	authed := false
	via := ""
	user := ""
	if configured {
		authed, via, user, _ = w.authenticateRequest(r)
	}
	defUser := ""
	if !configured {
		defUser = expectUser
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"needs_setup":       !configured,
		"configured":        configured,
		"source":            src,
		"authenticated":     authed,
		"auth_via":          via,
		"user":              user,
		"default_user":      defUser,
		"term_enabled":      w.isTermEnabled(),
		"term_env_disabled": terminalPolicy() == "off",
	})
}

func (w *WebServer) handleAuthSetup(rw http.ResponseWriter, r *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	w.setupMu.Lock()
	defer w.setupMu.Unlock()

	configured, _, _, _ := w.authState()
	if configured {
		writeJSON(rw, http.StatusConflict, map[string]string{"error": "аутентификация уже настроена"})
		return
	}
	var body struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if len(body.Password) < 8 || strings.TrimSpace(body.Password) == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "пароль должен содержать минимум 8 символов"})
		return
	}
	user := strings.TrimSpace(body.User)
	if len(user) > 64 {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "имя пользователя слишком длинное"})
		return
	}
	saved, err := w.settings.SetWebAuth(user, body.Password)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = w.issueSessionCookie(rw, r, saved.UIUser)
	w.logger.Logf("WebUI initial password configured for user %q", saved.UIUser)
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":   true,
		"user": saved.UIUser,
	})
}

func (w *WebServer) backupConfigDir() string {
	if w.mgr != nil && strings.TrimSpace(w.mgr.srcDir) != "" {
		return w.mgr.srcDir
	}
	if w.settings != nil && strings.TrimSpace(w.settings.dir) != "" {
		return w.settings.dir
	}
	return configDir
}

func (w *WebServer) applyBackupAndHotReload(raw []byte, opts BackupImportOptions, restartTunnels bool) (*BackupImportSummary, AppSettings, error) {
	dir := w.backupConfigDir()
	if w.mgr != nil {
		w.mgr.opMu.Lock()
		defer w.mgr.opMu.Unlock()
	}
	sum, nextSt, err := ValidateAndImportBackup(dir, raw, opts)
	if err != nil {
		return nil, AppSettings{}, err
	}

	if w.settings != nil {
		if reloaded, rErr := w.settings.ReloadFromDB(); rErr == nil {
			nextSt = reloaded
		} else {
			sum.Warnings = append(sum.Warnings, "Настройки сохранены, но не перезагружены в памяти: "+rErr.Error())
			if w.logger != nil {
				w.logger.Logf("WARN settings reload after backup restore: %v", rErr)
			}
		}
	}
	if w.vpsFleet != nil {
		if fErr := w.vpsFleet.ReloadFromDB(); fErr != nil {
			sum.Warnings = append(sum.Warnings, "Данные VPS Fleet сохранены, но не перезагружены в памяти: "+fErr.Error())
			if w.logger != nil {
				w.logger.Logf("WARN VPS Fleet reload after backup restore: %v", fErr)
			}
		}
	}
	if w.ros != nil {
		w.ros.ReloadDynStore()
		w.ros.Configure(nextSt)
	}
	if w.discoverer != nil {
		w.discoverer.Reload()
	}
	if w.mgr != nil {
		w.mgr.SetRuntimeOptions(nextSt.AutoRoute, nextSt.KillSwitch, nextSt.MultiTunnel)
		w.mgr.SetAllowHooks(nextSt.AllowConfigHooks)
		w.mgr.SetTunnelPlan(nextSt.TunnelOrder, nextSt.DisabledConfigs)
		w.mgr.invalidateEndpointsCache()
		if curGW := normalizeROSContainerIP(detectInterfaceIPv4(w.mgr.LanIface())); curGW != "" && nextSt.ROSContainerIP != "" && nextSt.ROSContainerIP != curGW {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("В бэкапе указан резервный ROS_CONTAINER_IP=%s; будет использован текущий IP контейнера %s", nextSt.ROSContainerIP, curGW))
		}
	}
	if w.dns != nil {
		w.dns.ConfigureFromSettings(nextSt)
		if w.mgr != nil {
			w.dns.SetUpstreams(w.mgr.ActiveDNSServers())
		}
	}
	if w.policy != nil {
		if pErr := w.policy.LoadAndInit(); pErr != nil {
			sum.Warnings = append(sum.Warnings, "Правила сохранены, но не перезагружены в памяти: "+pErr.Error())
			if w.logger != nil {
				w.logger.Logf("WARN policy reload after backup restore: %v", pErr)
			}
		} else {
			if aErr := w.policy.ApplyRouting(); aErr != nil {
				sum.Warnings = append(sum.Warnings, "Правила загружены, но маршруты не применены: "+aErr.Error())
				if w.logger != nil {
					w.logger.Logf("WARN routing apply after backup restore: %v", aErr)
				}
			}
		}
	}

	if w.tg != nil {
		w.tg.WakeBot()
	}

	if restartTunnels && w.mgr != nil {
		sum.RuntimePending = sum.ProfilesCount > 0
		if sum.RuntimePending {
			sum.Warnings = append(sum.Warnings, "Профили переданы на запуск. Проверьте их состояние в карточках туннелей.")
		}
		go func(st AppSettings) {
			if err := w.mgr.RestartAll(); err != nil && w.logger != nil {
				w.logger.Logf("WARN tunnel restart after backup restore: %v", err)
			}
			if w.geo != nil && w.policy != nil {
				gst := w.geo.Status()
				sites, ips := w.policy.NeededGeoCategories()
				if (len(sites) > 0 && !gst.GeoSiteLoaded) || (len(ips) > 0 && !gst.GeoIPLoaded) {
					if gErr := w.geo.DownloadAndReload(st.GeoSiteURL, st.GeoIPURL, sites, ips); gErr == nil {
						_ = w.policy.ApplyRouting()
					}
				}
			}
			if w.ros != nil {
				w.ros.OnPolicyChanged()
			}
			if w.failover != nil {
				w.failover.Wake()
			}
		}(nextSt)
	} else {
		if w.ros != nil {
			w.ros.OnPolicyChanged()
		}
		if w.failover != nil {
			w.failover.Wake()
		}
	}

	if w.logger != nil {
		w.logger.Logf("Full backup restored: profiles=%d rules=%d vps=%d/%d startup_changed=%v",
			sum.ProfilesCount, sum.RulesLines, sum.VPSServersCount, sum.VPSClientsCount, sum.StartupChanged)
	}
	return sum, nextSt, nil
}

func (w *WebServer) handleBackupExport(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	includeSecrets := q.Get("include_secrets") != "0" && strings.ToLower(q.Get("include_secrets")) != "false"
	includeCaches := q.Get("include_caches") != "0" && strings.ToLower(q.Get("include_caches")) != "false"
	if w.ros != nil {
		w.ros.FlushDynStore()
	}
	_, raw, err := ExportFullBackup(w.backupConfigDir(), BackupExportOptions{
		IncludeSecrets: includeSecrets,
		IncludeCaches:  includeCaches,
	})
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	if q.Get("download") == "1" || q.Get("download") == "true" {
		fname := fmt.Sprintf("amneziawg-backup-%s.json", time.Now().Format("20060102-150405"))
		rw.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
	}
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(append(raw, '\n'))
}

func (w *WebServer) handleBackupTelegram(rw http.ResponseWriter, r *http.Request) {
	if w.tg == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "telegram notifier unavailable"})
		return
	}
	q := r.URL.Query()
	includeSecrets := q.Get("include_secrets") != "0" && strings.ToLower(q.Get("include_secrets")) != "false"
	includeCaches := q.Get("include_caches") != "0" && strings.ToLower(q.Get("include_caches")) != "false"
	if includeCaches && w.ros != nil {
		w.ros.FlushDynStore()
	}
	b, raw, err := ExportFullBackup(w.backupConfigDir(), BackupExportOptions{
		IncludeSecrets: includeSecrets,
		IncludeCaches:  includeCaches,
	})
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	rulesCnt := len(ParseRulesText(b.Rules))
	fname := fmt.Sprintf("amneziawg-backup-%s.json", time.Now().Format("20060102-150405"))
	caption := fmt.Sprintf("💾 <b>Резервная копия AmneziaWG 3.1 (v%s)</b>\nПрофилей: <b>%d</b> · Правил: <b>%d</b>",
		html.EscapeString(AppVersion), len(b.Profiles), rulesCnt)
	if b.IncludesSecrets {
		caption += "\n⚠️ Файл содержит приватные ключи и пароли."
	} else {
		caption += "\nСекреты исключены из архива."
	}
	if err := w.tg.SendBackupDocument(r.Context(), fname, raw, caption); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "filename": fname, "size": len(raw)})
}

func parseBackupImportBody(r *http.Request, defaultPreserveAuth bool) (rawBackup []byte, preserveAuth bool, fbUser, fbPass string, applyRuntime bool, err error) {
	body, err := readBackupLimited(r.Body, maxBackupBytes)
	if err != nil {
		return nil, defaultPreserveAuth, "", "", true, err
	}
	preserveAuth = defaultPreserveAuth
	if qp := r.URL.Query().Get("preserve_web_auth"); qp != "" {
		preserveAuth = qp == "1" || strings.ToLower(qp) == "true"
	}
	applyRuntime = r.URL.Query().Get("apply_runtime") != "0"

	var probe map[string]json.RawMessage
	if json.Unmarshal(body, &probe) != nil {
		return body, preserveAuth, "", "", applyRuntime, nil
	}
	if _, hasFormat := probe["format"]; hasFormat {
		return body, preserveAuth, "", "", applyRuntime, nil
	}
	var env struct {
		Backup          json.RawMessage `json:"backup"`
		PreserveWebAuth *bool           `json:"preserve_web_auth"`
		FallbackUser    string          `json:"fallback_user"`
		FallbackPass    string          `json:"fallback_password"`
		ApplyRuntime    *bool           `json:"apply_runtime"`
	}
	if err := json.Unmarshal(body, &env); err == nil && len(bytes.TrimSpace(env.Backup)) > 0 {
		if env.PreserveWebAuth != nil {
			preserveAuth = *env.PreserveWebAuth
		}
		if env.ApplyRuntime != nil {
			applyRuntime = *env.ApplyRuntime
		}
		return env.Backup, preserveAuth, env.FallbackUser, env.FallbackPass, applyRuntime, nil
	}
	return body, preserveAuth, "", "", applyRuntime, nil
}

func (w *WebServer) handleBackupImport(rw http.ResponseWriter, r *http.Request) {
	rawBackup, preserveAuth, fbUser, fbPass, applyRuntime, err := parseBackupImportBody(r, true)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sum, nextSt, err := w.applyBackupAndHotReload(rawBackup, BackupImportOptions{
		PreserveWebAuth: preserveAuth,
		FallbackWebUser: fbUser,
		FallbackWebPass: fbPass,
	}, applyRuntime)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !preserveAuth && nextSt.UIPassHash != "" {
		_ = w.issueSessionCookie(rw, r, nextSt.UIUser)
	}
	writeJSON(rw, http.StatusOK, sum)
}

func (w *WebServer) handleAuthRestoreBackup(rw http.ResponseWriter, r *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	w.setupMu.Lock()
	defer w.setupMu.Unlock()

	configured, _, _, _ := w.authState()
	if configured {
		writeJSON(rw, http.StatusConflict, map[string]string{"error": "аутентификация уже настроена — войдите и импортируйте в Настройках"})
		return
	}
	rawBackup, _, fbUser, fbPass, applyRuntime, err := parseBackupImportBody(r, false)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sum, nextSt, err := w.applyBackupAndHotReload(rawBackup, BackupImportOptions{
		PreserveWebAuth: false,
		FallbackWebUser: fbUser,
		FallbackWebPass: fbPass,
		RequireWebAuth:  true,
	}, applyRuntime)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	_ = w.issueSessionCookie(rw, r, nextSt.UIUser)
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":      true,
		"user":    nextSt.UIUser,
		"summary": sum,
	})
}

func (w *WebServer) handleAuthLogin(rw http.ResponseWriter, r *http.Request) {
	configured, _, _, _ := w.authState()
	if !configured {
		writeJSON(rw, http.StatusConflict, map[string]any{
			"error":       "сначала задайте пароль при первом входе",
			"needs_setup": true,
		})
		return
	}
	ip := clientIPFromRequest(r)
	if blocked, retryAfter := w.checkAuthRateLimit(ip); blocked {
		rw.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(rw, http.StatusTooManyRequests, map[string]any{
			"error":       fmt.Sprintf("слишком много попыток входа, повторите через %d сек", retryAfter),
			"retry_after": retryAfter,
		})
		return
	}
	var body struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	valid, matchedUser := w.verifyCredentials(strings.TrimSpace(body.User), body.Password)
	if !valid {
		blocked, retryAfter := w.recordAuthFailure(ip)
		if blocked {
			if w.tg != nil {
				w.tg.Notify(TGKindSecurity, "sec:lock:"+ip, "Временная блокировка входа в WebUI",
					fmt.Sprintf("IP: <code>%s</code>\nБлокировка на %d сек", html.EscapeString(ip), retryAfter))
			}
			rw.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(rw, http.StatusTooManyRequests, map[string]any{
				"error":       fmt.Sprintf("неверный логин или пароль; IP временно заблокирован на %d сек", retryAfter),
				"retry_after": retryAfter,
			})
			return
		}
		writeJSON(rw, http.StatusUnauthorized, map[string]string{"error": "неверный логин или пароль"})
		return
	}
	w.clearAuthFailure(ip)
	if err := w.issueSessionCookie(rw, r, matchedUser); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "user": matchedUser})
}

func (w *WebServer) handleAuthLogout(rw http.ResponseWriter, r *http.Request) {
	w.revokeSessionFromRequest(r)
	http.SetCookie(rw, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleAuthPassword(rw http.ResponseWriter, r *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	_, _, expectUser, passHash := w.authState()
	if passHash == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{
			"error": "сначала настройте пароль WebUI",
		})
		return
	}
	ip := clientIPFromRequest(r)
	if blocked, retryAfter := w.checkAuthRateLimit(ip); blocked {
		rw.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(rw, http.StatusTooManyRequests, map[string]any{
			"error":       fmt.Sprintf("слишком много попыток, повторите через %d сек", retryAfter),
			"retry_after": retryAfter,
		})
		return
	}
	var body struct {
		User            string `json:"user"`
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !VerifyPasswordHash(passHash, body.CurrentPassword) {
		blocked, retryAfter := w.recordAuthFailure(ip)
		if blocked {
			if w.tg != nil {
				w.tg.Notify(TGKindSecurity, "sec:lock:"+ip, "Временная блокировка входа в WebUI",
					fmt.Sprintf("IP: <code>%s</code>\nБлокировка на %d сек", html.EscapeString(ip), retryAfter))
			}
			rw.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSON(rw, http.StatusTooManyRequests, map[string]any{
				"error":       fmt.Sprintf("неверный текущий пароль; повторите через %d сек", retryAfter),
				"retry_after": retryAfter,
			})
			return
		}
		writeJSON(rw, http.StatusUnauthorized, map[string]string{"error": "неверный текущий пароль"})
		return
	}
	if len(body.NewPassword) < 8 || strings.TrimSpace(body.NewPassword) == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "новый пароль должен быть не менее 8 символов"})
		return
	}
	newUser := strings.TrimSpace(body.User)
	if newUser == "" {
		newUser = expectUser
	}
	if len(newUser) > 64 {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "имя пользователя слишком длинное"})
		return
	}
	saved, err := w.settings.SetWebAuth(newUser, body.NewPassword)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.clearAuthFailure(ip)
	w.clearAllSessions()
	if _, err := r.Cookie(sessionCookieName); err == nil {
		_ = w.issueSessionCookie(rw, r, saved.UIUser)
	}
	w.logger.Logf("WebUI password updated for user %q", saved.UIUser)
	if w.tg != nil {
		w.tg.Notify(TGKindSecurity, "sec:pw:"+saved.UIUser, "Обновлён пароль WebUI",
			"Пользователь: <code>"+html.EscapeString(saved.UIUser)+"</code> · IP: <code>"+html.EscapeString(ip)+"</code>")
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "user": saved.UIUser})
}

func writeJSON(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func (w *WebServer) handleIndex(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Header().Set("ETag", uiETag)
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, uiETag) {
		rw.WriteHeader(http.StatusNotModified)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Add("Vary", "Accept-Encoding")
	if len(uiHTMLGzip) > 0 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		rw.Header().Set("Content-Encoding", "gzip")
		_, _ = rw.Write(uiHTMLGzip)
		return
	}
	_, _ = rw.Write(uiHTML)
}

// handleReady is used by Docker/RouterOS /app HEALTHCHECK on :8080/health:
// returns 200 OK whenever WebUI is up (even before a .conf is added),
// unless ?tunnel=1 is passed. RouterOS Netwatch continues to use :8081 (handleHealth).
func (w *WebServer) handleReady(rw http.ResponseWriter, r *http.Request) {
	if r.URL != nil && r.URL.Query().Get("tunnel") == "1" {
		w.handleHealth(rw, r)
		return
	}
	ifaces, _ := w.mgr.ShowInterfaces()
	names := make([]string, 0, len(ifaces))
	for _, i := range ifaces {
		names = append(names, i.Name)
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":         true,
		"version":    AppVersion,
		"tunnel_up":  len(ifaces) > 0,
		"interfaces": names,
	})
}

func (w *WebServer) handleHealth(rw http.ResponseWriter, _ *http.Request) {
	primary, err := w.mgr.PrimaryPathHealthy(w.maxHSAge)
	if err != nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]any{"ok": false, "interface": primary, "reason": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "version": AppVersion, "primary": primary, "interfaces": []string{primary}})
}

func (w *WebServer) handleStatus(rw http.ResponseWriter, _ *http.Request) {
	ifaces, _ := w.mgr.ShowInterfaces()
	cfgs, _ := w.mgr.ListConfigs()
	var upstreams []string
	var directUpstreams []string
	if w.dns != nil {
		upstreams = w.dns.getProxyUpstreams()
		directUpstreams = w.dns.getDirectUpstreams()
	}
	var policyStats PolicyStats
	if w.policy != nil {
		policyStats = w.policy.Stats()
	}
	var defPol string
	var multiTun bool
	var subs map[string]SubscriptionView
	if w.settings != nil {
		st := w.settings.Get()
		defPol = st.DefaultPolicy
		multiTun = st.MultiTunnel
		subs = subscriptionViews(st.Subscriptions)
	}
	containerIP, gw, containerIP6, gw6 := w.containerNetInfo()
	var foStatus any
	if w.failover != nil {
		foStatus = w.failover.Status()
	}
	var tgStatus any
	if w.tg != nil {
		tgStatus = w.tg.Status()
	}
	conflicts := w.mgr.DetectConflicts(cfgs)
	applying, applyingOp := w.mgr.ApplyingState()
	w.mgr.mu.Lock()
	autoRoute, killSwitch := w.mgr.autoRoute, w.mgr.killSwitch
	w.mgr.mu.Unlock()
	writeJSON(rw, http.StatusOK, map[string]any{
		"version":           AppVersion,
		"interfaces":        ifaces,
		"configs":           cfgs,
		"conflicts":         conflicts,
		"applying":          applying,
		"applying_op":       applyingOp,
		"lan_iface":         w.mgr.lanIface,
		"container_ip":      containerIP,
		"gateway":           gw,
		"container_ip6":     containerIP6,
		"gateway6":          gw6,
		"auto_route":        autoRoute,
		"kill_switch":       killSwitch,
		"multi_tunnel":      multiTun,
		"subscriptions":     subs,
		"default_policy":    defPol,
		"dns_upstreams":     upstreams,
		"direct_dns":        directUpstreams,
		"policy":            policyStats,
		"failover":          foStatus,
		"tg":                tgStatus,
		"ros":               w.ros.Status(),
		"term_enabled":      w.isTermEnabled(),
		"term_env_disabled": terminalPolicy() == "off",
		"logs":              w.logger.Lines(),
	})
}

func (w *WebServer) containerNetInfo() (containerIP, gateway, containerIP6, gateway6 string) {
	if w.mgr == nil || w.mgr.lanIface == "" {
		return "", "", "", ""
	}
	if ifc, err := net.InterfaceByName(w.mgr.lanIface); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ipn.IP.To4() != nil && containerIP == "" {
						containerIP = ipn.String()
					} else if ipn.IP.To4() == nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() && containerIP6 == "" {
						containerIP6 = ipn.String()
					}
				}
			}
		}
	}
	if w.policy != nil && w.policy.detectRouteFn != nil {
		gateway, _ = w.policy.detectRouteFn(w.mgr.lanIface)
	} else {
		gateway, _ = defaultDetectRoute(w.mgr.lanIface)
	}
	gateway6, _ = defaultDetectRoute6(w.mgr.lanIface)
	return containerIP, gateway, containerIP6, gateway6
}

func (w *WebServer) handleGetConfig(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	text, err := w.mgr.ReadConfig(name)
	if err != nil {
		writeJSON(rw, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]string{"name": name, "content": text})
}

func (w *WebServer) handleSaveConfig(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Content     string `json:"content"`
		Apply       bool   `json:"apply"`
		KeepPrimary bool   `json:"keep_primary"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	saveErr, applyErr := w.mgr.saveAndApplyConfig(name, body.Content, body.Apply, body.KeepPrimary)
	if saveErr != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": saveErr.Error()})
		return
	}
	if applyErr != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]any{"saved": true, "applied": false, "error": applyErr.Error()})
		return
	}
	if w.tg != nil {
		w.tg.Notify(TGKindConfig, "cfg:"+name, "Профиль обновлён", "Профиль: <b>"+html.EscapeString(name)+"</b>")
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleActivateConfig(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := w.mgr.ActivateConfig(name); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if w.tg != nil {
		w.tg.Notify(TGKindConfig, "act:"+name, "Основной профиль переключён вручную", "Выбран Primary: <b>"+html.EscapeString(name)+"</b>")
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleSaveTunnelPlan(rw http.ResponseWriter, r *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	var body struct {
		Order    []string `json:"order"`
		Disabled []string `json:"disabled"`
		Apply    bool     `json:"apply"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	next, err := w.settings.UpdateTunnelPlan(body.Order, body.Disabled)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.mgr.SetTunnelPlan(next.TunnelOrder, next.DisabledConfigs)
	var applyErr string
	if body.Apply && next.MultiTunnel {
		if err := w.mgr.RestartAll(); err != nil {
			applyErr = err.Error()
		}
	}
	if w.failover != nil {
		w.failover.Wake()
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":          applyErr == "",
		"apply_error": applyErr,
	})
}

func (w *WebServer) handleDeleteConfig(rw http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := w.mgr.DeleteConfig(name); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if w.settings != nil {
		_, _ = w.settings.DeleteSubscription(name)
	}
	if w.tg != nil {
		w.tg.Notify(TGKindConfig, "del:"+name, "Профиль удалён", "Удалён: <b>"+html.EscapeString(name)+"</b>")
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleGetSubscriptions(rw http.ResponseWriter, _ *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(rw, http.StatusOK, subscriptionViews(w.settings.Get().Subscriptions))
}

func (w *WebServer) handleSaveSubscription(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "имя конфига обязательно"})
		return
	}
	var req struct {
		Token         string `json:"token"`
		APIPort       int    `json:"api_port"`
		APIHost       string `json:"api_host"`
		URL           string `json:"url"`
		AutoUpdate    *bool  `json:"auto_update"`
		IntervalMin   int    `json:"interval_min"`
		SyncOnFailure *bool  `json:"sync_on_failure"`
		SyncNow       bool   `json:"sync_now"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный JSON"})
		return
	}

	st := w.settings.Get()
	existing := st.Subscriptions[name]
	prevToken, prevURL, prevHost, prevPort := existing.Token, existing.URL, existing.APIHost, existing.APIPort

	if req.Token != "" {
		tok := strings.TrimSpace(req.Token)
		switch {
		case strings.HasPrefix(strings.ToLower(tok), "vpn://"):
			existing.URL = tok
			existing.Token = ""
		case strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://"):
			if extractedTok, extractedPort, ok := extractTokenFromURL(tok); ok {
				existing.Token = extractedTok
				if req.URL == "" {
					existing.URL = ""
				}
				if req.APIPort <= 0 && extractedPort > 0 {
					existing.APIPort = extractedPort
				}
			} else {
				existing.URL = tok
				existing.Token = ""
			}
		default:
			existing.Token = tok
			if req.URL == "" {
				existing.URL = ""
			}
		}
	}
	if req.APIPort > 0 {
		existing.APIPort = req.APIPort
	} else if existing.APIPort <= 0 {
		existing.APIPort = 8443
	}
	// Always sanitize APIHost and allow clearing if empty
	existing.APIHost = cleanHost(req.APIHost)
	if req.URL != "" {
		rawU := strings.TrimSpace(req.URL)
		if strings.HasPrefix(rawU, "awg_tok_") {
			existing.Token = rawU
			existing.URL = ""
		} else {
			existing.URL = rawU
		}
	}
	if existing.Token != prevToken || existing.URL != prevURL || existing.APIHost != prevHost || existing.APIPort != prevPort {
		existing.LastETag = ""
	}
	if req.AutoUpdate != nil {
		existing.AutoUpdate = *req.AutoUpdate
	} else {
		existing.AutoUpdate = true
	}
	if req.SyncOnFailure != nil {
		existing.SyncOnFailure = *req.SyncOnFailure
	} else {
		existing.SyncOnFailure = true
	}
	if req.IntervalMin > 0 {
		existing.IntervalMin = req.IntervalMin
	} else if existing.IntervalMin <= 0 {
		existing.IntervalMin = 30
	}

	if existing.Token == "" && existing.URL == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "укажите токен клиента или URL подписки"})
		return
	}

	if _, err := w.settings.SetSubscription(name, existing); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	if req.SyncNow && w.subMgr != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		if err := w.subMgr.SyncForce(ctx, name); err != nil {
			writeJSON(rw, http.StatusOK, map[string]any{
				"ok":      true,
				"name":    name,
				"warning": "Сохранено, но ошибка синхронизации: " + err.Error(),
				"sub":     subscriptionView(w.settings.Get().Subscriptions[name]),
			})
			return
		}
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":   true,
		"name": name,
		"sub":  subscriptionView(w.settings.Get().Subscriptions[name]),
	})
}

func (w *WebServer) handleDeleteSubscription(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "имя конфига обязательно"})
		return
	}
	if _, err := w.settings.DeleteSubscription(name); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]bool{"ok": true})
}

func (w *WebServer) handleSyncSubscription(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "имя конфига обязательно"})
		return
	}
	if w.subMgr == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "сервис подписок недоступен"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := w.subMgr.SyncForce(ctx, name); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":   true,
		"name": name,
		"sub":  subscriptionView(w.settings.Get().Subscriptions[name]),
	})
}

func (w *WebServer) handleImportSubscription(rw http.ResponseWriter, r *http.Request) {
	if w.subMgr == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "сервис подписок недоступен"})
		return
	}
	var req struct {
		URL      string `json:"url"`
		Name     string `json:"name"`
		Activate bool   `json:"activate"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный JSON"})
		return
	}
	subURL := strings.TrimSpace(req.URL)
	if subURL == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "URL подписки не может быть пустым"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	createdName, err := w.subMgr.ImportSubscription(ctx, subURL, req.Name, req.Activate)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":   true,
		"name": createdName,
		"sub":  subscriptionView(w.settings.Get().Subscriptions[createdName]),
	})
}

func (w *WebServer) handleTunnelUp(rw http.ResponseWriter, _ *http.Request) {
	if err := w.mgr.StartAll(); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if w.tg != nil {
		w.tg.Notify(TGKindStart, "up", "Туннели подняты", "Основной: <code>"+html.EscapeString(w.mgr.PrimaryInterface())+"</code>")
	}
	if w.failover != nil {
		w.failover.Wake()
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleTunnelDown(rw http.ResponseWriter, _ *http.Request) {
	if err := w.mgr.StopAll(); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if w.tg != nil {
		w.tg.Notify(TGKindDown, "down:manual", "Туннели остановлены", "Остановлено вручную через WebUI")
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleTunnelRestart(rw http.ResponseWriter, _ *http.Request) {
	if err := w.mgr.RestartAll(); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if w.tg != nil {
		w.tg.Notify(TGKindStart, "restart", "Туннели перезапущены", "Основной: <code>"+html.EscapeString(w.mgr.PrimaryInterface())+"</code>")
	}
	if w.failover != nil {
		w.failover.Wake()
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleFailoverStatus(rw http.ResponseWriter, _ *http.Request) {
	if w.failover == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "failover monitor unavailable"})
		return
	}
	writeJSON(rw, http.StatusOK, w.failover.Status())
}

func (w *WebServer) handleFailoverCheck(rw http.ResponseWriter, _ *http.Request) {
	if w.failover == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "failover monitor unavailable"})
		return
	}
	writeJSON(rw, http.StatusOK, w.failover.CheckNow(true))
}

func (w *WebServer) handleFailoverSwitch(rw http.ResponseWriter, r *http.Request) {
	if w.failover == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "failover monitor unavailable"})
		return
	}
	var body struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
	}
	if err := w.failover.SwitchTo(strings.TrimSpace(body.Target), strings.TrimSpace(body.Reason)); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "failover": w.failover.Status()})
}

func (w *WebServer) handleFailoverPing(rw http.ResponseWriter, r *http.Request) {
	if w.failover == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "failover monitor unavailable"})
		return
	}
	var body struct {
		Host   string `json:"host"`
		Target string `json:"target"`
		Method string `json:"method"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
	}
	host := strings.TrimSpace(body.Host)
	if host == "" {
		host = strings.TrimSpace(body.Target)
	}
	rep := w.failover.PingHostAcrossTunnels(host, strings.TrimSpace(body.Method))
	writeJSON(rw, http.StatusOK, rep)
}

func (w *WebServer) handleTelegramTest(rw http.ResponseWriter, r *http.Request) {
	if w.tg == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "telegram notifier unavailable"})
		return
	}
	var body struct {
		TGBotToken       string `json:"tg_bot_token"`
		TGChatID         string `json:"tg_chat_id"`
		TGThreadID       int    `json:"tg_thread_id"`
		TGAlertThreadID  int    `json:"tg_alert_thread_id"`
		TGNodeName       string `json:"tg_node_name"`
		TGAPIURL         string `json:"tg_api_url"`
		TGVia            string `json:"tg_via"`
		TGSilent         bool   `json:"tg_silent"`
		TGSilentInfo     bool   `json:"tg_silent_info"`
		TGQuietHours     string `json:"tg_quiet_hours"`
		TGDeliveryMode   string `json:"tg_delivery_mode"`
		TGDigestTZOffset *int   `json:"tg_digest_tz_offset"`
		TestAlertTopic   bool   `json:"test_alert_topic"`
	}
	var override *AppSettings
	usedToken := ""
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err == nil &&
			(body.TGChatID != "" || body.TGBotToken != "" || body.TGAPIURL != "" || body.TGDeliveryMode != "" || body.TestAlertTopic) {
			cur := w.settings.Get()
			newTok := strings.TrimSpace(body.TGBotToken)
			if newTok != "" {
				cur.TGBotToken = newTok
			}
			if strings.TrimSpace(body.TGChatID) != "" {
				cur.TGChatID = strings.TrimSpace(body.TGChatID)
			}
			cur.TGThreadID = body.TGThreadID
			cur.TGAlertThreadID = body.TGAlertThreadID
			if strings.TrimSpace(body.TGNodeName) != "" {
				cur.TGNodeName = strings.TrimSpace(body.TGNodeName)
			}
			if strings.TrimSpace(body.TGAPIURL) != "" {
				normNew := strings.TrimRight(strings.TrimSpace(body.TGAPIURL), "/")
				normCur := strings.TrimRight(strings.TrimSpace(cur.TGAPIURL), "/")
				if newTok == "" && cur.TGBotToken != "" && normNew != normCur {
					writeJSON(rw, http.StatusBadRequest, map[string]any{
						"ok":    false,
						"error": "в целях безопасности введите tg_bot_token заново при изменении tg_api_url",
						"tg":    w.tg.Status(),
					})
					return
				}
				if err := validateHTTPURL(normNew); err != nil {
					writeJSON(rw, http.StatusBadRequest, map[string]any{
						"ok":    false,
						"error": "некорректный tg_api_url: " + err.Error(),
						"tg":    w.tg.Status(),
					})
					return
				}
				cur.TGAPIURL = normNew
			}
			if strings.TrimSpace(body.TGVia) != "" {
				cur.TGVia = strings.TrimSpace(body.TGVia)
			}
			cur.TGSilent = body.TGSilent
			cur.TGSilentInfo = body.TGSilentInfo
			cur.TGQuietHours = normalizeTGQuietHours(body.TGQuietHours)
			if strings.TrimSpace(body.TGDeliveryMode) != "" {
				cur.TGDeliveryMode = normalizeTGDeliveryMode(body.TGDeliveryMode)
			}
			if body.TGDigestTZOffset != nil {
				cur.TGDigestTZOffset = *body.TGDigestTZOffset
			}
			usedToken = cur.TGBotToken
			override = &cur
		}
	}
	if usedToken == "" && w.settings != nil {
		usedToken = w.settings.Get().TGBotToken
	}
	res := w.tg.SendTestSuite(override, body.TestAlertTopic)
	res.Error = redactTelegramSecrets(res.Error, usedToken)
	if !res.OK {
		writeJSON(rw, http.StatusBadRequest, res)
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (w *WebServer) handleKeygen(rw http.ResponseWriter, _ *http.Request) {
	cPriv, cPub, psk, err := GenerateKeypair()
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	sPriv, sPub, _, err := GenerateKeypair()
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"client_private": cPriv,
		"client_public":  cPub,
		"server_private": sPriv,
		"server_public":  sPub,
		"preshared_key":  psk,
		"awg":            RandomAwgParams(),
	})
}

func (w *WebServer) handleQR(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	png, err := qrcode.Encode(body.Text, qrcode.Medium, 256)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	rw.Header().Set("Content-Type", "image/png")
	_, _ = rw.Write(png)
}

func (w *WebServer) handleGetDomains(rw http.ResponseWriter, _ *http.Request) {
	domains, err := w.ros.ReadDomains()
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"domains": domains})
}

func (w *WebServer) handleSaveDomains(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Domains string `json:"domains"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := w.ros.SaveDomains(body.Domains); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var syncErr string
	if w.ros.Status().Enabled {
		if err := w.ros.SyncAll(w.mgr); err != nil {
			syncErr = err.Error()
		}
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": syncErr == "", "sync_error": syncErr})
}

func (w *WebServer) syncROSNow() error {
	return w.syncROSNowContext(context.Background())
}

func (w *WebServer) syncROSNowContext(ctx context.Context) error {
	if w.ros == nil {
		return nil
	}
	st := w.ros.Status()
	if !st.Enabled {
		return nil
	}
	if st.Mode == ROSModeAddressList || st.Mode == ROSModeBGP {
		return w.ros.OnPolicyChangedSyncContext(ctx, w.mgr)
	}
	return w.ros.SyncAllContext(ctx, w.mgr)
}

func (w *WebServer) rosPrefixPlanPayload() *PolicyRouterOSPlan {
	if w.policy == nil {
		return nil
	}
	limit := 2500
	var exclude []netip.Addr
	if w.settings != nil {
		limit = w.settings.Get().ROSStaticPrefixLimit
		if limit <= 0 {
			limit = 2500
		}
	}
	if w.ros != nil {
		exclude = rosExcludedHostAddrs(w.ros.connSnapshot(), w.mgr)
	}
	plan := w.policy.ComputeRouterOSPrefixes(limit, exclude...)
	return &plan
}

func (w *WebServer) handleROSSync(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil || !w.ros.Status().Enabled {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ROS_URL and ROS_USER are not configured"})
		return
	}
	if err := w.syncROSNowContext(r.Context()); err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error(), "ros": w.ros.Status()})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "ros": w.ros.Status()})
}

func (w *WebServer) handleROSTest(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "ros client unavailable"})
		return
	}
	var body struct {
		ROSURL           string  `json:"ros_url"`
		ROSUser          string  `json:"ros_user"`
		ROSPass          string  `json:"ros_pass"`
		ClearROSPass     bool    `json:"clear_ros_pass"`
		ROSTLSSkipVerify *bool   `json:"ros_tls_insecure"`
		ROSContainerIP   *string `json:"ros_container_ip"`
		ROSRouteTable    *string `json:"ros_route_table"`
		ROSUseBinaryAPI  *bool   `json:"ros_use_binary_api"`
		ROSAPIPort       *int    `json:"ros_api_port"`
		ROSAPITLS        *bool   `json:"ros_api_tls"`
	}
	var override *AppSettings
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err == nil && (strings.TrimSpace(body.ROSURL) != "" || strings.TrimSpace(body.ROSUser) != "") {
			cur := w.settings.Get()
			newURL := normalizeROSBaseURL(body.ROSURL)
			newUser := strings.TrimSpace(body.ROSUser)
			if newURL != "" {
				if errMsg := validateROSBaseURL(newURL); errMsg != "" {
					writeJSON(rw, http.StatusBadRequest, ROSTestResult{OK: false, Error: "некорректный ros_url: " + errMsg})
					return
				}
			}
			if !body.ClearROSPass && body.ROSPass == "" && cur.ROSPass != "" && (newURL != cur.ROSURL || newUser != cur.ROSUser) {
				writeJSON(rw, http.StatusBadRequest, ROSTestResult{
					OK:    false,
					Error: "в целях безопасности введите ros_pass заново при изменении ros_url или ros_user",
				})
				return
			}
			cur.ROSURL = newURL
			cur.ROSUser = newUser
			if body.ClearROSPass {
				cur.ROSPass = ""
			} else if body.ROSPass != "" {
				cur.ROSPass = body.ROSPass
			}
			if body.ROSTLSSkipVerify != nil {
				cur.ROSTLSSkipVerify = *body.ROSTLSSkipVerify
			}
			if body.ROSContainerIP != nil {
				cur.ROSContainerIP = *body.ROSContainerIP
			}
			if body.ROSRouteTable != nil {
				cur.ROSRouteTable = *body.ROSRouteTable
			}
			if body.ROSUseBinaryAPI != nil {
				cur.ROSUseBinaryAPI = *body.ROSUseBinaryAPI
			}
			prevTLS := cur.ROSAPITLS
			if body.ROSAPITLS != nil {
				cur.ROSAPITLS = *body.ROSAPITLS
			}
			if body.ROSAPIPort != nil {
				cur.ROSAPIPort = *body.ROSAPIPort
			}
			if !prevTLS && cur.ROSAPITLS && cur.ROSAPIPort == 8728 {
				cur.ROSAPIPort = 8729
			} else if prevTLS && !cur.ROSAPITLS && cur.ROSAPIPort == 8729 {
				cur.ROSAPIPort = 8728
			}
			override = &cur
		}
	}
	res := w.ros.TestConnection(override)
	writeJSON(rw, http.StatusOK, res)
}

func (w *WebServer) handleROSSchema(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil || w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "ros client unavailable"})
		return
	}
	s := w.settings.Get()
	if qMode := strings.TrimSpace(r.URL.Query().Get("mode")); qMode != "" {
		s.ROSMode = normalizeROSMode(qMode)
	}
	writeJSON(rw, http.StatusOK, w.ros.InspectSchema(s))
}

func (w *WebServer) handleROSProvision(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil || w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "ros client unavailable"})
		return
	}
	var opts ROSProvisionOptions
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&opts)
	}
	s := w.settings.Get()
	res := w.ros.ProvisionSchema(s, opts)
	if res.OK {
		go func() {
			_ = w.syncROSNow()
		}()
	}
	writeJSON(rw, http.StatusOK, res)
}

const rosDynamicRouteLifetimeError = "время жизни DNS-маршрута должно быть от 1m до 30d"

func (w *WebServer) handleROSMode(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil || w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "ros client unavailable"})
		return
	}
	var body struct {
		ROSMode              string  `json:"ros_mode"`
		ROSUseBinaryAPI      *bool   `json:"ros_use_binary_api,omitempty"`
		ROSDynamicTimeout    *string `json:"ros_dynamic_timeout,omitempty"`
		ROSSyncPolicyCIDRs   *bool   `json:"ros_sync_policy_cidrs,omitempty"`
		ROSStaticPrefixLimit *int    `json:"ros_static_prefix_limit,omitempty"`
		ROSBGPLocalAS        *uint32 `json:"ros_bgp_local_as,omitempty"`
		ROSBGPRemoteAS       *uint32 `json:"ros_bgp_remote_as,omitempty"`
		ROSBGPPeerIP         *string `json:"ros_bgp_peer_ip,omitempty"`
		ROSBGPRouteTable     *string `json:"ros_bgp_route_table,omitempty"`

		ROSDynamicRouteLifetime *string `json:"ros_dynamic_route_lifetime,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.ROSDynamicRouteLifetime != nil {
		lifetime, ok := parseROSDynamicRouteLifetime(*body.ROSDynamicRouteLifetime)
		if !ok {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": rosDynamicRouteLifetimeError})
			return
		}
		if body.ROSMode == "" && body.ROSUseBinaryAPI == nil && body.ROSDynamicTimeout == nil &&
			body.ROSSyncPolicyCIDRs == nil && body.ROSStaticPrefixLimit == nil && body.ROSBGPLocalAS == nil &&
			body.ROSBGPRemoteAS == nil && body.ROSBGPPeerIP == nil && body.ROSBGPRouteTable == nil {
			next, err := w.settings.SetDynamicRouteLifetime(lifetime)
			if err != nil {
				writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			w.ros.SetDynamicRouteLifetime(next.ROSDynamicRouteLifetime)
			writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "persisted": true, "settings": w.settings.View()})
			return
		}
	}
	cur := w.settings.Get()
	cur.ROSMode = normalizeROSMode(body.ROSMode)
	if body.ROSUseBinaryAPI != nil {
		cur.ROSUseBinaryAPI = *body.ROSUseBinaryAPI
	}
	if body.ROSDynamicTimeout != nil {
		cur.ROSDynamicTimeout = *body.ROSDynamicTimeout
	}
	if body.ROSDynamicRouteLifetime != nil {
		cur.ROSDynamicRouteLifetime = *body.ROSDynamicRouteLifetime
	}
	if body.ROSSyncPolicyCIDRs != nil {
		cur.ROSSyncPolicyCIDRs = *body.ROSSyncPolicyCIDRs
	}
	if body.ROSStaticPrefixLimit != nil {
		cur.ROSStaticPrefixLimit = *body.ROSStaticPrefixLimit
	}
	if body.ROSBGPLocalAS != nil {
		cur.ROSBGPLocalAS = *body.ROSBGPLocalAS
	}
	if body.ROSBGPRemoteAS != nil {
		cur.ROSBGPRemoteAS = *body.ROSBGPRemoteAS
	}
	if body.ROSBGPPeerIP != nil {
		cur.ROSBGPPeerIP = *body.ROSBGPPeerIP
	}
	if body.ROSBGPRouteTable != nil {
		cur.ROSBGPRouteTable = *body.ROSBGPRouteTable
	}
	next, err := w.settings.Update(SettingsUpdate{AppSettings: cur})
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.ros.Configure(next)
	var applyError string
	if w.ros.Status().Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		if err := w.syncROSNowContext(ctx); err != nil {
			applyError = err.Error()
		}
		cancel()
	}
	st := w.ros.Status()
	w.logger.Logf("ROS mode saved (%s, router_verified=%v)", next.ROSMode, st.Enabled && !st.ModePending && applyError == "")
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":          applyError == "",
		"persisted":   true,
		"apply_error": applyError,
		"settings":    w.settings.View(),
		"ros":         st,
		"cli_script":  BuildROSSchemaCLIScript(next, st.GatewayIP, next.ROSBGPPeerIP, w.ros.bgpImportRule(next.ROSBGPLocalAS)),
	})
}

func (w *WebServer) handleROSCleanup(rw http.ResponseWriter, r *http.Request) {
	if w.ros == nil || !w.ros.Status().Enabled {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "ROS_URL and ROS_USER are not configured"})
		return
	}
	routesDel, dnsDel, err := w.ros.CleanupManagedContext(r.Context())
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error(), "routes_deleted": routesDel, "dns_deleted": dnsDel})
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":             true,
		"routes_deleted": routesDel,
		"dns_deleted":    dnsDel,
		"ros":            w.ros.Status(),
	})
}

func (w *WebServer) handleGetSettings(rw http.ResponseWriter, _ *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	writeJSON(rw, http.StatusOK, w.settings.View())
}

func (w *WebServer) handleSaveSettings(rw http.ResponseWriter, r *http.Request) {
	if w.settings == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "settings store unavailable"})
		return
	}
	var upd SettingsUpdate
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&upd); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(upd.GeoSiteURL) != "" {
		if err := validateHTTPURL(upd.GeoSiteURL); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный geosite_url: " + err.Error()})
			return
		}
	}
	if strings.TrimSpace(upd.GeoIPURL) != "" {
		if err := validateHTTPURL(upd.GeoIPURL); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный geoip_url: " + err.Error()})
			return
		}
	}
	if strings.TrimSpace(upd.TGAPIURL) != "" {
		if err := validateHTTPURL(upd.TGAPIURL); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный tg_api_url: " + err.Error()})
			return
		}
	}
	if strings.TrimSpace(upd.ROSURL) != "" {
		if errMsg := validateROSBaseURL(normalizeROSBaseURL(upd.ROSURL)); errMsg != "" {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "некорректный ros_url: " + errMsg})
			return
		}
	}
	switch upd.ROSAddressListSync {
	case "", rosAddrListSyncRSC, rosAddrListSyncPaused, rosAddrListSyncAPI:
	default:
		writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "ros_address_list_sync must be rsc, paused or api"})
		return
	}
	if upd.ROSDynamicRouteLifetime != "" {
		if _, ok := parseROSDynamicRouteLifetime(upd.ROSDynamicRouteLifetime); !ok {
			writeJSON(rw, http.StatusBadRequest, map[string]string{"error": rosDynamicRouteLifetimeError})
			return
		}
	}
	prev := w.settings.Get()
	next, err := w.settings.Update(upd)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	prevWithLifetime := prev
	prevWithLifetime.ROSDynamicRouteLifetime = next.ROSDynamicRouteLifetime
	if prev.ROSDynamicRouteLifetime != next.ROSDynamicRouteLifetime && reflect.DeepEqual(prevWithLifetime, next) {
		if w.ros != nil {
			w.ros.SetDynamicRouteLifetime(next.ROSDynamicRouteLifetime)
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "settings": w.settings.View()})
		return
	}

	w.mgr.SetRuntimeOptions(next.AutoRoute, next.KillSwitch, next.MultiTunnel)
	w.mgr.SetAllowHooks(next.AllowConfigHooks)
	w.mgr.SetTunnelPlan(next.TunnelOrder, next.DisabledConfigs)
	if w.dns != nil {
		w.dns.ConfigureFromSettings(next)
	}
	if w.ros != nil {
		w.ros.Configure(next)
		if w.ros.Status().Enabled {
			go func() {
				_ = w.syncROSNow()
			}()
		}
	}
	var applyErr string
	if prev.AutoRoute != next.AutoRoute || prev.MultiTunnel != next.MultiTunnel || prev.KillSwitch != next.KillSwitch {
		if err := w.mgr.RestartAll(); err != nil {
			applyErr = err.Error()
		}
	} else if w.policy != nil {
		if err := w.policy.ApplyRouting(); err != nil {
			applyErr = err.Error()
		}
	}
	if w.failover != nil {
		w.failover.Wake()
	}
	if w.tg != nil {
		w.tg.WakeBot()
		w.tg.Notify(TGKindConfig, "settings", "Настройки сохранены",
			fmt.Sprintf("policy=<code>%s</code>, failover=<code>%s</code>, multi=%v, ros=<code>%s</code>",
				html.EscapeString(next.DefaultPolicy), html.EscapeString(next.FailoverMode), next.MultiTunnel, html.EscapeString(next.ROSMode)))
	}
	w.logger.Logf("Settings updated (default_policy=%s, ros_mode=%s, auto_route=%v, kill_switch=%v, multi=%v, failover=%s/%s)",
		next.DefaultPolicy, next.ROSMode, next.AutoRoute, next.KillSwitch, next.MultiTunnel, next.FailoverMode, next.FailoverTrigger)
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":          applyErr == "",
		"apply_error": applyErr,
		"settings":    w.settings.View(),
	})
}

func (w *WebServer) handleGetRules(rw http.ResponseWriter, _ *http.Request) {
	if w.policy == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "policy engine unavailable"})
		return
	}
	raw, rules := w.policy.RawAndRules()
	resp := map[string]any{
		"raw":   raw,
		"rules": rules,
		"stats": w.policy.Stats(),
		"geo":   w.geo.Status(),
	}
	if plan := w.rosPrefixPlanPayload(); plan != nil {
		resp["ros_prefix_plan"] = plan
	}
	if wcs := w.wildcardStatsPayload(); len(wcs) > 0 {
		resp["wildcard_stats"] = wcs
	}
	writeJSON(rw, http.StatusOK, resp)
}

func (w *WebServer) handleSaveRules(rw http.ResponseWriter, r *http.Request) {
	if w.policy == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "policy engine unavailable"})
		return
	}
	var body struct {
		Raw           string `json:"raw"`
		DefaultPolicy string `json:"default_policy,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.DefaultPolicy != "" && w.settings != nil {
		cur := w.settings.Get()
		cur.DefaultPolicy = body.DefaultPolicy
		if _, err := w.settings.Update(SettingsUpdate{AppSettings: cur}); err != nil {
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	rules, err := w.policy.SaveRules(body.Raw)
	if err != nil {
		writeJSON(rw, http.StatusOK, map[string]any{
			"ok":          false,
			"apply_error": err.Error(),
			"rules":       rules,
			"stats":       w.policy.Stats(),
		})
		return
	}
	resp := map[string]any{
		"ok":    true,
		"rules": rules,
		"stats": w.policy.Stats(),
		"geo":   w.geo.Status(),
	}
	if w.ros != nil {
		ros := w.ros.Status()
		if ros.Mode == ROSModeAddressList && ros.AddressListSync == rosAddrListSyncRSC {
			// A saved policy has its own lifetime. A slow RouterOS read must
			// not be cancelled by the WebUI deadline for saving the rules.
			w.ros.OnPolicyChanged()
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 22*time.Second)
			if err := w.ros.OnPolicyChangedSyncContext(ctx, w.mgr); err != nil {
				resp["ros_apply_error"] = err.Error()
			}
			cancel()
		}
		resp["ros"] = w.ros.Status()
	}
	if plan := w.rosPrefixPlanPayload(); plan != nil {
		resp["ros_prefix_plan"] = plan
	}
	if wcs := w.wildcardStatsPayload(); len(wcs) > 0 {
		resp["wildcard_stats"] = wcs
	}
	writeJSON(rw, http.StatusOK, resp)
}

type ruleTestDNSObservation struct {
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	Rule      string    `json:"rule"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

func (w *WebServer) handleTestRule(rw http.ResponseWriter, r *http.Request) {
	if w.policy == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "policy engine unavailable"})
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	addr, err := netip.ParseAddr(q)
	matchQuery := q
	if err != nil {
		if prefix, err := netip.ParsePrefix(q); err == nil && prefix.Addr().Is4() && prefix.Bits() == 32 {
			addr = prefix.Addr()
			matchQuery = addr.String()
		}
	}
	resp := struct {
		MatchResult
		RouterOSDNS *ruleTestDNSObservation `json:"routeros_dns,omitempty"`
	}{MatchResult: w.policy.TestQuery(matchQuery)}
	resp.Query = q
	if addr.Is4() && w.ros != nil {
		if entry, ok := w.ros.dynStore.lookupDNSRoute(addr); ok && entry.Domain != "" {
			source := ruleTestDNSObservation{Name: entry.Domain, Address: addr.String(), Rule: entry.Rule, State: "pending"}
			if entry.DNSExpiresAt.IsZero() {
				source.State = "learned"
				source.ExpiresAt = entry.ExpiresAt
			}
			resp.RouterOSDNS = &source
		}
	}
	writeJSON(rw, http.StatusOK, resp)
}

func (w *WebServer) handleGeoStatus(rw http.ResponseWriter, _ *http.Request) {
	if w.geo == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "geo store unavailable"})
		return
	}
	writeJSON(rw, http.StatusOK, w.geo.Status())
}

func (w *WebServer) handleGeoUpdate(rw http.ResponseWriter, r *http.Request) {
	if w.geo == nil || w.settings == nil || w.policy == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "geo subsystem unavailable"})
		return
	}
	var body struct {
		GeoSiteURL string `json:"geosite_url,omitempty"`
		GeoIPURL   string `json:"geoip_url,omitempty"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body)
	}
	cur := w.settings.Get()
	changed := false
	if strings.TrimSpace(body.GeoSiteURL) != "" && body.GeoSiteURL != cur.GeoSiteURL {
		cur.GeoSiteURL = strings.TrimSpace(body.GeoSiteURL)
		changed = true
	}
	if strings.TrimSpace(body.GeoIPURL) != "" && body.GeoIPURL != cur.GeoIPURL {
		cur.GeoIPURL = strings.TrimSpace(body.GeoIPURL)
		changed = true
	}
	if changed {
		cur, _ = w.settings.Update(SettingsUpdate{AppSettings: cur})
	}
	sites, ips := w.policy.NeededGeoCategories()
	dlErr := w.geo.DownloadAndReload(cur.GeoSiteURL, cur.GeoIPURL, sites, ips)
	applyErr := w.policy.ApplyRouting()
	if w.ros != nil {
		w.ros.OnPolicyChanged()
	}
	var errMsg string
	if dlErr != nil {
		errMsg = dlErr.Error()
	} else if applyErr != nil {
		errMsg = applyErr.Error()
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"ok":    errMsg == "",
		"error": errMsg,
		"geo":   w.geo.Status(),
		"stats": w.policy.Stats(),
	})
}

func (w *WebServer) handleTermExec(rw http.ResponseWriter, r *http.Request) {
	if !w.isTermEnabled() {
		writeJSON(rw, http.StatusForbidden, map[string]string{"error": "Web-терминал отключён политикой безопасности (включите в Настройках или установите TERM_ENABLE=on)"})
		return
	}
	if w.term == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "terminal runner unavailable"})
		return
	}
	var body struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	rw.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache, no-store")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(rw)
	enc := json.NewEncoder(rw)
	w.term.ExecStream(r.Context(), body.Command, body.Cwd, func(ev TermEvent) {
		_ = enc.Encode(ev)
		_ = rc.Flush()
	})
}

func (w *WebServer) handleTermKill(rw http.ResponseWriter, r *http.Request) {
	if !w.isTermEnabled() {
		writeJSON(rw, http.StatusForbidden, map[string]string{"error": "Web-терминал отключён политикой безопасности (включите в Настройках или установите TERM_ENABLE=on)"})
		return
	}
	if w.term == nil {
		writeJSON(rw, http.StatusServiceUnavailable, map[string]string{"error": "terminal runner unavailable"})
		return
	}
	var body struct {
		ExecID string `json:"exec_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	killed := w.term.Kill(strings.TrimSpace(body.ExecID))
	writeJSON(rw, http.StatusOK, map[string]any{"ok": killed})
}
