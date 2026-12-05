package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFullBackupExportAndRestoreCycle(t *testing.T) {
	dir1 := t.TempDir()
	logger := NewRingLogger(50)
	previousStartup := startupOptions.Load()
	t.Cleanup(func() { startupOptions.Store(previousStartup) })

	// Seed startup options, settings, web auth, subscriptions
	if err := importOptions(dir1, strings.NewReader(`{"UI_LISTEN":":8090","AWG_ENABLE_IPV6":"off"}`), true); err != nil {
		t.Fatal(err)
	}
	if err := loadStartup(dir1); err != nil {
		t.Fatal(err)
	}
	st1, err := NewSettingsStore(dir1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st1.SetWebAuth("ops", "SecretPass123!"); err != nil {
		t.Fatal(err)
	}
	s := st1.Get()
	s.ROSURL = "http://172.19.0.1"
	s.ROSUser = "rosuser"
	s.ROSPass = "rosSecretPass"
	s.ROSMode = ROSModeAddressList
	s.ROSSyncDomains = true
	s.TGBotToken = "12345:TG_SECRET"
	s.TGChatID = "-100999"
	s.Subscriptions = map[string]SubscriptionConfig{
		"main.conf": {Token: "awg_tok_secret", APIPort: 8443, AutoUpdate: true, IntervalMin: 30},
	}
	if _, err := st1.Update(SettingsUpdate{AppSettings: s}); err != nil {
		t.Fatal(err)
	}

	// Seed tunnels & active selection & rules & domains
	mgr1 := NewTunnelManager(dir1, filepath.Join(dir1, "run"), "", false, false, logger)
	if err := mgr1.MigrateProfiles(); err != nil {
		t.Fatal(err)
	}
	confMain := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nPresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
	confNL := "[Interface]\nPrivateKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=\nEndpoint = 5.6.7.8:51820\nAllowedIPs = 0.0.0.0/0\n"
	if err := mgr1.SaveConfig("main.conf", confMain); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.SaveConfig("nl.conf", confNL); err != nil {
		t.Fatal(err)
	}
	if err := mgr1.SetActiveConfig("nl.conf"); err != nil {
		t.Fatal(err)
	}

	geo1 := NewGeoStore(dir1, logger)
	pol1 := NewPolicyEngine(dir1, st1, geo1, mgr1, logger)
	if _, err := pol1.SaveRules("DIRECT,geosite:ru\nPROXY,*.pionex.com,Pionex\n"); err != nil {
		t.Fatal(err)
	}

	ros1 := NewROSClient(dir1, logger)
	defer ros1.Close()
	if err := ros1.SaveDomains("pionex.com\nopenai.com\n"); err != nil {
		t.Fatal(err)
	}
	ros1.dynStore.Record([]netip.Addr{netip.MustParseAddr("104.18.10.1")}, "api.pionex.com", "wildcard:*.pionex.com", time.Hour)
	ros1.FlushDynStore()

	disc1 := NewDomainDiscoverer(dir1, geo1, pol1, mgr1, nil, logger)
	disc1.mu.Lock()
	disc1.buckets["root:pionex.com"] = discoveryCacheBucket{
		Domains:   []string{"api.pionex.com", "ws.pionex.com"},
		Sources:   []string{"ct"},
		UpdatedAt: time.Now().UTC(),
	}
	disc1.saveCacheLocked()
	disc1.mu.Unlock()

	subMgr1 := NewSubscriptionManager(st1, mgr1, nil, logger)
	vf1 := NewVPSFleetManager(dir1, st1, mgr1, subMgr1, nil, logger)
	vf1.mu.Lock()
	vf1.state = vpsFleetDisk{
		Servers:  []VPSServer{{ID: "vps1", Name: "NL-1", APIHost: "nl.example", APIPort: 8443, UseHTTPS: true, AdminToken: "adm_secret_1"}},
		Clients:  []FleetClient{{ID: "fc1", VPSID: "vps1", ClientName: "alice", SubToken: "tok_alice"}},
		Contacts: []TGContact{{ID: "c1", Name: "Alice", ChatID: "123456"}},
	}
	if err := vf1.saveLocked(); err != nil {
		vf1.mu.Unlock()
		t.Fatal(err)
	}
	vf1.mu.Unlock()

	// 1. Export FULL backup with secrets & caches
	bFull, rawFull, err := ExportFullBackup(dir1, BackupExportOptions{IncludeSecrets: true, IncludeCaches: true})
	if err != nil {
		t.Fatalf("ExportFullBackup failed: %v", err)
	}
	if bFull.Format != backupFormat || len(bFull.Profiles) != 2 || bFull.ActiveProfile != "nl.conf" {
		t.Fatalf("unexpected exported backup header: %+v", bFull)
	}
	if !bytes.Contains(rawFull, []byte("rosSecretPass")) || !bytes.Contains(rawFull, []byte("12345:TG_SECRET")) || !bytes.Contains(rawFull, []byte("adm_secret_1")) {
		t.Fatalf("expected full export to contain secrets")
	}

	// 2. Restore into brand new volume dir2
	dir2 := t.TempDir()
	sum, nextSt, err := ValidateAndImportBackup(dir2, rawFull, BackupImportOptions{RequireWebAuth: true})
	if err != nil {
		t.Fatalf("ValidateAndImportBackup failed: %v", err)
	}
	if !sum.OK || sum.ProfilesCount != 2 || sum.ActiveProfile != "nl.conf" || sum.VPSServersCount != 1 || sum.VPSClientsCount != 1 || sum.TGContactsCount != 1 || sum.DynEntriesCount != 1 {
		t.Fatalf("unexpected restore summary: %+v", sum)
	}
	if nextSt.ROSPass != "rosSecretPass" || nextSt.TGBotToken != "12345:TG_SECRET" || nextSt.UIUser != "ops" || nextSt.UIPassHash == "" {
		t.Fatalf("restored settings missing secrets/auth: %+v", nextSt)
	}
	mgr2 := NewTunnelManager(dir2, filepath.Join(dir2, "run"), "", false, false, logger)
	if mgr2.GetActiveConfig() != "nl.conf" {
		t.Fatalf("expected active profile nl.conf in dir2, got %q", mgr2.GetActiveConfig())
	}
	gotMain, err := mgr2.ReadConfig("main.conf")
	if err != nil || gotMain != confMain {
		t.Fatalf("restored main.conf mismatch: err=%v content=%q", err, gotMain)
	}
	geo2 := NewGeoStore(dir2, logger)
	pol2 := NewPolicyEngine(dir2, nil, geo2, mgr2, logger)
	if err := pol2.LoadAndInit(); err != nil {
		t.Fatal(err)
	}
	if act, by := pol2.MatchDomain("api.pionex.com"); act != ActionProxy || by != "wildcard:*.pionex.com" {
		t.Fatalf("restored policy match failed: act=%s by=%q", act, by)
	}
	vf2 := NewVPSFleetManager(dir2, nil, mgr2, nil, nil, logger)
	if err := vf2.loadErr; err != nil || len(vf2.state.Servers) != 1 || vf2.state.Servers[0].AdminToken != "adm_secret_1" || len(vf2.state.Clients) != 1 || len(vf2.state.Contacts) != 1 {
		t.Fatalf("restored VPSFleet mismatch: err=%v state=%+v", vf2.loadErr, vf2.state)
	}
	if _, err := os.Stat(filepath.Join(dir2, "ros-dynamic.json")); err != nil {
		t.Fatalf("expected ros-dynamic.json restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, wildcardCacheFile)); err != nil {
		t.Fatalf("expected wildcard-cache.json restored: %v", err)
	}

	// 3. Export SANITIZED backup (without secrets) and ensure re-import into dir1 preserves existing secrets!
	bRedacted, rawRedacted, err := ExportFullBackup(dir1, BackupExportOptions{IncludeSecrets: false, IncludeCaches: false})
	if err != nil {
		t.Fatal(err)
	}
	if bRedacted.IncludesSecrets || bytes.Contains(rawRedacted, []byte("rosSecretPass")) || bytes.Contains(rawRedacted, []byte("12345:TG_SECRET")) || bytes.Contains(rawRedacted, []byte("adm_secret_1")) || bytes.Contains(rawRedacted, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")) {
		t.Fatalf("sanitized backup leaked secret data: %s", string(rawRedacted))
	}
	_, nextStRedacted, err := ValidateAndImportBackup(dir1, rawRedacted, BackupImportOptions{PreserveWebAuth: true})
	if err != nil {
		t.Fatalf("importing sanitized backup into dir1 failed: %v", err)
	}
	if nextStRedacted.ROSPass != "rosSecretPass" || nextStRedacted.TGBotToken != "12345:TG_SECRET" || nextStRedacted.UIPassHash == "" {
		t.Fatal("expected existing settings secrets to be preserved")
	}
	if got, err := mgr1.ReadConfig("main.conf"); err != nil || got != confMain {
		t.Fatalf("redacted import into original volume changed tunnel keys: %v", err)
	}

	emptyDir := t.TempDir()
	_, restored, err := ValidateAndImportBackup(emptyDir, rawRedacted, BackupImportOptions{
		RequireWebAuth: true, FallbackWebPass: "StandalonePassword",
	})
	if err != nil || len(restored.DisabledConfigs) != 2 {
		t.Fatalf("expected both incomplete profiles to be disabled: %v, %v", restored.DisabledConfigs, err)
	}
}

func TestWebBackupEndpointsAndFirstRunRestore(t *testing.T) {
	logger := NewRingLogger(50)

	// Build source backup JSON with known WebUI password ("RestoredPass99")
	srcDir := t.TempDir()
	stSrc, _ := NewSettingsStore(srcDir)
	if _, err := stSrc.SetWebAuth("admin", "RestoredPass99"); err != nil {
		t.Fatal(err)
	}
	s := stSrc.Get()
	s.TGBotToken = "999:TG"
	s.TGChatID = "555"
	_, _ = stSrc.Update(SettingsUpdate{AppSettings: s})
	mgrSrc := NewTunnelManager(srcDir, filepath.Join(srcDir, "run"), "", false, false, logger)
	_ = mgrSrc.MigrateProfiles()
	_ = mgrSrc.SaveConfig("work.conf", "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.7.0.2/32\n")
	_ = mgrSrc.SetActiveConfig("work.conf")
	polSrc := NewPolicyEngine(srcDir, stSrc, NewGeoStore(srcDir, logger), mgrSrc, logger)
	_, _ = polSrc.SaveRules("PROXY,*.pionex.com\n")
	_, backupBytes, err := ExportFullBackup(srcDir, BackupExportOptions{IncludeSecrets: true, IncludeCaches: true})
	if err != nil {
		t.Fatal(err)
	}

	// Boot a fresh unconfigured WebServer (needsSetup == true)
	dstDir := t.TempDir()
	stDst, _ := NewSettingsStore(dstDir)
	geoDst := NewGeoStore(dstDir, logger)
	mgrDst := NewTunnelManager(dstDir, filepath.Join(dstDir, "run"), "", false, false, logger)
	mgrDst.runCmdFn = func(_ context.Context, _ string, _ ...string) (string, error) { return "", nil }
	mgrDst.ipCmdFn = func(_ ...string) error { return nil }
	defer mgrDst.StopAll()
	_ = mgrDst.MigrateProfiles()
	polDst := NewPolicyEngine(dstDir, stDst, geoDst, mgrDst, logger)
	_ = polDst.LoadAndInit()
	rosDst := NewROSClient(dstDir, logger)
	defer rosDst.Close()
	tgDst := NewTGNotifier(stDst, mgrDst, logger)
	var sentMethod string
	tgDst.sendMethodFn = func(_ context.Context, _, _, _, method, _ string, _ []byte) (int, []byte, error) {
		sentMethod = method
		return 200, []byte(`{"ok":true}`), nil
	}

	ws := NewWebServer(":0", mgrDst, nil, rosDst, stDst, geoDst, polDst, logger)
	ws.SetIntegrations(nil, tgDst)
	mux := ws.Handler()

	// 1. First-run restore succeeds without prior login and sets cookie
	req := httptest.NewRequest(http.MethodPost, "/api/auth/restore-backup", bytes.NewReader(backupBytes))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first-run restore failed: %d %s", rec.Code, rec.Body.String())
	}
	var restoreResp struct {
		OK      bool                `json:"ok"`
		User    string              `json:"user"`
		Summary BackupImportSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &restoreResp); err != nil {
		t.Fatal(err)
	}
	if !restoreResp.OK || restoreResp.User != "admin" || restoreResp.Summary.ProfilesCount != 1 {
		t.Fatalf("unexpected first-run restore response: %+v", restoreResp)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie issued after restore")
	}

	// Verify restored tunnel + rule are live in memory immediately!
	if act, by := polDst.MatchDomain("ws.pionex.com"); act != ActionProxy || by != "wildcard:*.pionex.com" {
		t.Fatalf("expected live reloaded wildcard rule after restore, got act=%s by=%q", act, by)
	}
	if mgrDst.GetActiveConfig() != "work.conf" {
		t.Fatalf("expected active config work.conf after restore, got %q", mgrDst.GetActiveConfig())
	}

	// 2. Subsequent unauthenticated call to /api/auth/restore-backup must be rejected (409)
	reqAgain := httptest.NewRequest(http.MethodPost, "/api/auth/restore-backup", bytes.NewReader(backupBytes))
	recAgain := httptest.NewRecorder()
	mux.ServeHTTP(recAgain, reqAgain)
	if recAgain.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on second /api/auth/restore-backup, got %d", recAgain.Code)
	}

	// 3. Authenticated export + telegram send + invalid import rejection
	expReq := httptest.NewRequest(http.MethodGet, "/api/backup/export?download=1", nil)
	expReq.AddCookie(cookies[0])
	expRec := httptest.NewRecorder()
	mux.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Header().Get("Content-Disposition"), "amneziawg-backup-") {
		t.Fatalf("export failed: %d hdr=%q", expRec.Code, expRec.Header().Get("Content-Disposition"))
	}

	tgReq := httptest.NewRequest(http.MethodPost, "/api/backup/telegram", nil)
	tgReq.AddCookie(cookies[0])
	tgRec := httptest.NewRecorder()
	mux.ServeHTTP(tgRec, tgReq)
	if tgRec.Code != http.StatusOK || sentMethod != "sendDocument" {
		t.Fatalf("telegram backup failed: %d method=%q body=%s", tgRec.Code, sentMethod, tgRec.Body.String())
	}

	badReq := httptest.NewRequest(http.MethodPost, "/api/backup/import", strings.NewReader(`{"format":"wrong"}`))
	badReq.AddCookie(cookies[0])
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 BadRequest for invalid backup format, got %d", badRec.Code)
	}
	// Ensure bad import didn't wipe existing work.conf
	if mgrDst.GetActiveConfig() != "work.conf" {
		t.Fatalf("bad import corrupted existing active profile!")
	}
}
