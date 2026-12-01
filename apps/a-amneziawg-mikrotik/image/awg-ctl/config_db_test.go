package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setTestConfig(t *testing.T, key, value string) {
	t.Helper()
	prev := startupOptions.Load()
	options := map[string]string{}
	if prev != nil {
		for k, v := range *prev {
			options[k] = v
		}
	}
	if value == "" {
		delete(options, key)
	} else {
		options[key] = value
	}
	raw, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err = writeConfigRecord(dir, "startup", raw); err != nil {
		t.Fatal(err)
	}
	if err = loadStartup(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { startupOptions.Store(prev) })
}

func setTestWebPassword(t *testing.T, w *WebServer, password string) {
	t.Helper()
	if w.settings == nil {
		st, err := NewSettingsStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		w.settings = st
	}
	if _, err := w.settings.SetWebAuth("admin", password); err != nil {
		t.Fatal(err)
	}
}

func TestImportLegacySettingsAndBootstrapPassword(t *testing.T) {
	dir := t.TempDir()
	previous := startupOptions.Load()
	t.Cleanup(func() { startupOptions.Store(previous) })
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"default_policy":"direct","ui_user":"operator","ros_user":"managed","ros_url":"https://router.example"}`), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := migrationState(dir)
	if err != nil || state != "pending" {
		t.Fatalf("expected pending, got %q: %v", state, err)
	}
	if err = importOptions(dir, strings.NewReader(`{"UI_PASSWORD":"test-password","ROS_USER":"old-default","UI_LISTEN":":8099","TERM_ENABLE":"off"}`), true); err != nil {
		t.Fatal(err)
	}
	if err = loadStartup(dir); err != nil {
		t.Fatal(err)
	}
	st, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := st.Get()
	if !VerifyPasswordHash(got.UIPassHash, "test-password") || got.UIUser != "operator" || got.DefaultPolicy != "direct" || got.ROSUser != "managed" || got.ROSMode != ROSModeManual {
		t.Fatal("legacy configuration or initial password not imported")
	}
	raw, _, err := readConfigRecord(dir, "startup")
	if err != nil || strings.Contains(string(raw), "PASSWORD") || strings.Contains(string(raw), "ROS_USER") {
		t.Fatal("initial credentials remained in startup options")
	}
	if err = importOptions(dir, strings.NewReader(`{"UI_LISTEN":":bad"}`), false); err == nil {
		t.Fatal("invalid listener accepted")
	}
	if err = importOptions(dir, strings.NewReader(`{"UI_LISTEN":":9999"}`), false); err != nil {
		t.Fatal(err)
	}
	if err = importOptions(dir, strings.NewReader(`{}`), true); err == nil {
		t.Fatal("repeat initial import accepted")
	}
	if err = os.WriteFile(filepath.Join(dir, "settings.json"), []byte("invalid after migration"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = loadStartup(dir); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewSettingsStore(dir)
	if err != nil || !VerifyPasswordHash(reloaded.Get().UIPassHash, "test-password") || configValue("UI_LISTEN", "") != ":9999" {
		t.Fatalf("restart lost operator settings: %v", err)
	}
}

func TestInvalidLegacySettingsLeaveDatabaseRetryable(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(legacy, []byte("null\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSettingsStore(dir); err == nil {
		t.Fatal("accepted corrupt legacy settings")
	}
	if _, exists, err := readConfigRecord(dir, "settings"); exists || err != nil {
		t.Fatalf("invalid import committed: %v", err)
	}
	if err := os.WriteFile(legacy, []byte(`{"ui_user":"restored"}`), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := NewSettingsStore(dir)
	if err != nil || store.Get().UIUser != "restored" {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestAutoImportEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"ui_user":"legacy-admin","ui_password_hash":"existing-hash"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if state, err := migrationState(dir); err != nil || state != "pending" {
		t.Fatalf("expected pending before autoImportEnv, got %q: %v", state, err)
	}

	t.Setenv("AWG_LAN_IFACE", "eth1")
	t.Setenv("UI_PASSWORD", "new-secret")
	t.Setenv("UNRELATED_VAR", "ignored")
	if err := autoImportEnv(dir); err != nil {
		t.Fatalf("autoImportEnv legacy: %v", err)
	}
	if state, err := migrationState(dir); err != nil || state != "ready" {
		t.Fatalf("expected ready after autoImportEnv, got %q: %v", state, err)
	}

	// Existing settings.json password hash must be preserved while startup lane override applies.
	prev := startupOptions.Load()
	t.Cleanup(func() { startupOptions.Store(prev) })
	if err := loadStartup(dir); err != nil {
		t.Fatalf("loadStartup: %v", err)
	}
	store, err := NewSettingsStore(dir)
	if err != nil {
		t.Fatalf("NewSettingsStore after autoImportEnv: %v", err)
	}
	if store.Get().UIUser != "legacy-admin" {
		t.Fatalf("expected legacy ui_user preserved, got %q", store.Get().UIUser)
	}
	if err := loadStartup(dir); err != nil {
		t.Fatalf("loadStartup post-settings: %v", err)
	}
	if got := configValue("AWG_LAN_IFACE", "eth0"); got != "eth1" {
		t.Fatalf("expected AWG_LAN_IFACE eth1, got %q", got)
	}
	if got := configValue("UNRELATED_VAR", ""); got != "" {
		t.Fatalf("unrelated env leaked into startup: %q", got)
	}

	// Second call when already initialized must be a no-op.
	t.Setenv("AWG_LAN_IFACE", "eth9")
	if err := autoImportEnv(dir); err != nil {
		t.Fatalf("autoImportEnv repeat: %v", err)
	}
	if err := loadStartup(dir); err != nil {
		t.Fatalf("loadStartup repeat: %v", err)
	}
	if got := configValue("AWG_LAN_IFACE", "eth0"); got != "eth1" {
		t.Fatalf("autoImportEnv overwrote existing startup: got %q", got)
	}
}

func TestAutoImportEnvEmptyLegacyVolume(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tun0.conf"), []byte("[Interface]\nPrivateKey = x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := autoImportEnv(dir); err != nil {
		t.Fatalf("autoImportEnv empty env: %v", err)
	}
	if state, err := migrationState(dir); err != nil || state != "ready" {
		t.Fatalf("expected ready after empty-env autoImportEnv, got %q: %v", state, err)
	}
}
