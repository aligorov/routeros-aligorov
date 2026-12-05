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

func TestStartupInitUsesOnlyDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AWG_LAN_IFACE", "from-environment")
	t.Setenv("UI_PASSWORD", "environment-password")
	for _, want := range []string{"{}", `{"AWG_LAN_IFACE":"eth1"}`} {
		if err := configCommand(dir, []string{"init"}); err != nil {
			t.Fatal(err)
		}
		raw, ok, err := readConfigRecord(dir, "startup")
		if err != nil || !ok || string(raw) != want {
			t.Fatalf("unexpected startup record %q, error %v", raw, err)
		}
		if err := importOptions(dir, strings.NewReader(`{"AWG_LAN_IFACE":"eth1"}`), false); err != nil {
			t.Fatal(err)
		}
	}
}
