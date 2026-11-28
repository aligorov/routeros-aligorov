package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTunnelCatalogImportsOnceAndUsesPrivateRuntimeCopy(t *testing.T) {
	dir, runtime := t.TempDir(), t.TempDir()
	const original = "[Interface]\nAddress = fd00::2/128\nPrivateKey = old\n"
	const updated = "[Interface]\nAddress = fd00::3/128\nPrivateKey = new\n"
	const oldRules = "DIRECT,domain:old.example\n"
	const newRules = "DROP,domain:new.example\n"
	for name, content := range map[string]string{"office.conf": original, ".active": "office.conf\n", "rules.conf": oldRules} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	logger := NewRingLogger(10)
	manager := NewTunnelManager(dir, runtime, "", false, false, logger)
	manager.runCmdFn = func(context.Context, string, ...string) (string, error) { return "", nil }
	manager.ipCmdFn = func(...string) error { return nil }
	policy := NewPolicyEngine(dir, nil, NewGeoStore(dir, logger), manager, logger)
	if err := policy.LoadAndInit(); err != nil {
		t.Fatal(err)
	}
	if !policy.hasIPv6Config() || manager.GetActiveConfig() != "office.conf" {
		t.Fatal("missing imported profile or selection")
	}
	if raw, _ := policy.RawAndRules(); raw != oldRules {
		t.Fatal("legacy policy was not imported")
	}
	if err := manager.SaveConfig("office.conf", updated); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.SaveRules(newRules); err != nil {
		t.Fatal(err)
	}
	if err := manager.StartAll(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(runtime, "office.conf")
	rendered, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(rendered), "PrivateKey = new") {
		t.Fatalf("runtime copy does not use the current database profile: %v", err)
	}
	if stat, err := os.Stat(path); err != nil || stat.Mode().Perm() != 0600 {
		t.Fatalf("runtime profile is not private: %v", err)
	}
	if err := manager.DeleteConfig("office.conf"); err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]string{"office.conf": original, "rules.conf": oldRules} {
		if raw, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(raw) != expected {
			t.Fatalf("legacy %s was modified: %v", name, err)
		}
	}
	fresh := NewTunnelManager(dir, runtime, "", false, false, logger)
	if _, err := fresh.ReadConfig("office.conf"); !errors.Is(err, os.ErrNotExist) || fresh.GetActiveConfig() != "" {
		t.Fatalf("deleted legacy profile was reimported: %v", err)
	}
	if err := policy.LoadAndInit(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := policy.RawAndRules(); raw != newRules {
		t.Fatal("legacy file replaced the stored policy")
	}
}

func TestTunnelCatalogMigrationRollsBackAndCanRetry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "first.conf")
	if err := os.WriteFile(p, []byte("[Interface]\nPrivateKey = test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "last.conf")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	manager := NewTunnelManager(dir, t.TempDir(), "", false, false, NewRingLogger(10))
	if err := manager.MigrateProfiles(); err == nil {
		t.Fatal("expected migration to reject a symbolic link")
	}
	if err := withConfigDB(dir, func(db *sql.DB) error {
		var tables int
		if err := db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name IN ('tunnel_state','tunnel_profiles')").Scan(&tables); err != nil {
			return err
		}
		if tables != 0 {
			t.Fatal("incomplete migration remained in the database")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ReadConfig("first.conf"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentMigrationPreservesWritesAndDeletedSelection(t *testing.T) {
	dir, run := t.TempDir(), t.TempDir()
	content := "[Interface]\nPrivateKey = fixture\n"
	if err := os.WriteFile(filepath.Join(dir, "old.conf"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	manager := NewTunnelManager(dir, run, "", false, false, NewRingLogger(10))
	start := make(chan struct{})
	results := make(chan error, 8)
	for i := 0; i < cap(results); i++ {
		go func() {
			<-start
			results <- manager.SaveConfig(fmt.Sprintf("new%d.conf", i), content)
		}()
	}
	close(start)
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if profiles, err := manager.ListConfigs(); err != nil || len(profiles) != cap(results)+1 {
		t.Fatalf("lost profiles during concurrent migration: count=%d err=%v", len(profiles), err)
	}
	if err := manager.SetActiveConfig("old.conf"); err != nil {
		t.Fatal(err)
	}
	go func() { results <- manager.SetActiveConfig("old.conf") }()
	if err := manager.DeleteConfig("old.conf"); err != nil {
		t.Fatal(err)
	}
	if err := <-results; err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if manager.GetActiveConfig() != "" {
		t.Fatal("concurrent selection resurrected a deleted profile")
	}
}
