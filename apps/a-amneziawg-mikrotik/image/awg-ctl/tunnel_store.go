package main

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// withTunnelDB imports the previous volume layout once. Schema, profiles, selection
// and rules commit together. Keeping the old files intact also permits rollback.
func withTunnelDB(dir string, fn func(*sql.DB) error) error {
	return withConfigDB(dir, func(db *sql.DB) error {
		var ready bool
		if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='tunnel_state')").Scan(&ready); err != nil {
			return err
		}
		if !ready {
			if err := migrateTunnelFiles(dir, db); err != nil {
				return err
			}
		}
		return fn(db)
	})
}

func migrateTunnelFiles(dir string, db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS tunnel_profiles (name TEXT PRIMARY KEY, content TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS tunnel_state (
			id INTEGER PRIMARY KEY CHECK(id = 1), active TEXT NOT NULL, rules TEXT NOT NULL
		)`); err != nil {
		return err
	}
	// A concurrent importer may have committed while this transaction waited.
	var ready bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM tunnel_state WHERE id=1)").Scan(&ready); err != nil {
		return err
	}
	if ready {
		return tx.Commit()
	}

	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	active := ""
	rules := defaultRulesTemplate
	for _, file := range files {
		name := file.Name()
		if name != ".active" && !strings.HasSuffix(name, ".conf") {
			continue
		}
		if file.IsDir() {
			if name == ".active" || name == "rules.conf" {
				return fmt.Errorf("import %s: expected a regular file", name)
			}
			continue
		}
		content, err := readLegacyTunnelFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("import %s: %w", name, err)
		}
		switch name {
		case ".active":
			active = strings.TrimSpace(content)
			continue
		case "rules.conf":
			rules = normalizeLF(content)
			if !strings.Contains(content, "[Interface]") {
				continue
			}
		}
		if !validConfNameRe.MatchString(name) {
			if !strings.Contains(content, "[Interface]") {
				continue
			}
			return fmt.Errorf("unsupported tunnel profile name %q; rename it before migration", name)
		}
		if _, err := tx.Exec("INSERT INTO tunnel_profiles(name, content) VALUES(?, ?)", name, content); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO tunnel_state(id, active, rules)
		VALUES(1, COALESCE((SELECT name FROM tunnel_profiles WHERE name=?), ''), ?)`, active, rules); err != nil {
		return err
	}
	return tx.Commit()
}

func readLegacyTunnelFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("expected a regular file")
	}
	raw, err := io.ReadAll(f)
	return string(raw), err
}

func (m *TunnelManager) MigrateProfiles() error {
	return withTunnelDB(m.srcDir, func(*sql.DB) error { return nil })
}

type storedTunnelProfile struct {
	name    string
	content string
	active  bool
}

func storedTunnelProfiles(dir string) ([]storedTunnelProfile, error) {
	var profiles []storedTunnelProfile
	err := withTunnelDB(dir, func(db *sql.DB) error {
		rows, err := db.Query(`SELECT p.name, p.content, p.name=s.active
			FROM tunnel_profiles p CROSS JOIN tunnel_state s WHERE s.id=1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var profile storedTunnelProfile
			if err := rows.Scan(&profile.name, &profile.content, &profile.active); err != nil {
				return err
			}
			profiles = append(profiles, profile)
		}
		return rows.Err()
	})
	return profiles, err
}

func deleteTunnelProfile(dir, name string) error {
	return withTunnelDB(dir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		result, err := tx.Exec("DELETE FROM tunnel_profiles WHERE name=?", name)
		if err != nil {
			return err
		}
		if err := requireTunnelProfile(result, name); err != nil {
			return err
		}
		if err := removeConfirmedProfile(tx, name); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE tunnel_state SET active='' WHERE id=1 AND active=?", name); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func requireTunnelProfile(result sql.Result, name string) error {
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return fmt.Errorf("profile %s: %w", name, os.ErrNotExist)
	}
	return err
}
