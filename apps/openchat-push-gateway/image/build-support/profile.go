package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var errProviderUnavailable = errors.New("push provider unavailable")

const profilePath = "/var/lib/openchat-push/gateway-settings.db"

type gatewayProfile struct {
	Port                    int
	CapKey                  string
	APNsKey, FCMKey         string
	KeyID, TeamID, BundleID string
	Sandbox                 bool
	Timezone                string
}

func providerFile(location string, candidates []string) (string, error) {
	if location == "none" {
		return "", nil
	}
	if location != "auto" && location != "" {
		value, err := os.ReadFile(location)
		return string(value), err
	}
	for _, candidate := range candidates {
		value, err := os.ReadFile(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if len(value) != 0 {
			return string(value), nil
		}
	}
	return "", nil
}

// The importer runs once. Retain the existing capability key even if a
// provider credential is temporarily unreadable; commit the entire profile together.
func legacyGatewayProfile() (gatewayProfile, error) {
	var p gatewayProfile
	keys := firstNonEmpty(os.Getenv("PUSH_KEYS_DIR"), "/app/keys")
	data := firstNonEmpty(os.Getenv("PUSH_DATA_DIR"), "/var/lib/openchat-push")
	port, err := strconv.Atoi(firstNonEmpty(os.Getenv("PUSH_GATEWAY_PORT"), "8088"))
	if err != nil {
		return p, errors.New("invalid gateway port")
	}
	p.Port = port
	p.CapKey = strings.TrimSpace(os.Getenv("PUSH_CAP_KEY"))
	if p.CapKey == "" || p.CapKey == "auto" {
		key, err := os.ReadFile(filepath.Join(data, ".push_cap_key"))
		if errors.Is(err, os.ErrNotExist) {
			var raw [32]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return p, err
			}
			p.CapKey = hex.EncodeToString(raw[:])
		} else if err != nil {
			return p, err
		} else {
			p.CapKey = strings.TrimSpace(string(key))
		}
	}
	names, err := filepath.Glob(filepath.Join(keys, "*.p8"))
	if err != nil {
		return p, err
	}
	p.APNsKey, err = providerFile(os.Getenv("APNS_KEY_PATH"), append([]string{filepath.Join(keys, "apns.p8")}, names...))
	if err != nil {
		return p, err
	}
	p.FCMKey, err = providerFile(os.Getenv("FCM_KEY_PATH"), []string{filepath.Join(keys, "fcm-service-account.json"), filepath.Join(keys, "fcm.json")})
	if err != nil {
		return p, err
	}
	p.KeyID, p.TeamID = os.Getenv("APNS_KEY_ID"), os.Getenv("APNS_TEAM_ID")
	if p.KeyID == "none" {
		p.KeyID = ""
	}
	if p.TeamID == "none" {
		p.TeamID = ""
	}
	p.BundleID = firstNonEmpty(os.Getenv("APNS_BUNDLE_ID"), "org.openchat.ios")
	p.Timezone = firstNonEmpty(os.Getenv("TZ"), "UTC")
	p.Sandbox, err = strconv.ParseBool(firstNonEmpty(os.Getenv("APNS_SANDBOX"), "false"))
	return p, err
}

func readGatewayProfile(command string) (gatewayProfile, error) {
	var p gatewayProfile
	mode := "ro"
	if command == "init" || command == "import" {
		mode = "rwc"
	}
	db, err := sql.Open("sqlite", "file:"+profilePath+"?mode="+mode+"&_pragma=busy_timeout(10000)")
	if err != nil {
		return p, err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	if command == "init" || command == "import" {
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), profile TEXT NOT NULL CHECK(json_valid(profile)))"); err != nil {
			return p, err
		}
	}
	var stored string
	err = tx.QueryRow("SELECT profile FROM settings WHERE id=1").Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) && (command == "init" || command == "import") {
		p, err = legacyGatewayProfile()
		if err != nil {
			return p, err
		}
		raw, err := json.Marshal(p)
		if err != nil {
			return p, err
		}
		if _, err = tx.Exec("INSERT INTO settings(id,profile) VALUES (1,?)", string(raw)); err != nil {
			return p, err
		}
	} else if err != nil {
		return p, err
	} else if err = json.Unmarshal([]byte(stored), &p); err != nil {
		return p, err
	}
	if command == "import" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, (2<<20)+1))
		if err != nil || len(raw) > 2<<20 || !json.Valid(raw) || len(strings.TrimSpace(string(raw))) == 0 || strings.TrimSpace(string(raw))[0] != '{' {
			return p, errors.New("expected a JSON profile object (maximum 2 MiB)")
		}
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&p); err != nil {
			return p, errors.New("invalid gateway profile")
		}
		updated, err := json.Marshal(p)
		if err != nil {
			return p, err
		}
		if _, err := tx.Exec("UPDATE settings SET profile=? WHERE id=1", string(updated)); err != nil {
			return p, err
		}
	}
	if _, err := time.LoadLocation(firstNonEmpty(p.Timezone, "UTC")); err != nil {
		return p, errors.New("invalid timezone")
	}
	key, err := hex.DecodeString(p.CapKey)
	if err != nil || len(key) != 32 || p.Port < 1 || p.Port > 65535 {
		return p, errors.New("invalid gateway configuration")
	}
	if p.APNsKey != "" {
		if _, err := parseAPNsPrivateKey([]byte(p.APNsKey)); err != nil {
			return p, errors.New("invalid APNs signing key")
		}
	}
	return p, tx.Commit()
}

func gatewayCommand(args []string) (*PushGatewayServer, string, error) {
	var cmd string
	if len(args) == 1 {
		cmd = args[0]
	}
	if cmd == "-profile-version" {
		fmt.Println("1")
		return nil, "", nil
	}
	if cmd != "run" && cmd != "init" && cmd != "port" && cmd != "import" {
		return nil, "", errors.New("expected run, init, import or port")
	}
	p, err := readGatewayProfile(cmd)
	if err != nil {
		return nil, "", fmt.Errorf("gateway database: %w", err)
	}
	if cmd == "init" || cmd == "import" {
		return nil, "", nil
	}
	if cmd == "port" {
		fmt.Println(p.Port)
		return nil, "", nil
	}
	location, err := time.LoadLocation(firstNonEmpty(p.Timezone, "UTC"))
	if err != nil {
		return nil, "", errors.New("invalid gateway timezone")
	}
	time.Local = location
	key, _ := hex.DecodeString(p.CapKey)
	addr := fmt.Sprintf(":%d", p.Port)
	cfg := APNsConfig{KeyID: p.KeyID, TeamID: p.TeamID, BundleID: p.BundleID, Sandbox: p.Sandbox}
	gw := NewPushGatewayServerWithCapKey(addr, cfg, "", key)
	if p.APNsKey != "" {
		gw.apnsKey, err = parseAPNsPrivateKey([]byte(p.APNsKey))
		if err != nil {
			return nil, "", err
		}
		gw.apnsKeyPath = "sqlite"
	}
	if p.FCMKey != "" {
		gw.fcmKeyPath = "sqlite"
	}
	return gw, addr, nil
}
