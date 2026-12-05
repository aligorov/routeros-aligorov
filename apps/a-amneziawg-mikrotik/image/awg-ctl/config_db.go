package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	_ "modernc.org/sqlite"
)

const configDir = "/etc/amnezia/amneziawg"
const configDBName = "awg-config.db"

// The service loads these operator-supplied startup options once, before starting goroutines.
var startupOptions atomic.Pointer[map[string]string]

func configValue(key, fallback string) string {
	if options := startupOptions.Load(); options != nil {
		if value, ok := (*options)[key]; ok {
			return value
		}
	}
	return fallback
}

func withConfigDB(dir string, fn func(*sql.DB) error) error {
	if dir == "" {
		return errors.New("missing configuration directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path, err := filepath.Abs(filepath.Join(dir, configDBName))
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err == nil {
		if err := file.Close(); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("configuration DB must be a private regular file (0600)")
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=busy_timeout(5000)&_pragma=secure_delete(ON)&_txlock=immediate"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS config_records (name TEXT PRIMARY KEY, value BLOB NOT NULL)"); err != nil {
		return err
	}
	return fn(db)
}

func readConfigRecord(dir, key string) (value []byte, exists bool, err error) {
	err = withConfigDB(dir, func(db *sql.DB) error {
		err := db.QueryRow("SELECT value FROM config_records WHERE name = ?", key).Scan(&value)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		exists = err == nil
		return err
	})
	return
}

func writeConfigRecord(dir, key string, value []byte) error {
	return withConfigDB(dir, func(db *sql.DB) error {
		_, err := db.Exec("INSERT INTO config_records(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", key, value)
		return err
	})
}

// Install once, preserving a record committed by another initializer.
func initConfigRecord(dir, key string, value []byte) ([]byte, error) {
	var stored []byte
	err := withConfigDB(dir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.Exec("INSERT INTO config_records(name,value) VALUES(?,?) ON CONFLICT(name) DO NOTHING", key, value); err != nil {
			return err
		}
		if err = tx.QueryRow("SELECT value FROM config_records WHERE name=?", key).Scan(&stored); err != nil {
			return err
		}
		return tx.Commit()
	})
	return stored, err
}

func loadStartup(dir string) error {
	b, ok, err := readConfigRecord(dir, "startup")
	if err != nil {
		return err
	}
	values := map[string]string{}
	if ok {
		if err := json.Unmarshal(b, &values); err != nil || values == nil {
			return errors.New("invalid startup configuration in SQLite")
		}
	}
	startupOptions.Store(&values)
	return nil
}

var startupKeys = optionNames(`AWG_ENABLE_IPV6 AWG_LAN_IFACE AWG_EXIT_ON_ERROR AWG_HEALTH_MAX_HANDSHAKE_SEC
	DNS_ENABLE DNS_LISTEN HEALTH_LISTEN UI_LISTEN TERM_ENABLE`)

func optionNames(names string) map[string]bool {
	keys := make(map[string]bool)
	for _, k := range strings.Fields(names) {
		keys[k] = true
	}
	return keys
}

func validateStartupOptionsMap(values map[string]string, initial bool) error {
	for k, value := range values {
		if !initialKeys[k] {
			return fmt.Errorf("unsupported configuration option %q", k)
		}
		if !initial && !startupKeys[k] {
			return fmt.Errorf("%s is an initial import option; change application settings in WebUI", k)
		}
		switch k {
		case "AWG_ENABLE_IPV6", "AWG_EXIT_ON_ERROR", "DNS_ENABLE", "TERM_ENABLE":
			if value != "on" && value != "off" {
				return fmt.Errorf("%s requires on or off", k)
			}
		case "AWG_HEALTH_MAX_HANDSHAKE_SEC":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("%s requires a nonnegative integer", k)
			}
		case "UI_LISTEN", "DNS_LISTEN", "HEALTH_LISTEN":
			if value == "" && k == "HEALTH_LISTEN" {
				continue
			}
			_, port, err := net.SplitHostPort(value)
			n, portErr := strconv.Atoi(port)
			if err != nil || portErr != nil || n < 1 || n > 65535 {
				return fmt.Errorf("invalid listen address in %s", k)
			}
		}
	}
	return nil
}

func importOptions(dir string, input io.Reader, initial bool) error {
	const maxBytes = 1024 * 1024
	raw, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(raw) > maxBytes {
		return errors.New("cannot read configuration (maximum 1 MiB)")
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return errors.New("expected a JSON object mapping option names to strings")
	}
	if err := validateStartupOptionsMap(values, initial); err != nil {
		return err
	}
	if password, ok := values["UI_PASSWORD"]; ok {
		delete(values, "UI_PASSWORD")
		if password != "" {
			hash, err := HashPassword(password)
			if err != nil {
				return err
			}
			values["UI_PASSWORD_HASH"] = hash
		}
	}
	return withConfigDB(dir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var record []byte
		if initial {
			var count int
			if err = tx.QueryRow("SELECT count(*) FROM config_records WHERE name IN ('settings','startup')").Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return errors.New("configuration already initialized; initial import requires the original volume copy")
			}
		} else {
			var configured int
			if err = tx.QueryRow("SELECT COUNT(*) FROM config_records WHERE name IN ('settings','startup')").Scan(&configured); err != nil {
				return err
			}
			if configured == 0 {
				return errors.New("use config import before updating an uninitialized volume")
			}
			err = tx.QueryRow("SELECT value FROM config_records WHERE name='startup'").Scan(&record)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			current := map[string]string{}
			if record != nil {
				if err = json.Unmarshal(record, &current); err != nil {
					return err
				}
			}
			for k, v := range values {
				current[k] = v
			}
			values = current
		}
		raw, err := json.Marshal(values)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO config_records(name,value) VALUES('startup',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", raw); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func configCommand(dir string, args []string) error {
	if len(args) == 1 {
		switch args[0] {
		case "import", "update-startup":
			return importOptions(dir, os.Stdin, args[0] == "import")
		case "export":
			_, out, err := ExportFullBackup(dir, BackupExportOptions{IncludeSecrets: true, IncludeCaches: true})
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(append(out, '\n'))
			return err
		case "restore":
			raw, err := readBackupLimited(os.Stdin, maxBackupBytes)
			if err != nil {
				return err
			}
			sum, _, err := ValidateAndImportBackup(dir, raw, BackupImportOptions{})
			if err != nil {
				return err
			}
			enc, _ := json.MarshalIndent(sum, "", "  ")
			fmt.Println(string(enc))
			return nil
		case "init":
			_, err := initConfigRecord(dir, "startup", []byte("{}"))
			return err
		case "migration-state":
			state, err := migrationState(dir)
			if err == nil {
				fmt.Println(state)
			}
			return err
		case "lan-interface", "ipv6", "health-url":
			if err := loadStartup(dir); err != nil {
				return err
			}
			switch args[0] {
			case "lan-interface":
				fmt.Println(configValue("AWG_LAN_IFACE", ""))
			case "ipv6":
				fmt.Println(configValue("AWG_ENABLE_IPV6", "on"))
			case "health-url":
				h, p, err := net.SplitHostPort(configValue("UI_LISTEN", ":8080"))
				if err != nil {
					return err
				}
				if h == "" || h == "0.0.0.0" {
					h = "127.0.0.1"
				} else if h == "::" {
					h = "::1"
				}
				fmt.Println("http://" + net.JoinHostPort(h, p) + "/health")
			}
			return nil
		}
	}
	return errors.New("usage: awg-ctl config init|import|update-startup|export|restore|migration-state|lan-interface|ipv6|health-url")
}

var initialKeys = optionNames(`AWG_ALLOW_HOOKS AWG_AUTO_ROUTE AWG_DEFAULT_POLICY AWG_ENABLE_IPV6 AWG_EXIT_ON_ERROR AWG_FAILOVER_FAILBACK AWG_FAILOVER_MODE AWG_FAILOVER_PROBE
	AWG_FAILOVER_PROBE_METHOD AWG_FAILOVER_TRIGGER AWG_HEALTH_MAX_HANDSHAKE_SEC AWG_KILLSWITCH AWG_LAN_IFACE AWG_MULTI_TUNNEL DNS_BIND_TUNNEL DNS_DIRECT_UPSTREAM
	DNS_ENABLE DNS_LISTEN DNS_UPSTREAM GEOIP_URL GEOSITE_URL HEALTH_LISTEN ROS_ADDRESS_LIST ROS_API_PORT
	ROS_API_TLS ROS_BGP_LOCAL_AS ROS_BGP_PEER_IP ROS_BGP_REMOTE_AS ROS_BGP_ROUTE_TABLE ROS_BINARY_API ROS_CONTAINER_IP ROS_DYNAMIC_TIMEOUT
	ROS_FORWARD_DNS ROS_MODE ROS_PASS ROS_ROUTE_TABLE ROS_STATIC_PREFIX_LIMIT ROS_SYNC_DOMAINS ROS_SYNC_POLICY_CIDRS ROS_SYNC_ROUTES
	ROS_TLS_INSECURE ROS_URL ROS_USER ROS_USE_BINARY_API TERM_ENABLE TG_ALERT_THREAD_ID TG_API_URL TG_BOT_TOKEN
	TG_CHAT_ID TG_ENABLE TG_NODE_NAME TG_THREAD_ID TG_VIA UI_LISTEN UI_PASSWORD UI_USER`)

// read old files only before their first successful import; a later edit must never override the DB.
func loadLegacyRecord(path, key string, validate func([]byte) error) ([]byte, error) {
	dir := filepath.Dir(path)
	value, ok, err := readConfigRecord(dir, key)
	if err != nil || ok {
		return value, err
	}
	value, err = os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		value = []byte{}
	} else if err != nil {
		return nil, err
	} else if validate != nil {
		if err = validate(value); err != nil {
			return nil, err
		}
	}
	return initConfigRecord(dir, key, value)
}

func migrationState(dir string) (string, error) {
	for _, key := range []string{"startup", "settings"} {
		if _, ok, err := readConfigRecord(dir, key); err != nil {
			return "", err
		} else if ok {
			return "ready", nil
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".conf") || name == "settings.json" || name == "vps_fleet.json" || name == "domains.txt" || name == ".active" {
			return "pending", nil
		}
	}
	return "ready", nil
}

// Promote initial options into the settings record and remove the transient duplicate credentials.
// A concurrent import must never leave the daemon running with a different operator profile.
func initSettingsRecord(dir string, candidate []byte) ([]byte, error) {
	var result []byte
	err := withConfigDB(dir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		err = tx.QueryRow("SELECT value FROM config_records WHERE name='settings'").Scan(&result)
		if err == nil {
			return tx.Commit()
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var raw []byte
		err = tx.QueryRow("SELECT value FROM config_records WHERE name='startup'").Scan(&raw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if raw != nil {
			var values map[string]string
			if err = json.Unmarshal(raw, &values); err != nil {
				return err
			}
			loaded := startupOptions.Load()
			if loaded == nil || !maps.Equal(values, *loaded) {
				return errors.New("startup configuration changed during initialization; retry")
			}
			maps.DeleteFunc(values, func(k, _ string) bool { return !startupKeys[k] })
			raw, err = json.Marshal(values)
			if err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE config_records SET value=? WHERE name='startup'", raw); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("INSERT INTO config_records(name,value) VALUES('settings',?)", candidate); err != nil {
			return err
		}
		result = candidate
		return tx.Commit()
	})
	return result, err
}
