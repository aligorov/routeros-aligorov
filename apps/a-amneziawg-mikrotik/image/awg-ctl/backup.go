package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	backupFormat        = "amneziawg-mikrotik-backup"
	backupSchemaVersion = 1
	maxBackupBytes      = 8 << 20
	redactedWGKeyValue  = "<REDACTED_KEY>"
)

var wgSecretFieldRe = regexp.MustCompile(`(?im)^([ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)(.+)$`)

// BackupProfile represents one stored tunnel .conf inside a full configuration archive.
type BackupProfile struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// FullConfigBackup is a complete portable JSON snapshot of awg-ctl SQLite state and dynamic caches.
type FullConfigBackup struct {
	Format          string            `json:"format"`
	SchemaVersion   int               `json:"schema_version"`
	AppVersion      string            `json:"app_version"`
	ExportedAt      string            `json:"exported_at"`
	IncludesSecrets bool              `json:"includes_secrets"`
	Startup         map[string]string `json:"startup,omitempty"`
	Settings        json.RawMessage   `json:"settings,omitempty"`
	Domains         string            `json:"domains,omitempty"`
	Rules           string            `json:"rules,omitempty"`
	ActiveProfile   string            `json:"active_profile,omitempty"`
	Profiles        []BackupProfile   `json:"profiles,omitempty"`
	VPSFleet        json.RawMessage   `json:"vps_fleet,omitempty"`
	DynCache        json.RawMessage   `json:"dynamic_cache,omitempty"`
	WildcardCache   json.RawMessage   `json:"wildcard_cache,omitempty"`
}

// BackupExportOptions controls secret and runtime cache inclusion in exported backups.
type BackupExportOptions struct {
	IncludeSecrets bool
	IncludeCaches  bool
}

// BackupImportOptions controls authentication preservation and runtime re-application on restore.
type BackupImportOptions struct {
	PreserveWebAuth bool
	FallbackWebUser string
	FallbackWebPass string
	RequireWebAuth  bool
}

// BackupImportSummary describes what was restored into awg-config.db and disk caches.
type BackupImportSummary struct {
	OK                 bool     `json:"ok"`
	Format             string   `json:"format"`
	AppVersion         string   `json:"app_version,omitempty"`
	IncludesSecrets    bool     `json:"includes_secrets"`
	ProfilesCount      int      `json:"profiles_count"`
	ActiveProfile      string   `json:"active_profile,omitempty"`
	RulesLines         int      `json:"rules_lines"`
	DomainsCount       int      `json:"domains_count"`
	VPSServersCount    int      `json:"vps_servers_count"`
	VPSClientsCount    int      `json:"vps_clients_count"`
	TGContactsCount    int      `json:"tg_contacts_count"`
	SubscriptionsCount int      `json:"subscriptions_count"`
	DynEntriesCount    int      `json:"dynamic_entries_count"`
	StartupChanged     bool     `json:"startup_changed"`
	RestartRequired    bool     `json:"restart_required"`
	RuntimePending     bool     `json:"runtime_pending,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
}

func scrubWireGuardSecrets(conf string) string {
	return wgSecretFieldRe.ReplaceAllString(conf, "${1}"+redactedWGKeyValue)
}

func containsRedactedWGKey(conf string) bool {
	return strings.Contains(conf, redactedWGKeyValue)
}

// Match interface keys by profile name and peer keys by public key, including
// profiles that place PresharedKey before PublicKey or reorder their peers.
func profileSecretLines(lines []string) map[int]string {
	ids := make(map[int]string)
	section, peer := "", ""
	var pending []int
	finishPeer := func() {
		if peer != "" {
			for _, i := range pending {
				ids[i] = "peer:" + peer
			}
		}
		pending = nil
		peer = ""
	}
	for i, raw := range lines {
		line, _, _ := strings.Cut(raw, "#")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			finishPeer()
			section = strings.ToLower(line)
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "privatekey":
			if section == "[interface]" {
				ids[i] = "interface"
			}
		case "publickey":
			if section == "[peer]" {
				peer = strings.TrimSpace(value)
			}
		case "presharedkey":
			if section == "[peer]" {
				pending = append(pending, i)
			}
		}
	}
	finishPeer()
	return ids
}

func restoreProfileKeys(content, local string) string {
	old := strings.Split(normalizeConfigSections(local), "\n")
	keys := make(map[string]string)
	for i, id := range profileSecretLines(old) {
		_, value, _ := strings.Cut(old[i], "=")
		value, _, _ = strings.Cut(value, "#")
		keys[id] = strings.TrimSpace(value)
	}
	lines := strings.Split(normalizeConfigSections(content), "\n")
	for i, id := range profileSecretLines(lines) {
		if key := keys[id]; key != "" && key != redactedWGKeyValue {
			lines[i] = strings.Replace(lines[i], redactedWGKeyValue, key, 1)
		}
	}
	return strings.Join(lines, "\n")
}

func backupRecord(tx *sql.Tx, name string) ([]byte, error) {
	var raw []byte
	err := tx.QueryRow("SELECT value FROM config_records WHERE name=?", name).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return raw, err
}

// ExportFullBackup reads the full configuration database and optional dynamic caches into a portable JSON bundle.
func ExportFullBackup(cfgDir string, opts BackupExportOptions) (*FullConfigBackup, []byte, error) {
	if strings.TrimSpace(cfgDir) == "" {
		return nil, nil, errors.New("missing configuration directory")
	}
	backup := &FullConfigBackup{
		Format:          backupFormat,
		SchemaVersion:   backupSchemaVersion,
		AppVersion:      AppVersion,
		ExportedAt:      time.Now().UTC().Format(time.RFC3339),
		IncludesSecrets: opts.IncludeSecrets,
	}

	var settingsBytes, startupBytes, domainsBytes, fleetBytes []byte
	err := withTunnelDB(cfgDir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var qErr error
		if settingsBytes, qErr = backupRecord(tx, "settings"); qErr != nil {
			return qErr
		}
		if startupBytes, qErr = backupRecord(tx, "startup"); qErr != nil {
			return qErr
		}
		if domainsBytes, qErr = backupRecord(tx, "domains"); qErr != nil {
			return qErr
		}
		if fleetBytes, qErr = backupRecord(tx, "vps-fleet"); qErr != nil {
			return qErr
		}

		if qErr = tx.QueryRow("SELECT active, rules FROM tunnel_state WHERE id=1").Scan(&backup.ActiveProfile, &backup.Rules); qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
			return qErr
		}
		rows, qErr := tx.Query("SELECT name, content FROM tunnel_profiles ORDER BY name ASC")
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var p BackupProfile
			if sErr := rows.Scan(&p.Name, &p.Content); sErr != nil {
				return sErr
			}
			if !opts.IncludeSecrets {
				p.Content = scrubWireGuardSecrets(p.Content)
			}
			backup.Profiles = append(backup.Profiles, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, nil, err
	}

	if len(startupBytes) > 0 {
		var stMap map[string]string
		if json.Unmarshal(startupBytes, &stMap) == nil && len(stMap) > 0 {
			if !opts.IncludeSecrets {
				delete(stMap, "UI_PASSWORD")
				delete(stMap, "UI_PASSWORD_HASH")
				delete(stMap, "ROS_PASS")
				delete(stMap, "TG_BOT_TOKEN")
			}
			backup.Startup = stMap
		}
	}

	if len(bytes.TrimSpace(settingsBytes)) > 0 {
		if opts.IncludeSecrets {
			var rawAny any
			if json.Unmarshal(settingsBytes, &rawAny) == nil {
				if pretty, mErr := json.Marshal(rawAny); mErr == nil {
					backup.Settings = pretty
				}
			}
		} else {
			st := defaultSettings()
			if json.Unmarshal(settingsBytes, &st) == nil {
				st.UIPassHash = ""
				st.ROSPass = ""
				st.TGBotToken = ""
				for k, sub := range st.Subscriptions {
					sub.Token = ""
					sub.URL = ""
					sub.LastStatus = ""
					st.Subscriptions[k] = sub
				}
				if b, mErr := json.Marshal(st); mErr == nil {
					backup.Settings = b
				}
			}
		}
	}

	if len(domainsBytes) > 0 {
		backup.Domains = string(domainsBytes)
	}

	if len(bytes.TrimSpace(fleetBytes)) > 0 {
		if opts.IncludeSecrets {
			var rawAny any
			if json.Unmarshal(fleetBytes, &rawAny) == nil {
				if pretty, mErr := json.Marshal(rawAny); mErr == nil {
					backup.VPSFleet = pretty
				}
			}
		} else {
			var disk vpsFleetDisk
			if json.Unmarshal(fleetBytes, &disk) == nil {
				for i := range disk.Servers {
					disk.Servers[i].AdminToken = ""
					disk.Servers[i].LastError = ""
				}
				for i := range disk.Clients {
					disk.Clients[i].SubToken = ""
					disk.Clients[i].LastSendError = ""
				}
				if b, mErr := json.Marshal(disk); mErr == nil {
					backup.VPSFleet = b
				}
			}
		}
	}

	if opts.IncludeCaches {
		if b, rErr := os.ReadFile(filepath.Join(cfgDir, "ros-dynamic.json")); rErr == nil && len(bytes.TrimSpace(b)) > 0 {
			var check map[string]DynEntry
			if json.Unmarshal(b, &check) == nil {
				backup.DynCache = json.RawMessage(bytes.TrimSpace(b))
			}
		}
		if b, rErr := os.ReadFile(filepath.Join(cfgDir, wildcardCacheFile)); rErr == nil && len(bytes.TrimSpace(b)) > 0 {
			var check discoveryCacheDisk
			if json.Unmarshal(b, &check) == nil {
				backup.WildcardCache = json.RawMessage(bytes.TrimSpace(b))
			}
		}
	}

	out, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if len(out)+1 > maxBackupBytes {
		return nil, nil, fmt.Errorf("архив превышает %d МиБ, попробуйте экспорт без кэшей", maxBackupBytes>>20)
	}
	return backup, out, nil
}

// ValidateAndImportBackup validates an uploaded backup JSON archive and commits every setting,
// tunnel profile, routing rule, VPS fleet entry, and optional cache atomically to SQLite.
func ValidateAndImportBackup(cfgDir string, raw []byte, opts BackupImportOptions) (*BackupImportSummary, AppSettings, error) {
	if strings.TrimSpace(cfgDir) == "" {
		return nil, AppSettings{}, errors.New("missing configuration directory")
	}
	if len(raw) == 0 || len(raw) > maxBackupBytes {
		return nil, AppSettings{}, fmt.Errorf("некорректный размер файла резервной копии (максимум %d МиБ)", maxBackupBytes>>20)
	}

	var b FullConfigBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, AppSettings{}, fmt.Errorf("некорректный JSON резервной копии: %w", err)
	}
	if b.Format != backupFormat {
		return nil, AppSettings{}, fmt.Errorf("неизвестный формат файла %q (ожидался %q)", b.Format, backupFormat)
	}
	if b.SchemaVersion != backupSchemaVersion {
		return nil, AppSettings{}, fmt.Errorf("неподдерживаемая версия схемы бэкапа: %d", b.SchemaVersion)
	}

	var summary *BackupImportSummary
	var settings AppSettings
	err := withTunnelDB(cfgDir, func(db *sql.DB) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		summary, settings, err = restoreBackupRecords(tx, &b, opts)
		if err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		return nil, AppSettings{}, err
	}
	for name, raw := range map[string]json.RawMessage{"ros-dynamic.json": b.DynCache, wildcardCacheFile: b.WildcardCache} {
		if len(raw) == 0 {
			continue
		}
		if err := writePrivateFileAtomic(filepath.Join(cfgDir, name), raw); err != nil {
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("SQLite сохранена, кэш %s не восстановлен: %v", name, err))
			if name == "ros-dynamic.json" {
				summary.DynEntriesCount = 0
			}
		}
	}
	return summary, settings, nil
}

func restoreBackupRecords(tx *sql.Tx, b *FullConfigBackup, opts BackupImportOptions) (*BackupImportSummary, AppSettings, error) {
	curSettings := defaultSettings()
	var curStartup map[string]string
	var curFleet vpsFleetDisk
	hasCurSettings, hasCurFleet := false, false
	for name, dest := range map[string]any{"settings": &curSettings, "startup": &curStartup, "vps-fleet": &curFleet} {
		raw, err := backupRecord(tx, name)
		if err != nil {
			return nil, AppSettings{}, err
		}
		if len(raw) == 0 {
			continue
		}
		if err := json.Unmarshal(raw, dest); err != nil {
			return nil, AppSettings{}, fmt.Errorf("чтение %s из SQLite: %w", name, err)
		}
		switch name {
		case "settings":
			hasCurSettings = true
		case "vps-fleet":
			hasCurFleet = true
		}
	}

	// 1. Validate Startup options if present
	var nextStartup map[string]string
	startupChanged := false
	if b.Startup != nil {
		nextStartup = make(map[string]string, len(b.Startup))
		for k, v := range b.Startup {
			if startupKeys[k] {
				nextStartup[k] = v
			}
		}
		if err := validateStartupOptionsMap(nextStartup, false); err != nil {
			return nil, AppSettings{}, fmt.Errorf("ошибка startup-параметров в бэкапе: %w", err)
		}
		loaded := startupOptions.Load()
		if loaded != nil {
			startupChanged = !maps.Equal(nextStartup, *loaded)
		} else if len(curStartup) > 0 {
			startupChanged = !maps.Equal(nextStartup, curStartup)
		} else if len(nextStartup) > 0 {
			startupChanged = true
		}
	}

	// 2. Validate and merge Settings
	nextSettings := defaultSettings()
	if len(bytes.TrimSpace(b.Settings)) > 0 {
		if err := json.Unmarshal(b.Settings, &nextSettings); err != nil {
			return nil, AppSettings{}, fmt.Errorf("ошибка настроек в бэкапе: %w", err)
		}
	} else if hasCurSettings {
		nextSettings = curSettings
	}

	if opts.PreserveWebAuth && hasCurSettings && curSettings.UIPassHash != "" {
		nextSettings.UIUser = curSettings.UIUser
		nextSettings.UIPassHash = curSettings.UIPassHash
	} else if nextSettings.UIPassHash == "" {
		if hasCurSettings && curSettings.UIPassHash != "" {
			nextSettings.UIUser = curSettings.UIUser
			nextSettings.UIPassHash = curSettings.UIPassHash
		} else if strings.TrimSpace(opts.FallbackWebPass) != "" {
			hash, err := HashPassword(opts.FallbackWebPass)
			if err != nil {
				return nil, AppSettings{}, err
			}
			u := strings.TrimSpace(opts.FallbackWebUser)
			if u == "" {
				u = nextSettings.UIUser
			}
			if u == "" {
				u = configValue("UI_USER", "admin")
			}
			nextSettings.UIUser = u
			nextSettings.UIPassHash = hash
		}
	}
	if opts.RequireWebAuth && nextSettings.UIPassHash == "" {
		return nil, AppSettings{}, errors.New("в бэкапе нет пароля WebUI (файл экспортирован без секретов) — задайте пароль в полях ниже или экспортируйте с ключами/паролями")
	}

	if !b.IncludesSecrets && hasCurSettings {
		if nextSettings.ROSPass == "" {
			nextSettings.ROSPass = curSettings.ROSPass
		}
		if nextSettings.TGBotToken == "" {
			nextSettings.TGBotToken = curSettings.TGBotToken
		}
		for k, sub := range nextSettings.Subscriptions {
			if sub.Token == "" {
				if prevSub, ok := curSettings.Subscriptions[k]; ok && sub.APIHost == prevSub.APIHost && sub.APIPort == prevSub.APIPort {
					sub.Token = prevSub.Token
					if sub.URL == "" {
						sub.URL = prevSub.URL
					}
					nextSettings.Subscriptions[k] = sub
				}
			}
		}
	}
	nextSettings = normalizeSettings(nextSettings, defaultSettings())
	nextSettings.AllowConfigHooks = hasCurSettings && curSettings.AllowConfigHooks && !opts.RequireWebAuth

	// 3. Validate Profiles and ActiveProfile
	seenProf := make(map[string]bool, len(b.Profiles))
	cleanProfiles := make([]BackupProfile, 0, len(b.Profiles))
	var warnings []string
	for _, p := range b.Profiles {
		name := strings.TrimSpace(p.Name)
		if !validConfNameRe.MatchString(name) {
			return nil, AppSettings{}, fmt.Errorf("некорректное имя туннеля в бэкапе: %q", name)
		}
		if seenProf[name] {
			return nil, AppSettings{}, fmt.Errorf("дублирующийся туннель в бэкапе: %q", name)
		}
		seenProf[name] = true
		cleanContent := normalizeLF(p.Content)
		if err := ValidateConfig(cleanContent); err != nil {
			return nil, AppSettings{}, fmt.Errorf("туннель %s: %w", name, err)
		}
		if hooks := ExtractConfigHooks(cleanContent); len(hooks) > 0 && !nextSettings.AllowConfigHooks {
			return nil, AppSettings{}, fmt.Errorf("туннель %s содержит shell hooks (%s), но allow_config_hooks выключен", name, strings.Join(hooks, ", "))
		}
		if containsRedactedWGKey(cleanContent) {
			var local string
			err := tx.QueryRow("SELECT content FROM tunnel_profiles WHERE name=?", name).Scan(&local)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, AppSettings{}, err
			}
			cleanContent = restoreProfileKeys(cleanContent, local)
			if containsRedactedWGKey(cleanContent) {
				nextSettings.DisabledConfigs = dedupStrings(append(nextSettings.DisabledConfigs, name))
				warnings = append(warnings, fmt.Sprintf("Профиль %s выключен. Введите недостающие ключи и включите профиль.", name))
			}
		}
		cleanProfiles = append(cleanProfiles, BackupProfile{Name: name, Content: cleanContent})
	}

	activeProfile := strings.TrimSpace(b.ActiveProfile)
	if activeProfile != "" && !seenProf[activeProfile] {
		if len(cleanProfiles) > 0 {
			warnings = append(warnings, fmt.Sprintf("Активный профиль %q не найден среди импортированных — выбран %s", activeProfile, cleanProfiles[0].Name))
			activeProfile = cleanProfiles[0].Name
		} else {
			activeProfile = ""
		}
	}

	// 4. Validate VPSFleet
	var nextFleet vpsFleetDisk
	if len(bytes.TrimSpace(b.VPSFleet)) > 0 {
		if err := json.Unmarshal(b.VPSFleet, &nextFleet); err != nil {
			return nil, AppSettings{}, fmt.Errorf("ошибка данных VPS Fleet в бэкапе: %w", err)
		}
		if !b.IncludesSecrets && hasCurFleet {
			oldTokens := make(map[string]string, len(curFleet.Servers))
			for _, s := range curFleet.Servers {
				if s.ID != "" && s.AdminToken != "" {
					oldTokens[s.ID] = s.AdminToken
				}
			}
			for i := range nextFleet.Servers {
				if nextFleet.Servers[i].AdminToken == "" && oldTokens[nextFleet.Servers[i].ID] != "" {
					nextFleet.Servers[i].AdminToken = oldTokens[nextFleet.Servers[i].ID]
				}
			}
			oldCli := make(map[string]FleetClient, len(curFleet.Clients))
			for _, c := range curFleet.Clients {
				oldCli[fleetClientKey(c.VPSID, c.ClientName)] = c
			}
			for i := range nextFleet.Clients {
				k := fleetClientKey(nextFleet.Clients[i].VPSID, nextFleet.Clients[i].ClientName)
				if prev, ok := oldCli[k]; ok {
					if nextFleet.Clients[i].SubToken == "" {
						nextFleet.Clients[i].SubToken = prev.SubToken
					}
				}
			}
		}
	}

	// 5. Validate optional caches BEFORE modifying DB
	var dynEntries map[string]DynEntry
	if len(bytes.TrimSpace(b.DynCache)) > 0 {
		if err := json.Unmarshal(b.DynCache, &dynEntries); err != nil {
			return nil, AppSettings{}, fmt.Errorf("ошибка dynamic_cache в бэкапе: %w", err)
		}
	}
	var wcCache discoveryCacheDisk
	if len(bytes.TrimSpace(b.WildcardCache)) > 0 {
		if err := json.Unmarshal(b.WildcardCache, &wcCache); err != nil {
			return nil, AppSettings{}, fmt.Errorf("ошибка wildcard_cache в бэкапе: %w", err)
		}
	}

	settingsRaw, err := json.Marshal(nextSettings)
	if err != nil {
		return nil, AppSettings{}, err
	}
	fleetRaw, err := json.Marshal(nextFleet)
	if err != nil {
		return nil, AppSettings{}, err
	}
	cleanRules := normalizeLF(b.Rules)
	cleanDomains := strings.Join(normalizeDomainLines(b.Domains), "\n")

	upsert := "INSERT INTO config_records(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value"
	if _, err := tx.Exec(upsert, "settings", settingsRaw); err != nil {
		return nil, AppSettings{}, err
	}
	if _, err := tx.Exec(upsert, "domains", []byte(cleanDomains)); err != nil {
		return nil, AppSettings{}, err
	}
	if _, err := tx.Exec(upsert, "vps-fleet", fleetRaw); err != nil {
		return nil, AppSettings{}, err
	}
	if nextStartup != nil {
		stRaw, mErr := json.Marshal(nextStartup)
		if mErr != nil {
			return nil, AppSettings{}, mErr
		}
		if _, err := tx.Exec(upsert, "startup", stRaw); err != nil {
			return nil, AppSettings{}, err
		}
	}

	if _, err := tx.Exec("DELETE FROM config_records WHERE name IN (?, ?)", confirmedTunnelsKey, recoveringTunnelsKey); err != nil {
		return nil, AppSettings{}, err
	}
	if _, err := tx.Exec("DELETE FROM tunnel_profiles"); err != nil {
		return nil, AppSettings{}, err
	}
	for _, p := range cleanProfiles {
		if _, err := tx.Exec("INSERT INTO tunnel_profiles(name, content) VALUES(?, ?)", p.Name, p.Content); err != nil {
			return nil, AppSettings{}, err
		}
	}
	if _, err := tx.Exec("INSERT INTO tunnel_state(id, active, rules) VALUES(1, ?, ?) ON CONFLICT(id) DO UPDATE SET active=excluded.active, rules=excluded.rules", activeProfile, cleanRules); err != nil {
		return nil, AppSettings{}, err
	}
	rulesCount := len(ParseRulesText(cleanRules))
	domCount := len(normalizeDomainLines(cleanDomains))
	summary := &BackupImportSummary{
		OK:                 true,
		Format:             b.Format,
		AppVersion:         b.AppVersion,
		IncludesSecrets:    b.IncludesSecrets,
		ProfilesCount:      len(cleanProfiles),
		ActiveProfile:      activeProfile,
		RulesLines:         rulesCount,
		DomainsCount:       domCount,
		VPSServersCount:    len(nextFleet.Servers),
		VPSClientsCount:    len(nextFleet.Clients),
		TGContactsCount:    len(nextFleet.Contacts),
		SubscriptionsCount: len(nextSettings.Subscriptions),
		DynEntriesCount:    len(dynEntries),
		StartupChanged:     startupChanged,
		RestartRequired:    startupChanged,
		Warnings:           warnings,
	}
	return summary, nextSettings, nil
}

func writePrivateFileAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func readBackupLimited(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("backup file exceeds maximum %d MiB", maxBackupBytes>>20)
	}
	return raw, nil
}
