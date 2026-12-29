package store

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
)

//go:embed default_settings.json
var defaultSettingsTemplate []byte

var ErrAccountNotFound = errors.New("account not found")

type Store struct {
	// Writers serialize the complete read/modify/persist operation. Readers
	// keep using the last committed snapshot during JSON encoding and fsync.
	writeMu              sync.Mutex
	mu                   sync.RWMutex
	dir                  string
	accounts             []Account
	accountIndex         map[string]int
	summary              AccountSummary
	settings             Settings
	initialConfigCreated bool
	initialWebPass       string
}

func New(dir string) (*Store, error) {
	return NewWithChannel(dir, "")
}

// NewWithChannel uses the installer's selection only when creating settings.json.
func NewWithChannel(dir, channel string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	if err := s.load(channel, true); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Dir() string {
	return s.dir
}

func (s *Store) SettingsPath() string {
	return filepath.Join(s.dir, "settings.json")
}

// CheckUpgrade reads the existing deployment without migrating files or opening ports.
func CheckUpgrade(dir string) error {
	s := &Store{dir: dir}
	if err := s.load("", false); err != nil {
		return err
	}
	return s.CheckUpgrade()
}

func (s *Store) CheckUpgrade() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summary.CheckUpgrade(s.settings.ClashAPIPort)
}

type AccountSummary struct {
	Revision                         string
	Total, Enabled, MASQUE, LegacyWG int
	MigrationError                   error
}

func (s *Store) AccountSummary() AccountSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summary
}

// Status reads the account summary and settings at the same commit boundary.
func (s *Store) Status() (AccountSummary, Settings) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.summary, s.settings
}

// Cache counts, lookup positions and migration checks per committed list.
// A fresh revision also invalidates browser snapshots across process restarts.
func summarizeAccounts(accounts []Account) (AccountSummary, map[string]int) {
	byID := make(map[string]int, len(accounts))
	stats := AccountSummary{Total: len(accounts), Revision: rand.Text()}
	var issues []string
	for i := range accounts {
		a := &accounts[i]
		if _, exists := byID[a.ID]; !exists {
			byID[a.ID] = i
		}
		legacy := a.EffectiveProtocol() == ProtocolWireGuard
		if legacy {
			stats.LegacyWG++
		}
		if !a.Enabled {
			continue
		}
		stats.Enabled++
		if legacy {
			issues = append(issues, fmt.Sprintf("migrate or disable %q in Accounts because it still uses WireGuard", a.Name))
		} else {
			stats.MASQUE++
		}
	}
	if len(issues) != 0 {
		stats.MigrationError = errors.New(strings.Join(issues, "\n"))
	}
	return stats, byID
}

func (a AccountSummary) CheckUpgrade(clashPort uint16) error {
	if clashPort != 0 {
		return errors.Join(a.MigrationError, errors.New("disable the unsupported Clash API in Settings (clash_api_port = 0)"))
	}
	return a.MigrationError
}

// InitialCredentials reports file creation and any password generated on startup,
// including a missing password repaired during migration.
func (s *Store) InitialCredentials() (created bool, user, pass string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.initialConfigCreated, s.settings.WebUser, s.initialWebPass
}

func generateRandomSecret(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Retired routes must never silently start sending traffic directly. Keep
// both devices, disabled and independent. Loading and preflight leave the
// original file intact until the next explicit account edit.
func disableLegacyRoutes(data []byte, accounts []Account) (int, error) {
	const field = `"gool_outer_id"`
	if !bytes.Contains(data, []byte(field)) {
		return 0, nil
	}
	var links []struct {
		Target string `json:"gool_outer_id"`
	}
	if err := json.Unmarshal(data, &links); err != nil {
		return 0, err
	}
	linked := make(map[string]bool)
	for i, link := range links {
		if link.Target != "" {
			linked[link.Target] = true
			linked[accounts[i].ID] = true
		}
	}
	n := 0
	for i := range accounts {
		if linked[accounts[i].ID] && accounts[i].Enabled {
			accounts[i].Enabled = false
			n++
		}
	}
	return n, nil
}

func (s *Store) load(channel string, persist bool) error {
	// Load accounts
	accPath := filepath.Join(s.dir, "accounts.json")
	if data, err := os.ReadFile(accPath); err == nil {
		if err := json.Unmarshal(data, &s.accounts); err != nil {
			return err
		}
		if n, err := disableLegacyRoutes(data, s.accounts); err != nil {
			return fmt.Errorf("read legacy routing configuration: %w", err)
		} else if n > 0 && persist {
			slog.Warn("disabled accounts from retired multi-hop routes, enable individually for direct WARP", "accounts", n)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	s.summary, s.accountIndex = summarizeAccounts(s.accounts)
	data, err := os.ReadFile(s.SettingsPath())
	if errors.Is(err, os.ErrNotExist) {
		data = defaultSettingsTemplate
		s.initialConfigCreated = true
	} else if err != nil {
		return err
	}

	merged, changed, err := mergeSettingsWithDefaults(data)
	if err != nil {
		return fmt.Errorf("load settings.json: %w", err)
	}

	var loaded Settings
	if err := json.Unmarshal(merged, &loaded); err != nil {
		return fmt.Errorf("decode settings.json: %w", err)
	}
	s.settings = NormalizeSettings(loaded)
	if !persist {
		return nil
	}
	if s.initialConfigCreated && channel != "" {
		s.settings.Update.Channel = channel
	}
	if s.settings.WebUser != "" && s.settings.WebPass == "" {
		secret, err := generateRandomSecret(32)
		if err != nil {
			return err
		}
		s.settings.WebPass = secret
		s.initialWebPass = secret
		changed = true
	}
	if !s.initialConfigCreated && (changed || s.settings.ClashAPIPort != 0) {
		backup := filepath.Join(s.dir, "settings.pre-ota.json")
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if err := writeFileAtomic(backup, data, 0o600); err != nil {
				return fmt.Errorf("back up settings before migration: %w", err)
			}
		} else if err != nil {
			return err
		}
	}
	if changed || s.initialConfigCreated {
		return s.saveSettings(s.settings)
	}
	return nil
}

func mergeSettingsWithDefaults(raw []byte) ([]byte, bool, error) {
	var defaultsMap map[string]any
	if err := json.Unmarshal(defaultSettingsTemplate, &defaultsMap); err != nil {
		return nil, false, fmt.Errorf("decode embedded template: %w", err)
	}
	var currentMap map[string]any
	if err := json.Unmarshal(raw, &currentMap); err != nil {
		return nil, false, err
	}
	if currentMap == nil {
		currentMap = make(map[string]any)
	}

	changed := false

	// Migrate legacy top-level "update_channel" into "update.channel" before filling defaults.
	if legacyCh, ok := currentMap["update_channel"].(string); ok {
		ch := strings.ToLower(strings.TrimSpace(legacyCh))
		if ch == "dev" || ch == "stable" {
			updateMap, _ := currentMap["update"].(map[string]any)
			if updateMap == nil {
				updateMap = make(map[string]any)
				currentMap["update"] = updateMap
			}
			if _, exists := updateMap["channel"]; !exists {
				updateMap["channel"] = ch
			}
		}
		delete(currentMap, "update_channel")
		changed = true
	}

	if fillMissingKeys(currentMap, defaultsMap) {
		changed = true
	}

	out, err := json.Marshal(currentMap)
	if err != nil {
		return nil, false, err
	}
	return out, changed, nil
}

// fillMissingKeys recursively copies keys from defaults into target without overwriting existing values.
func fillMissingKeys(target, defaults map[string]any) bool {
	changed := false
	for k, defVal := range defaults {
		existing, ok := target[k]
		if !ok {
			target[k] = defVal
			changed = true
			continue
		}
		defSub, defIsMap := defVal.(map[string]any)
		exSub, exIsMap := existing.(map[string]any)
		if defIsMap && exIsMap {
			if fillMissingKeys(exSub, defSub) {
				changed = true
			}
		}
	}
	return changed
}

func (s *Store) saveAccounts(accounts []Account) error {
	if accounts == nil {
		accounts = []Account{}
	}
	data, err := json.MarshalIndent(accounts, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(filepath.Join(s.dir, "accounts.json"), data, 0o600); err != nil {
		return err
	}
	summary, index := summarizeAccounts(accounts)
	s.mu.Lock()
	s.accounts, s.accountIndex, s.summary = accounts, index, summary
	s.mu.Unlock()
	return nil
}

func (s *Store) saveSettings(settings Settings) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(s.SettingsPath(), data, 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.settings = settings
	s.mu.Unlock()
	return nil
}

func cloneAccount(a Account) Account {
	a.Reserved = slices.Clone(a.Reserved)
	return a
}

func (s *Store) GetAccounts() []Account {
	s.mu.RLock()
	accounts := s.accounts
	s.mu.RUnlock()
	out := make([]Account, len(accounts))
	for i, a := range accounts {
		out[i] = cloneAccount(a)
	}
	return out
}

func (s *Store) GetEnabledAccounts() []Account {
	return s.EngineConfig().Accounts
}

type EngineConfig struct {
	Accounts         []Account
	AccountsRevision string
	Settings         Settings
}

// EngineSettings excludes configuration managed by the WebUI and updater.
// Changes to those fields do not require restarting the proxy engine.
func (s Settings) EngineSettings() Settings {
	s.WebAddr, s.WebUser, s.WebPass = "", "", ""
	s.ClashAPIPort, s.ClashAPISecret = 0, ""
	s.Update = UpdateSettings{}
	return s
}

// EngineConfig returns accounts and settings from the same committed snapshot.
func (s *Store) EngineConfig() EngineConfig {
	s.mu.RLock()
	accounts, summary, settings := s.accounts, s.summary, s.settings
	s.mu.RUnlock()
	out := make([]Account, 0, summary.Enabled)
	for _, a := range accounts {
		if a.Enabled {
			out = append(out, cloneAccount(a))
		}
	}
	return EngineConfig{Accounts: out, AccountsRevision: summary.Revision, Settings: settings.EngineSettings()}
}

func (s *Store) GetAccountByID(id string) (Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	i, found := s.accountIndex[id]
	if !found {
		return Account{}, false
	}
	return cloneAccount(s.accounts[i]), true
}

func (s *Store) AddAccount(accounts ...Account) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	next := make([]Account, len(s.accounts), len(s.accounts)+len(accounts))
	copy(next, s.accounts)
	for _, a := range accounts {
		next = append(next, cloneAccount(a))
	}
	return s.saveAccounts(next)
}

func (s *Store) RemoveAccount(id string) (Account, bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	i, found := s.accountIndex[id]
	if !found {
		return Account{}, false, nil
	}
	a := s.accounts[i]
	next := make([]Account, 0, len(s.accounts)-1)
	next = append(next, s.accounts[:i]...)
	next = append(next, s.accounts[i+1:]...)
	if err := s.saveAccounts(next); err != nil {
		return Account{}, false, err
	}
	return cloneAccount(a), true, nil
}

func (s *Store) UpdateAccount(id string, fn func(*Account)) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	i, found := s.accountIndex[id]
	if !found {
		return ErrAccountNotFound
	}
	updated := cloneAccount(s.accounts[i])
	fn(&updated)
	// An identical edit must not force an fsync, list refresh or engine restart.
	if reflect.DeepEqual(updated, s.accounts[i]) {
		return nil
	}
	next := slices.Clone(s.accounts)
	next[i] = cloneAccount(updated)
	return s.saveAccounts(next)
}

func (s *Store) GetSettings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

func (s *Store) SetSettings(settings Settings) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.saveSettings(NormalizeSettings(settings))
}

// UpdateSettings applies a patch to the latest settings, without losing
// concurrent changes to fields outside the patch.
func (s *Store) UpdateSettings(patch func(*Settings) error) (Settings, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	next := s.settings
	if err := patch(&next); err != nil {
		return s.settings, err
	}
	next = NormalizeSettings(next)
	if next != s.settings {
		if err := s.saveSettings(next); err != nil {
			return s.settings, err
		}
	}
	return next, nil
}
