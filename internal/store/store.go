package store

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

//go:embed default_settings.json
var defaultSettingsTemplate []byte

var ErrAccountNotFound = errors.New("account not found")

type Store struct {
	mu                   sync.RWMutex
	dir                  string
	accounts             []Account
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
	return s.AccountSummary().CheckUpgrade(s.GetSettings().ClashAPIPort)
}

type AccountSummary struct {
	Total, Enabled, MASQUE, LegacyWG int
	MigrationError                   error
}

// AccountSummary counts devices and checks each selectable route as a unit.
// The inner account is where the user can migrate or disable a Gool pair.
func (s *Store) AccountSummary() AccountSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byID := make(map[string]*Account, len(s.accounts))
	outerIDs := make(map[string]bool)
	for i := range s.accounts {
		a := &s.accounts[i]
		byID[a.ID] = a
		if a.GoolOuterID != "" {
			outerIDs[a.GoolOuterID] = true
		}
	}

	stats := AccountSummary{Total: len(s.accounts)}
	var issues []error
	for _, a := range s.accounts {
		legacy := a.EffectiveProtocol() == ProtocolWireGuard
		if legacy {
			stats.LegacyWG++
		}
		if !a.Enabled || outerIDs[a.ID] {
			continue
		}
		stats.Enabled++
		if a.GoolOuterID != "" {
			outer := byID[a.GoolOuterID]
			if outer == nil || !outer.Enabled {
				issues = append(issues, fmt.Errorf("Repair or disable Gool pair %q in Accounts. Its outer is missing or disabled.", a.Name))
				continue
			}
			stats.Enabled++
			legacy = legacy || outer.EffectiveProtocol() == ProtocolWireGuard
		}
		if legacy {
			issues = append(issues, fmt.Errorf("Migrate or disable %q in Accounts. It still uses WireGuard.", a.Name))
			continue
		}
		stats.MASQUE++
	}
	stats.MigrationError = errors.Join(issues...)
	return stats
}

func (a AccountSummary) CheckUpgrade(clashPort uint16) error {
	if clashPort != 0 {
		return errors.Join(a.MigrationError, errors.New("Disable the unsupported Clash API in Settings (clash_api_port = 0)."))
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

func (s *Store) load(channel string, persist bool) error {
	// Load accounts
	accPath := filepath.Join(s.dir, "accounts.json")
	if data, err := os.ReadFile(accPath); err == nil {
		if err := json.Unmarshal(data, &s.accounts); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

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
	s.accounts = accounts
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
	s.settings = settings
	return nil
}

func (s *Store) GetAccounts() []Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Account, len(s.accounts))
	copy(out, s.accounts)
	return out
}

func (s *Store) GetEnabledAccounts() []Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Outer nodes belong to the pair even when the inner node is disabled.
	outerEnabled := make(map[string]bool)
	for _, a := range s.accounts {
		if a.GoolOuterID != "" {
			outerEnabled[a.GoolOuterID] = a.Enabled
		}
	}
	var out []Account
	for _, a := range s.accounts {
		innerEnabled, outer := outerEnabled[a.ID]
		if a.Enabled && (!outer || innerEnabled) {
			out = append(out, a)
		}
	}
	return out
}

func (s *Store) GetAccountByID(id string) (Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.accounts {
		if a.ID == id {
			return a, true
		}
	}
	return Account{}, false
}

func (s *Store) AddAccount(accounts ...Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveAccounts(append(slices.Clip(s.accounts), accounts...))
}

// RemoveAccount removes the inner node and its outer in one write.
func (s *Store) RemoveAccount(id string) (Account, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.accounts {
		if a.ID == id {
			next := slices.DeleteFunc(slices.Clone(s.accounts), func(item Account) bool {
				return item.ID == id || (a.GoolOuterID != "" && item.ID == a.GoolOuterID)
			})
			if err := s.saveAccounts(next); err != nil {
				return Account{}, false, err
			}
			return a, true, nil
		}
	}
	return Account{}, false, nil
}

func (s *Store) UpdateAccount(id string, fn func(*Account)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.accounts {
		if s.accounts[i].ID == id {
			next := slices.Clone(s.accounts)
			next[i].Reserved = slices.Clone(next[i].Reserved)
			fn(&next[i])
			if outerID := next[i].GoolOuterID; outerID != "" && next[i].Enabled != s.accounts[i].Enabled {
				for j := range next {
					if next[j].ID == outerID {
						next[j].Enabled = next[i].Enabled
					}
				}
			}
			return s.saveAccounts(next)
		}
	}
	return ErrAccountNotFound
}

func (s *Store) GetSettings() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

func (s *Store) SetSettings(settings Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveSettings(NormalizeSettings(settings))
}
