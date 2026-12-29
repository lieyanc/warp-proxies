package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEffectiveProtocolAndLogLevel(t *testing.T) {
	legacyWG := Account{
		ID:            "a1",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
	}
	if got := legacyWG.EffectiveProtocol(); got != ProtocolWireGuard {
		t.Errorf("legacy WG protocol = %q, want wireguard", got)
	}

	legacyMASQUE := Account{
		ID:            "a2",
		PeerPublicKey: "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD\n-----END PUBLIC KEY-----",
	}
	if got := legacyMASQUE.EffectiveProtocol(); got != ProtocolMASQUE {
		t.Errorf("legacy MASQUE protocol = %q, want masque", got)
	}

	explicitMASQUE := Account{ID: "a3", Protocol: ProtocolMASQUE}
	if got := explicitMASQUE.EffectiveProtocol(); got != ProtocolMASQUE {
		t.Errorf("explicit MASQUE protocol = %q, want masque", got)
	}

	if got := NormalizeLogLevel("DEBUG"); got != "debug" {
		t.Errorf("NormalizeLogLevel(DEBUG) = %q, want debug", got)
	}
	if got := NormalizeLogLevel("invalid"); got != "info" {
		t.Errorf("NormalizeLogLevel(invalid) = %q, want info", got)
	}
}

func TestStoreFirstLaunchCreatesSecureConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	s, err := New(dir)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}

	created, user, pass := s.InitialCredentials()
	if !created {
		t.Fatal("expected initial config to be marked created")
	}
	if user != "admin" {
		t.Errorf("initial user = %q, want admin", user)
	}
	if len(pass) < 32 {
		t.Errorf("initial password too short: len=%d", len(pass))
	}

	settings := s.GetSettings()
	if settings.Update.Source != "github" {
		t.Errorf("update.source = %q, want github", settings.Update.Source)
	}
	if settings.Update.ProxyURL != "" {
		t.Errorf("update.proxy_url = %q, want empty", settings.Update.ProxyURL)
	}
	if settings.Update.Channel != "stable" {
		t.Errorf("update.channel = %q, want stable", settings.Update.Channel)
	}
	if settings.Update.Repo != DefaultUpdateRepo {
		t.Errorf("update.repo = %q, want %q", settings.Update.Repo, DefaultUpdateRepo)
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("data dir perm = %o, want 0700", perm)
		}
		fileInfo, err := os.Stat(s.SettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("settings.json perm = %o, want 0600", perm)
		}
	}
}

func TestStoreMigratesLegacyAndFillsMissingKeys(t *testing.T) {
	dir := t.TempDir()
	legacy := `{
  "proxy_host": "0.0.0.0",
  "socks_port": 2080,
  "web_user": "ops",
  "web_pass": "existing-secret",
  "update_channel": "dev"
}`
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := New(dir)
	if err != nil {
		t.Fatalf("store.New failed: %v", err)
	}
	created, _, _ := s.InitialCredentials()
	if created {
		t.Fatal("existing config should not report initial creation")
	}

	got := s.GetSettings()
	if got.ProxyHost != "0.0.0.0" || got.SocksPort != 2080 {
		t.Errorf("user values overwritten: host=%q socks=%d", got.ProxyHost, got.SocksPort)
	}
	if got.WebUser != "ops" || got.WebPass != "existing-secret" {
		t.Errorf("existing credentials overwritten: user=%q pass=%q", got.WebUser, got.WebPass)
	}
	if got.Update.Channel != "dev" {
		t.Errorf("legacy update_channel not migrated: got %q, want dev", got.Update.Channel)
	}
	if got.Update.Source != "github" || got.Update.ProxyURL != "" || got.Update.CheckInterval != 3600 {
		t.Errorf("missing update defaults not filled: %+v", got.Update)
	}

	// Verify persisted file has update block and no stale update_channel key.
	raw, err := os.ReadFile(s.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	if _, hasLegacy := persisted["update_channel"]; hasLegacy {
		t.Error("stale update_channel key was not cleaned up")
	}
	if _, hasUpdate := persisted["update"]; !hasUpdate {
		t.Error("persisted settings missing update object")
	}
}

func TestInitialChannelAndSettingsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := NewWithChannel(dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(s.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := NewWithChannel(dir, "stable")
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(s.SettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || reopened.GetSettings().Update.Channel != "dev" {
		t.Fatal("restarting rewrote unchanged settings or overrode the initial channel")
	}
}

func TestUpgradePreflightAndSettingsMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"clash_api_port":9097,"clash_api_secret":"old"}`
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckUpgrade(dir); err == nil || !strings.Contains(err.Error(), "clash_api_port") {
		t.Fatalf("expected actionable Clash API error, got %v", err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("preflight changed directory: %v, %v", files, err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.GetSettings()
	if cfg.WebUser != "admin" || cfg.WebPass == "" || cfg.ClashAPISecret != "old" {
		t.Fatal("migration lost the legacy configuration or left an empty password")
	}
	backup, err := os.ReadFile(filepath.Join(dir, "settings.pre-ota.json"))
	if err != nil || string(backup) != legacy {
		t.Fatalf("original settings were not preserved, err=%v", err)
	}
}

func TestLegacyRoutesLoadDisabledAndBecomeIndependent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts.json")
	const old = `[
		{"id":"a","enabled":true,"protocol":"masque","private_key":"test-key"},
		{"id":"b","enabled":true,"gool_outer_id":"a","token":"test-token"},
		{"id":"c","enabled":true,"protocol":"masque"},
		{"id":"d","enabled":true,"gool_outer_id":"missing","protocol":"masque"}
	]`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckUpgrade(dir); err != nil {
		t.Fatal(err)
	}
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != old {
		t.Fatal("startup or preflight rewrote the account file")
	}
	if enabled := s.GetEnabledAccounts(); len(enabled) != 1 || enabled[0].ID != "c" {
		t.Fatal("a retired route became a direct outbound")
	}
	if a, ok := s.GetAccountByID("a"); !ok || a.PrivateKey != "test-key" {
		t.Fatal("lost previous account")
	}
	if err := s.UpdateAccount("b", func(a *Account) { a.Enabled = true }); err != nil {
		t.Fatal(err)
	}
	stats := s.AccountSummary()
	if stats.Enabled != 2 || stats.MASQUE != 1 || stats.LegacyWG != 1 || stats.MigrationError == nil {
		t.Fatalf("unexpected summary: %+v", stats)
	}
	if raw, err := os.ReadFile(path); err != nil || strings.Contains(string(raw), "gool_outer_id") {
		t.Fatal("retired association survived a save")
	}
	s, err = New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := s.GetAccountByID("a"); a.Enabled {
		t.Fatal("another account was enabled")
	}
	if _, removed, err := s.RemoveAccount("a"); err != nil || !removed {
		t.Fatalf("single-account deletion failed: %v", err)
	}
	if b, ok := s.GetAccountByID("b"); !ok || !b.Enabled || b.Token != "test-token" {
		t.Fatal("deletion affected a different account")
	}
}

func TestFailedWritesPreserveMemory(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddAccount(Account{ID: "a", Reserved: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	prev := s.GetSettings()
	next := prev
	next.Update.Enabled = true
	s.dir = filepath.Join(s.dir, "missing")
	if err := s.SetSettings(next); err == nil || s.GetSettings() != prev {
		t.Fatal("settings changed on failed write")
	}
	if err := s.AddAccount(Account{ID: "b"}); err == nil {
		t.Fatal("expected add to fail")
	}
	if err := s.UpdateAccount("a", func(a *Account) { a.Reserved[0] = 2 }); err == nil {
		t.Fatal("expected update to fail")
	}
	if _, _, err := s.RemoveAccount("a"); err == nil {
		t.Fatal("expected remove to fail")
	}
	if !reflect.DeepEqual(s.GetAccounts(), []Account{{ID: "a", Reserved: []byte{1}}}) {
		t.Fatal("accounts changed on failed writes")
	}
}

func TestCommittedAccountSnapshots(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := s.AccountSummary().Revision
	account := Account{ID: "one", Enabled: true, Reserved: []byte{7}}
	if err := s.AddAccount(account); err != nil {
		t.Fatal(err)
	}
	account.Reserved[0] = 99
	s.GetAccounts()[0].Reserved[0] = 98
	s.GetEnabledAccounts()[0].Reserved[0] = 97
	a, _ := s.GetAccountByID("one")
	a.Reserved[0] = 96
	cur, _ := s.GetAccountByID("one")
	if cur.Reserved[0] != 7 {
		t.Fatal("account snapshot mutated through a shared slice")
	}
	before := s.AccountSummary()
	if first == "" || before.Revision == first || before.Enabled != 1 || before.MigrationError == nil {
		t.Fatalf("incorrect summary after creation: %+v", before)
	}
	if err := s.UpdateAccount("one", func(a *Account) { a.Enabled = false }); err != nil {
		t.Fatal(err)
	}
	after := s.AccountSummary()
	if before.Revision == after.Revision || after.Enabled != 0 || after.MigrationError != nil {
		t.Fatalf("stale summary after edit: %+v", after)
	}
	s.dir = filepath.Join(s.dir, "missing")
	if err := s.AddAccount(Account{ID: "two"}); err == nil || after != s.AccountSummary() {
		t.Fatal("failed account save changed the published summary")
	}
}

func TestConcurrentSettingsPatches(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	initial := s.GetSettings()
	entered, release := make(chan struct{}), make(chan struct{})
	results := make(chan error, 2)
	go func() {
		_, err := s.UpdateSettings(func(next *Settings) error {
			next.ProxyHost = "localhost"
			close(entered)
			<-release
			return nil
		})
		results <- err
	}()
	<-entered
	go func() {
		_, err := s.UpdateSettings(func(next *Settings) error {
			next.RotationMode = "fixed"
			return nil
		})
		results <- err
	}()
	snapshot := make(chan Settings, 1)
	go func() { snapshot <- s.GetSettings() }()
	select {
	case got := <-snapshot:
		if got != initial {
			t.Error("reader saw uncommitted settings")
		}
	case <-time.After(time.Second):
		t.Error("reader blocked behind an in-progress write")
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	reloaded, err := New(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.GetSettings(); got.ProxyHost != "localhost" || got.RotationMode != "fixed" || got != s.GetSettings() {
		t.Fatal("lost concurrent settings patch")
	}
}

func TestAccountIndexAndIdenticalPatch(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddAccount(Account{ID: "first"}, Account{ID: "last", Reserved: []byte{1, 2}, Name: "same"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.RemoveAccount("first"); err != nil || !ok {
		t.Fatalf("remove first: %v, %v", ok, err)
	}
	if _, ok := s.GetAccountByID("first"); ok {
		t.Fatal("removed account is still indexed")
	}
	s, err = New(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	before := s.AccountSummary().Revision
	s.dir = filepath.Join(s.dir, "missing")
	if err := s.UpdateAccount("last", func(a *Account) { a.Name = "same" }); err != nil || s.AccountSummary().Revision != before {
		t.Fatalf("identical patch wrote to disk or invalidated account list: %v", err)
	}
	if got, ok := s.GetAccountByID("last"); !ok || got.Name != "same" {
		t.Fatal("account index out of sync after deletion and reload")
	}
}
