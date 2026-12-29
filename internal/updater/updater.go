package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/version"
)

const (
	checkTimeout             = 30 * time.Second
	downloadTimeout          = 30 * time.Minute
	busyWaitTimeout          = 10 * time.Minute
	busyPollInterval         = 2 * time.Second
	maxReleaseBodySize       = 2 << 20
	maxManifestSize          = 64 << 10
	maxChecksumSize          = 64 << 10
	maxSignatureSize         = 4 << 10
	maxBinarySize      int64 = 512 << 20

	binaryPrefix = "warp-proxies-"

	updateProgressChecking      = 5
	updateProgressReleaseFound  = 10
	updateProgressDownloadStart = 10
	updateProgressDownloadDone  = 90
	updateProgressVerifyStart   = 92
	updateProgressVerifyDone    = 95
	updateProgressApplying      = 98
	updateProgressComplete      = 100
)

var (
	githubBaseURL    = "https://github.com"
	errPolicyChanged = errors.New("update policy changed")
	// Embedded Ed25519 public key (64 hex chars). Leave empty until UPDATE_SIGNING_KEY
	// is configured in GitHub Actions; when a .sig asset is present on a release,
	// verification is always mandatory and rejects empty/mismatched keys.
	signingPublicKeyHex = ""
	// Optional custom transport hook for deterministic in-process tests.
	testRoundTripper http.RoundTripper
)

type Config = store.UpdateSettings

type Status struct {
	State            string  `json:"state"`
	CurrentVersion   string  `json:"current_version"`
	CurrentCommit    string  `json:"current_commit"`
	LatestVersion    string  `json:"latest_version,omitempty"`
	IsPrerelease     bool    `json:"is_prerelease,omitempty"`
	ReleaseNotes     string  `json:"release_notes,omitempty"`
	HasUpdate        bool    `json:"has_update"`
	Progress         float64 `json:"progress"`
	DownloadProgress float64 `json:"download_progress"`
	Error            string  `json:"error,omitempty"`
	LastCheck        string  `json:"last_check,omitempty"`
}

type CheckResult struct {
	CurrentVersion string `json:"current_version"`
	CurrentCommit  string `json:"current_commit"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Channel        string `json:"channel"`
	HasUpdate      bool   `json:"has_update"`
	IsPrerelease   bool   `json:"is_prerelease,omitempty"`
	ReleaseNotes   string `json:"release_notes,omitempty"`
	CheckedAt      string `json:"checked_at"`
}

type RestartHooks struct {
	CheckUpgrade  func() error
	BeforeExec    func(tag string) error
	OnExecFailure func(error)
	IsBusy        func() bool
}

type Updater struct {
	cfg           func() Config
	dataDir       func() string
	logger        *slog.Logger
	hooks         RestartHooks
	client        *http.Client
	policyChanged chan struct{}

	mu     sync.RWMutex
	status Status

	bgCtx     context.Context
	cancelRun context.CancelCauseFunc
	automatic bool

	pendingBinaryPath string
	pendingTag        string
	pendingHash       string
	updateConfig      Config
}

type releaseManifest struct {
	Version      string            `json:"version"`
	Commit       string            `json:"commit"`
	BuildTime    string            `json:"build_time"`
	Tag          string            `json:"tag"`
	Assets       map[string]string `json:"assets"`
	ReleaseNotes string            `json:"release_notes,omitempty"`
}

type releaseInfo struct {
	TagName      string
	DownloadTag  string
	Commit       string
	BuildTime    string
	Prerelease   bool
	Body         string
	BinaryURL    string
	ChecksumURL  string
	SignatureURL string
	ExpectedHash string
}

type proxyRelease struct {
	TagName string `json:"tag_name"`
	Body    string `json:"body"`
}

func New(
	cfg func() Config,
	dataDir func() string,
	logger *slog.Logger,
	hooks RestartHooks,
) *Updater {
	if logger == nil {
		logger = slog.Default()
	}
	return &Updater{
		cfg:           cfg,
		dataDir:       dataDir,
		logger:        logger,
		hooks:         hooks,
		client:        newHTTPClient(),
		policyChanged: make(chan struct{}, 1),
		status: Status{
			State:          "idle",
			CurrentVersion: version.Version,
			CurrentCommit:  version.Commit,
		},
	}
}

func (u *Updater) ConfirmHealthy() {
	cleanupSuccessfulBackup(u.logger)
}

func (u *Updater) Status() Status {
	u.mu.RLock()
	defer u.mu.RUnlock()
	s := u.status
	s.CurrentVersion = version.Version
	s.CurrentCommit = version.Commit
	return s
}

func (u *Updater) CheckOnly(ctx context.Context) (CheckResult, error) {
	cfg := normalizeConfig(u.cfg())
	now := time.Now().UTC().Format(time.RFC3339)
	result := CheckResult{
		CurrentVersion: version.Version,
		CurrentCommit:  version.Commit,
		Channel:        cfg.Channel,
		CheckedAt:      now,
	}

	release, err := u.checkForUpdate(ctx, cfg)
	if err != nil {
		return result, err
	}

	if release != nil {
		result.HasUpdate = true
		result.LatestVersion = release.TagName
		result.IsPrerelease = release.Prerelease
		result.ReleaseNotes = release.Body
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if !sameFeed(cfg, normalizeConfig(u.cfg())) {
		return CheckResult{}, errors.New("update policy changed, please check again")
	}
	// A check can report a newer build without changing the package being
	// downloaded, presented for confirmation, or installed.
	if !isActiveState(u.status.State) {
		u.status = Status{
			State: "idle", LastCheck: now, HasUpdate: result.HasUpdate,
			LatestVersion: result.LatestVersion, IsPrerelease: result.IsPrerelease,
			ReleaseNotes: result.ReleaseNotes,
		}
	}
	return result, nil
}

func sameFeed(a, b Config) bool {
	return a.Channel == b.Channel && a.Source == b.Source && a.Repo == b.Repo && a.ProxyURL == b.ProxyURL
}

// PolicyChanged invalidates the old feed and wakes the scheduler even when
// it was disabled or sleeping on a long interval.
func (u *Updater) PolicyChanged(previous Config) {
	u.mu.Lock()
	current := normalizeConfig(u.cfg())
	changed := !sameFeed(previous, current)
	if isInstalling(u.status.State) {
		if u.cancelRun != nil && (!sameFeed(u.updateConfig, current) || (u.automatic && !current.Enabled)) {
			u.cancelRun(errPolicyChanged)
		}
	} else if changed {
		u.clearPendingLocked()
	}
	u.mu.Unlock()
	select {
	case u.policyChanged <- struct{}{}:
	default:
	}
}

// StartUpdate reserves the run before returning so an overlapping apply
// cannot be acknowledged as a second successful request.
func (u *Updater) StartUpdate(expectedVersion string) bool {
	run := u.reserveUpdate(u.bgContext(), expectedVersion, false)
	if run == nil {
		return false
	}
	go run()
	return true
}

func (u *Updater) ApplyPending(expectedVersion string) error {
	parent := u.bgContext()
	u.mu.Lock()
	path, tag, expectedHash, cfg := u.pendingBinaryPath, u.pendingTag, u.pendingHash, u.updateConfig
	if u.status.State != "ready" || path == "" {
		u.mu.Unlock()
		return errors.New("no pending update to apply")
	}
	if !sameFeed(cfg, normalizeConfig(u.cfg())) {
		u.clearPendingLocked()
		u.mu.Unlock()
		return errors.New("update policy changed, please check again")
	}
	if expectedVersion != "" && expectedVersion != tag {
		u.mu.Unlock()
		return errors.New("pending version changed, please confirm the new version")
	}
	u.status.State = "applying"
	u.status.Progress = updateProgressApplying
	u.pendingBinaryPath, u.pendingTag, u.pendingHash = "", "", ""
	ctx, cancel := context.WithCancelCause(parent)
	u.cancelRun, u.automatic = cancel, false
	u.mu.Unlock()

	go func() {
		defer cancel(nil)
		u.finishUpdate(ctx, cfg, path, tag, expectedHash)
	}()
	return nil
}

func (u *Updater) DismissPending() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.status.State == "ready" {
		u.clearPendingLocked()
	}
}

func (u *Updater) clearPendingLocked() {
	if u.pendingBinaryPath != "" {
		_ = os.Remove(u.pendingBinaryPath)
	}
	u.pendingBinaryPath, u.pendingTag, u.pendingHash = "", "", ""
	u.updateConfig = Config{}
	u.cancelRun = nil
	u.status = Status{State: "idle"}
}

func (u *Updater) StartBackground(ctx context.Context) {
	u.mu.Lock()
	if u.bgCtx != nil {
		u.mu.Unlock()
		return
	}
	u.bgCtx = ctx
	u.mu.Unlock()
	u.logger.Info("update background checker started")
	go u.loop(ctx)
}

func (u *Updater) bgContext() context.Context {
	u.mu.RLock()
	ctx := u.bgCtx
	u.mu.RUnlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func (u *Updater) loop(ctx context.Context) {
	defer u.client.CloseIdleConnections()
	cfg := normalizeConfig(u.cfg())
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	if !cfg.Enabled {
		timer.Stop()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.policyChanged:
			if cfg == normalizeConfig(u.cfg()) {
				continue // already observed this change after the preceding check
			}
		case <-timer.C:
			u.checkAndUpdate(ctx)
		}
		next := normalizeConfig(u.cfg())
		switch {
		case !next.Enabled:
			timer.Stop()
		case !cfg.Enabled || !sameFeed(cfg, next):
			timer.Reset(30 * time.Second)
		default:
			timer.Reset(max(time.Minute, time.Duration(next.CheckInterval)*time.Second))
		}
		cfg = next
	}
}

func (u *Updater) checkAndUpdate(ctx context.Context) {
	if run := u.reserveUpdate(ctx, "", true); run != nil {
		run()
	}
}

func (u *Updater) reserveUpdate(parent context.Context, expectedVersion string, automatic bool) func() {
	u.mu.Lock()
	defer u.mu.Unlock()
	cfg := normalizeConfig(u.cfg())
	if parent.Err() != nil || isActiveState(u.status.State) || (automatic && !cfg.Enabled) {
		return nil
	}
	ctx, cancel := context.WithCancelCause(parent)
	u.cancelRun, u.automatic, u.updateConfig = cancel, automatic, cfg
	u.status = Status{State: "checking", Progress: updateProgressChecking}
	return func() {
		defer cancel(nil)
		u.runUpdate(ctx, cfg, expectedVersion)
	}
}

func (u *Updater) runUpdate(ctx context.Context, cfg Config, expectedVersion string) {
	if u.hooks.CheckUpgrade != nil {
		if err := u.hooks.CheckUpgrade(); err != nil {
			u.setError(ctx, err.Error())
			return
		}
	}
	release, err := u.checkForUpdate(ctx, cfg)
	if err != nil {
		u.setError(ctx, "check failed: "+err.Error())
		return
	}
	if ctx.Err() != nil || !sameFeed(cfg, normalizeConfig(u.cfg())) {
		u.setError(ctx, "update canceled or policy changed, please check again")
		return
	}
	if release == nil {
		u.mu.Lock()
		u.cancelRun = nil
		u.status = Status{State: "idle", LastCheck: time.Now().UTC().Format(time.RFC3339)}
		u.mu.Unlock()
		return
	}
	if expectedVersion != "" && expectedVersion != release.TagName {
		u.setError(ctx, "release changed, please check again and confirm the new version")
		return
	}
	u.mu.Lock()
	u.status.HasUpdate = true
	u.status.LatestVersion = release.TagName
	u.status.IsPrerelease = release.Prerelease
	u.status.ReleaseNotes = release.Body
	u.status.LastCheck = time.Now().UTC().Format(time.RFC3339)
	u.status.Progress = updateProgressReleaseFound
	u.mu.Unlock()

	if err := preflightApply(); err != nil {
		u.setError(ctx, "preflight failed: "+err.Error())
		return
	}
	path, err := u.download(ctx, release)
	if err != nil {
		u.setError(ctx, "download failed: "+err.Error())
		return
	}

	u.mu.Lock()
	if ctx.Err() != nil || !sameFeed(cfg, normalizeConfig(u.cfg())) {
		u.mu.Unlock()
		_ = os.Remove(path)
		u.setError(ctx, "update policy changed, please check again")
		return
	}
	u.status.DownloadProgress = 0
	if cfg.Channel == "stable" && !developmentBuild(version.Version) {
		u.status.State = "applying"
		u.status.Progress = updateProgressApplying
		u.mu.Unlock()
		u.finishUpdate(ctx, cfg, path, release.TagName, release.ExpectedHash)
		return
	}
	u.status.State = "ready"
	u.status.Progress = updateProgressVerifyDone
	u.pendingBinaryPath, u.pendingTag, u.pendingHash = path, release.TagName, release.ExpectedHash
	u.cancelRun = nil
	u.mu.Unlock()
	u.logger.Info("update ready, waiting for confirmation", "version", release.TagName)
}

func (u *Updater) finishUpdate(ctx context.Context, cfg Config, path, tag, expectedHash string) {
	if err := u.waitForIdle(ctx); err != nil {
		_ = os.Remove(path)
		u.setError(ctx, "apply deferred: "+err.Error())
		return
	}
	if ctx.Err() != nil || !sameFeed(cfg, normalizeConfig(u.cfg())) {
		_ = os.Remove(path)
		u.setError(ctx, "update policy changed, please check again")
		return
	}
	if err := u.applyUpdate(path, tag, expectedHash); err != nil {
		_ = os.Remove(path)
		u.setError(ctx, "apply failed: "+err.Error())
		u.notifyExecFailure(err)
	}
}

func isInstalling(state string) bool {
	return state == "checking" || state == "downloading" || state == "applying"
}

func isActiveState(state string) bool {
	return state == "ready" || isInstalling(state)
}

func (u *Updater) setError(ctx context.Context, msg string) {
	u.mu.Lock()
	// Keep the operation reserved until its worker has removed temporary
	// files. A canceled feed must not leave its release visible to the UI.
	if errors.Is(context.Cause(ctx), errPolicyChanged) {
		u.clearPendingLocked()
		u.mu.Unlock()
		return
	}
	u.cancelRun = nil
	u.status.State = "failed"
	u.status.Error = msg
	u.status.LastCheck = time.Now().UTC().Format(time.RFC3339)
	u.mu.Unlock()
	u.logger.Warn("update failed", "err", msg)
}

func (u *Updater) notifyExecFailure(err error) {
	if err != nil && u.hooks.OnExecFailure != nil {
		u.hooks.OnExecFailure(err)
	}
}

func normalizeConfig(cfg Config) Config {
	defaults := store.DefaultUpdateSettings()
	cfg.Channel = strings.ToLower(strings.TrimSpace(cfg.Channel))
	if cfg.Channel == "" {
		cfg.Channel = defaults.Channel
	}
	cfg.Source = strings.ToLower(strings.TrimSpace(cfg.Source))
	if cfg.Source == "" {
		cfg.Source = defaults.Source
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = defaults.CheckInterval
	}
	cfg.ProxyURL = strings.TrimRight(strings.TrimSpace(cfg.ProxyURL), "/")
	cfg.Repo = strings.Trim(strings.TrimSpace(cfg.Repo), "/")
	if cfg.Repo == "" {
		cfg.Repo = defaults.Repo
	}
	return cfg
}

func ValidateConfig(cfg Config) error {
	ch := strings.ToLower(strings.TrimSpace(cfg.Channel))
	if ch != "" && ch != "stable" && ch != "dev" {
		return fmt.Errorf("update.channel must be 'stable' or 'dev'")
	}
	src := strings.ToLower(strings.TrimSpace(cfg.Source))
	if src == "" {
		src = "github"
	}
	if src != "github" && src != "proxy" {
		return fmt.Errorf("update.source must be 'github' or 'proxy'")
	}
	if src == "proxy" {
		raw := strings.TrimSpace(cfg.ProxyURL)
		if raw == "" {
			return fmt.Errorf("update.proxy_url is required when update.source is 'proxy'")
		}
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("update.proxy_url must be a valid http:// or https:// URL")
		}
	}
	if cfg.CheckInterval != 0 && cfg.CheckInterval < 60 {
		return fmt.Errorf("update.check_interval must be at least 60 seconds")
	}
	if repo := strings.Trim(strings.TrimSpace(cfg.Repo), "/"); repo != "" {
		if _, _, err := splitRepo(repo); err != nil {
			return err
		}
	}
	return nil
}

func (u *Updater) checkForUpdate(ctx context.Context, cfg Config) (*releaseInfo, error) {
	if cfg.Channel != "stable" && cfg.Channel != "dev" {
		return nil, fmt.Errorf("unsupported update channel %q", cfg.Channel)
	}
	if _, _, err := splitRepo(cfg.Repo); err != nil {
		return nil, err
	}

	checkCtx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	var (
		release *releaseInfo
		err     error
	)
	switch cfg.Source {
	case "github":
		release, err = u.fetchReleaseFromGitHub(checkCtx, cfg)
	case "proxy":
		release, err = u.fetchReleaseViaProxy(checkCtx, cfg)
	default:
		return nil, fmt.Errorf("unsupported update source %q", cfg.Source)
	}
	if err != nil || release == nil {
		return release, err
	}
	if !u.isNewer(release.TagName, release.Commit, cfg.Channel) {
		u.logger.Info("already up to date", "version", release.TagName)
		return nil, nil
	}
	return release, nil
}

func (u *Updater) fetchReleaseFromGitHub(ctx context.Context, cfg Config) (*releaseInfo, error) {
	base := strings.TrimRight(githubBaseURL, "/") + "/" + cfg.Repo + "/releases"
	downloadTag := "dev"
	manifestURL := base + "/download/dev/version.json"
	if cfg.Channel == "stable" {
		downloadTag = ""
		manifestURL = base + "/latest/download/version.json"
	}

	manifest, err := u.fetchManifest(ctx, manifestURL, func(m releaseManifest) string {
		return base + "/download/" + url.PathEscape(m.Tag) + "/version.json.sig"
	})
	if errors.Is(err, errManifestNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := validateManifestForChannel(manifest, cfg.Channel); err != nil {
		return nil, err
	}
	if cfg.Channel == "stable" {
		downloadTag = manifest.Tag
	}

	assetBase := base + "/download/" + url.PathEscape(downloadTag) + "/"
	return releaseFromManifest(manifest, cfg.Channel, assetBase, "")
}

func (u *Updater) fetchReleaseViaProxy(ctx context.Context, cfg Config) (*releaseInfo, error) {
	if strings.TrimSpace(cfg.ProxyURL) == "" {
		return nil, fmt.Errorf("update.proxy_url is required when update.source is proxy")
	}
	parsed, err := url.Parse(cfg.ProxyURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid update.proxy_url %q", cfg.ProxyURL)
	}
	owner, repo, err := splitRepo(cfg.Repo)
	if err != nil {
		return nil, err
	}
	lookupTag := "dev"
	if cfg.Channel == "stable" {
		lookupTag = "latest"
	}
	apiURL := cfg.ProxyURL + "/api/releases/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/" + lookupTag
	body, err := u.httpGet(ctx, apiURL, maxReleaseBodySize)
	if errors.Is(err, errReleaseNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("fetch proxy release: %w", err)
	}
	var meta proxyRelease
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("decode proxy release: %w", err)
	}

	downloadTag := "dev"
	if cfg.Channel == "stable" {
		downloadTag = strings.TrimSpace(meta.TagName)
		if _, err := sanitizePathPart(downloadTag); err != nil {
			return nil, fmt.Errorf("invalid proxy release tag: %w", err)
		}
	} else if tag := strings.TrimSpace(meta.TagName); tag != "" && tag != "dev" {
		return nil, fmt.Errorf("proxy development release tag must be dev, got %q", meta.TagName)
	}

	assetBase := cfg.ProxyURL + "/download/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + "/" + url.PathEscape(downloadTag) + "/"
	manifest, err := u.fetchManifest(ctx, assetBase+"version.json", func(releaseManifest) string {
		return assetBase + "version.json.sig"
	})
	if err != nil {
		return nil, err
	}
	if err := validateManifestForChannel(manifest, cfg.Channel); err != nil {
		return nil, err
	}
	if manifest.Tag != downloadTag {
		return nil, fmt.Errorf("manifest tag %q does not match release tag %q", manifest.Tag, downloadTag)
	}
	return releaseFromManifest(manifest, cfg.Channel, assetBase, meta.Body)
}

func releaseFromManifest(manifest releaseManifest, channel, assetBase, notes string) (*releaseInfo, error) {
	target := targetName()
	expectedHash, ok := manifest.Assets[target]
	if !ok {
		return nil, fmt.Errorf("manifest does not contain target %q", target)
	}
	// Prefer notes bound to this build; the proxy's rolling release body may
	// describe a different revision. Keep the fallback for older manifests.
	if strings.TrimSpace(manifest.ReleaseNotes) != "" {
		notes = manifest.ReleaseNotes
	}
	return &releaseInfo{
		TagName:      manifest.Version,
		DownloadTag:  manifest.Tag,
		Commit:       manifest.Commit,
		BuildTime:    manifest.BuildTime,
		Prerelease:   channel == "dev",
		Body:         notes,
		BinaryURL:    assetBase + url.PathEscape(target),
		ChecksumURL:  assetBase + "SHA256SUMS",
		SignatureURL: assetBase + "SHA256SUMS.sig",
		ExpectedHash: strings.ToLower(expectedHash),
	}, nil
}

var (
	errReleaseNotFound  = errors.New("release not found")
	errManifestNotFound = errors.New("version manifest not found")
)

func (u *Updater) fetchManifest(ctx context.Context, manifestURL string, signatureURL func(releaseManifest) string) (releaseManifest, error) {
	u.logger.Info("checking update manifest", "url", manifestURL)
	body, err := u.httpGet(ctx, manifestURL, maxManifestSize)
	if err != nil {
		if errors.Is(err, errReleaseNotFound) {
			return releaseManifest{}, errManifestNotFound
		}
		return releaseManifest{}, err
	}
	var manifest releaseManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return releaseManifest{}, fmt.Errorf("decode version manifest: %w", err)
	}
	if err := validateManifest(manifest); err != nil {
		return releaseManifest{}, err
	}
	if err := u.verifyOptionalSignature(ctx, body, signatureURL(manifest)); err != nil {
		return releaseManifest{}, fmt.Errorf("verify version manifest: %w", err)
	}
	return manifest, nil
}

func validateManifest(manifest releaseManifest) error {
	if _, err := sanitizePathPart(manifest.Version); err != nil {
		return fmt.Errorf("invalid manifest version: %w", err)
	}
	if _, err := sanitizePathPart(manifest.Tag); err != nil {
		return fmt.Errorf("invalid manifest tag: %w", err)
	}
	commit := strings.TrimSpace(manifest.Commit)
	if (len(commit) != 40 && len(commit) != 64) || !isHexCommit(commit) {
		return fmt.Errorf("manifest commit must be a full hexadecimal Git commit")
	}
	if len(manifest.BuildTime) > 128 {
		return fmt.Errorf("manifest build time is too long")
	}
	if len(manifest.Assets) == 0 || len(manifest.Assets) > 32 {
		return fmt.Errorf("manifest assets must contain between 1 and 32 entries")
	}
	for name, digest := range manifest.Assets {
		if _, err := sanitizePathPart(name); err != nil || !strings.HasPrefix(name, binaryPrefix) {
			return fmt.Errorf("manifest contains invalid asset name %q", name)
		}
		if len(digest) != sha256.Size*2 {
			return fmt.Errorf("manifest asset %q has invalid sha256 digest length", name)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return fmt.Errorf("manifest asset %q has invalid sha256 digest: %w", name, err)
		}
	}
	return nil
}

func validateManifestForChannel(manifest releaseManifest, channel string) error {
	switch channel {
	case "stable":
		if manifest.Tag != manifest.Version {
			return fmt.Errorf("stable manifest version %q does not match tag %q", manifest.Version, manifest.Tag)
		}
		if !strings.HasPrefix(manifest.Version, "v") {
			return fmt.Errorf("stable manifest contains invalid semantic version %q", manifest.Version)
		}
		if _, ok := parseSemver(strings.TrimPrefix(manifest.Version, "v")); !ok {
			return fmt.Errorf("stable manifest contains invalid semantic version %q", manifest.Version)
		}
	case "dev":
		if manifest.Tag != "dev" {
			return fmt.Errorf("development manifest tag must be dev, got %q", manifest.Tag)
		}
		_, tagCommit := parseDevTag(manifest.Version)
		if tagCommit == "" {
			return fmt.Errorf("development manifest contains invalid version %q", manifest.Version)
		}
		if manifestCommit := normalizeCommit(manifest.Commit); manifestCommit == "" || manifestCommit != tagCommit {
			return fmt.Errorf("development manifest commit %q does not match version %q", manifest.Commit, manifest.Version)
		}
	default:
		return fmt.Errorf("unsupported update channel %q", channel)
	}
	return nil
}

func newHTTPClient() *http.Client {
	if testRoundTripper != nil {
		return &http.Client{Transport: testRoundTripper}
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyFromEnvironment,
			MaxIdleConns:      8,
			IdleConnTimeout:   60 * time.Second,
			ForceAttemptHTTP2: true,
			DialContext: (&net.Dialer{
				Timeout:   15 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
	}
}

func (u *Updater) httpGet(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "warp-proxies-updater/1")
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// Optional signatures commonly return a short 404. Drain it so the
		// connection can be reused for the next asset on the same host.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, errReleaseNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned status %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", rawURL, limit)
	}
	return body, nil
}

// Optional Ed25519 signature policy:
//   - HTTP 200: must verify against embedded signingPublicKeyHex (empty/bad key or invalid sig -> hard reject).
//   - HTTP 404: degrade cleanly to mandatory SHA256SUMS + manifest asset binding.
//   - Any other error (5xx/403/timeout/network): hard reject.
func (u *Updater) verifyOptionalSignature(ctx context.Context, message []byte, signatureURL string) error {
	encoded, err := u.httpGet(ctx, signatureURL, maxSignatureSize)
	if errors.Is(err, errReleaseNotFound) {
		u.logger.Info("signature unavailable; using mandatory SHA-256 verification", "url", signatureURL)
		return nil
	}
	if err != nil {
		return fmt.Errorf("fetch signature: %w", err)
	}
	return verifySignature(message, encoded)
}

func verifySignature(message, encodedSignature []byte) error {
	pubHex := strings.TrimSpace(signingPublicKeyHex)
	if pubHex == "" {
		return fmt.Errorf("signature present but embedded update signing public key is not configured")
	}
	publicKey, err := hex.DecodeString(pubHex)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid embedded update signing public key")
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encodedSignature)))
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(publicKey), message, signature) {
		return fmt.Errorf("signature verification failed")
	}
	return nil
}

func developmentBuild(v string) bool {
	run, _ := parseDevTag(v)
	return v == "dev" || run > 0
}

func (u *Updater) isNewer(remoteVersion, remoteCommit, channel string) bool {
	current := version.Version
	if channel == "stable" {
		if developmentBuild(current) {
			_, valid := parseSemver(strings.TrimPrefix(remoteVersion, "v"))
			return valid
		}
		return semverGreater(remoteVersion, current)
	}

	if current == "dev" {
		return normalizeCommit(remoteCommit) != normalizeCommit(version.Commit)
	}
	remoteRun, remoteTagSHA := parseDevTag(remoteVersion)
	localRun, localTagSHA := parseDevTag(current)
	if remoteRun > 0 && localRun > 0 {
		if remoteTagSHA == localTagSHA {
			return false
		}
		return remoteRun > localRun
	}
	remoteSHA := normalizeCommit(remoteCommit)
	localSHA := normalizeCommit(version.Commit)
	if remoteSHA != "" && localSHA != "" {
		return remoteSHA != localSHA
	}
	u.logger.Warn("cannot compare versions; skipping update", "current", current, "remote", remoteVersion)
	return false
}

func normalizeCommit(commit string) string {
	commit = strings.TrimSpace(commit)
	if commit == "" || strings.EqualFold(commit, "unknown") {
		return ""
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return strings.ToLower(commit)
}

func semverGreater(a, b string) bool {
	av, aok := parseSemver(strings.TrimPrefix(a, "v"))
	bv, bok := parseSemver(strings.TrimPrefix(b, "v"))
	if !aok || !bok {
		return false
	}
	for i := 0; i < 3; i++ {
		if av[i] != bv[i] {
			return av[i] > bv[i]
		}
	}
	return false
}

func parseSemver(value string) ([3]int, bool) {
	var result [3]int
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return result, false
	}
	for i, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return result, false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return result, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return result, false
		}
		result[i] = n
	}
	return result, true
}

func parseDevTag(tag string) (runNumber int, sha string) {
	parts := strings.Split(tag, "-")
	if len(parts) != 4 || parts[0] != "dev" || len(parts[1]) < 4 {
		return 0, ""
	}
	for _, char := range parts[1] {
		if char < '0' || char > '9' {
			return 0, ""
		}
	}
	runNumber, err := strconv.Atoi(parts[1])
	if err != nil || runNumber <= 0 || len(parts[2]) != 8 {
		return 0, ""
	}
	if _, err := time.Parse("20060102", parts[2]); err != nil {
		return 0, ""
	}
	sha = strings.ToLower(parts[3])
	if len(sha) != 7 {
		return 0, ""
	}
	for _, char := range sha {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return 0, ""
		}
	}
	return runNumber, sha
}

func isHexCommit(value string) bool {
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f') || (char >= 'A' && char <= 'F')) {
			return false
		}
	}
	return value != ""
}

func targetName() string {
	target := runtime.GOOS + "-" + runtime.GOARCH
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	return binaryPrefix + target + ext
}

func (u *Updater) download(ctx context.Context, release *releaseInfo) (string, error) {
	u.mu.Lock()
	u.status.State = "downloading"
	u.status.Progress = updateProgressDownloadStart
	u.status.DownloadProgress = 0
	u.mu.Unlock()

	downloadCtx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	target := targetName()
	checksumCtx, cancelChecksum := context.WithTimeout(downloadCtx, checkTimeout)
	expectedHash, err := u.fetchVerifiedChecksum(checksumCtx, release, target)
	cancelChecksum()
	if err != nil {
		return "", err
	}
	if release.ExpectedHash == "" || !strings.EqualFold(expectedHash, release.ExpectedHash) {
		return "", fmt.Errorf("checksum for %s does not match manifest", target)
	}

	updateDir := filepath.Join(u.dataDir(), "updates")
	if err := os.MkdirAll(updateDir, 0o700); err != nil {
		return "", fmt.Errorf("create update dir: %w", err)
	}
	safeTag, err := sanitizePathPart(release.TagName)
	if err != nil {
		return "", fmt.Errorf("invalid release version: %w", err)
	}
	ext := filepath.Ext(target)
	finalPath := filepath.Join(updateDir, binaryPrefix+safeTag+ext)
	tmp, err := os.CreateTemp(updateDir, ".warp-proxies-download-*")
	if err != nil {
		return "", fmt.Errorf("create update temp file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	defer os.Remove(tmpPath)

	actualHash, err := u.downloadFile(downloadCtx, release.BinaryURL, tmpPath)
	if err != nil {
		return "", fmt.Errorf("download binary: %w", err)
	}
	u.mu.Lock()
	u.status.Progress = updateProgressVerifyStart
	u.mu.Unlock()
	if !strings.EqualFold(actualHash, expectedHash) {
		return "", fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedHash, actualHash)
	}
	u.mu.Lock()
	u.status.Progress = updateProgressVerifyDone
	u.mu.Unlock()

	if err := os.Remove(finalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove stale update: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return "", fmt.Errorf("finalize update: %w", err)
	}
	u.logger.Info("verified and downloaded update", "version", release.TagName, "path", finalPath)
	return finalPath, nil
}

func (u *Updater) fetchVerifiedChecksum(ctx context.Context, release *releaseInfo, target string) (string, error) {
	checksumBody, err := u.httpGet(ctx, release.ChecksumURL, maxChecksumSize)
	if err != nil {
		return "", fmt.Errorf("fetch sha256: %w", err)
	}
	if err := u.verifyOptionalSignature(ctx, checksumBody, release.SignatureURL); err != nil {
		return "", fmt.Errorf("verify sha256 signature: %w", err)
	}
	return parseSHA256SUMS(checksumBody, target)
}

func parseSHA256SUMS(body []byte, target string) (string, error) {
	var matched string
	seen := make(map[string]struct{})
	validLines := 0
	for _, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		hash, name, err := parseChecksumLine(line)
		if err != nil {
			return "", err
		}
		if _, dup := seen[name]; dup {
			return "", fmt.Errorf("duplicate sha256 entry for %q", name)
		}
		seen[name] = struct{}{}
		validLines++
		if name == target {
			matched = hash
		}
	}
	if validLines == 0 {
		return "", fmt.Errorf("invalid sha256 file format")
	}
	if matched == "" {
		return "", fmt.Errorf("sha256 filename does not match target %q", target)
	}
	return matched, nil
}

func parseChecksumLine(line string) (string, string, error) {
	if len(line) < sha256.Size*2+3 {
		return "", "", fmt.Errorf("invalid sha256 file format")
	}
	hash := line[:sha256.Size*2]
	if _, err := hex.DecodeString(hash); err != nil {
		return "", "", fmt.Errorf("invalid sha256 digest: %w", err)
	}
	sep := line[sha256.Size*2 : sha256.Size*2+2]
	if sep != "  " && sep != " *" {
		return "", "", fmt.Errorf("invalid sha256 file format")
	}
	name := line[sha256.Size*2+2:]
	if name == "" || strings.ContainsAny(name, " \t/\\") || name == "." || name == ".." {
		return "", "", fmt.Errorf("invalid sha256 filename %q", name)
	}
	return strings.ToLower(hash), name, nil
}

func (u *Updater) downloadFile(ctx context.Context, rawURL, destination string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "warp-proxies-updater/1")
	resp, err := u.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download returned status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBinarySize {
		return "", fmt.Errorf("binary exceeds maximum size of %d bytes", maxBinarySize)
	}

	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	succeeded := false
	defer func() {
		_ = file.Close()
		if !succeeded {
			_ = os.Remove(destination)
		}
	}()

	hash := sha256.New()
	limited := &io.LimitedReader{R: resp.Body, N: maxBinarySize + 1}
	buffer := make([]byte, 32*1024)
	var written int64
	var lastProgress float64
	for {
		n, readErr := limited.Read(buffer)
		if n > 0 {
			if _, err := file.Write(buffer[:n]); err != nil {
				return "", err
			}
			_, _ = hash.Write(buffer[:n])
			written += int64(n)
			if written > maxBinarySize {
				return "", fmt.Errorf("binary exceeds maximum size of %d bytes", maxBinarySize)
			}
			if resp.ContentLength > 0 {
				progress := float64(written) / float64(resp.ContentLength) * 100
				if progress-lastProgress >= 1 || progress >= 100 {
					u.setDownloadProgress(progress)
					lastProgress = progress
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", readErr
		}
	}
	if resp.ContentLength >= 0 && written != resp.ContentLength {
		return "", fmt.Errorf("binary size mismatch: expected %d bytes, got %d", resp.ContentLength, written)
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	succeeded = true
	u.setDownloadProgress(100)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (u *Updater) setDownloadProgress(progress float64) {
	progress = clampProgress(progress)
	span := updateProgressDownloadDone - updateProgressDownloadStart
	u.mu.Lock()
	u.status.DownloadProgress = progress
	u.status.Progress = updateProgressDownloadStart + progress*float64(span)/100
	u.mu.Unlock()
}

func clampProgress(progress float64) float64 {
	if progress < 0 {
		return 0
	}
	if progress > 100 {
		return 100
	}
	return progress
}

func (u *Updater) waitForIdle(ctx context.Context) error {
	if u.hooks.IsBusy == nil || !u.hooks.IsBusy() {
		return ctx.Err()
	}
	timer := time.NewTimer(busyWaitTimeout)
	ticker := time.NewTicker(busyPollInterval)
	defer timer.Stop()
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("timed out waiting for active tasks to finish")
		case <-ticker.C:
			if !u.hooks.IsBusy() {
				return nil
			}
		}
	}
}

func (u *Updater) applyUpdate(newBinaryPath, tag, expectedHash string) error {
	u.mu.Lock()
	u.status.State = "applying"
	u.status.Progress = updateProgressApplying
	u.mu.Unlock()
	return u.replaceProcess(newBinaryPath, tag, expectedHash)
}

// verifyFileDigest re-checks the final on-disk binary against the manifest
// digest right before installation to prevent TOCTOU tampering.
func verifyFileDigest(path, expected string) error {
	expected = strings.TrimSpace(expected)
	if len(expected) != sha256.Size*2 {
		return fmt.Errorf("missing or malformed expected digest for %s", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open binary for verification: %w", err)
	}
	defer file.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxBinarySize+1)); err != nil {
		return fmt.Errorf("hash binary for verification: %w", err)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("sha256 mismatch before install: expected %s, got %s", expected, actual)
	}
	return nil
}

func (u *Updater) markApplyComplete() {
	u.mu.Lock()
	u.status.Progress = updateProgressComplete
	u.mu.Unlock()
}

func sanitizePathPart(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 || value == "." || value == ".." {
		return "", fmt.Errorf("unsafe path component %q", value)
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-' {
			continue
		}
		return "", fmt.Errorf("unsafe character in path component %q", value)
	}
	return value, nil
}

func splitRepo(repo string) (string, string, error) {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("update repo must be owner/name")
	}
	owner, err := sanitizePathPart(parts[0])
	if err != nil {
		return "", "", fmt.Errorf("invalid repository owner: %w", err)
	}
	name, err := sanitizePathPart(parts[1])
	if err != nil {
		return "", "", fmt.Errorf("invalid repository name: %w", err)
	}
	return owner, name, nil
}

func copyFileContents(source string, destination *os.File) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if _, err := io.Copy(destination, input); err != nil {
		return err
	}
	return destination.Sync()
}
