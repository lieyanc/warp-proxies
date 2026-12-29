package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lieyan/warp-proxies/internal/version"
)

type roundTripHandler struct {
	handler http.Handler
}

func (rt roundTripHandler) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func setMockHTTP(t *testing.T, fn http.HandlerFunc) string {
	t.Helper()
	origRT := testRoundTripper
	origGH := githubBaseURL
	testRoundTripper = roundTripHandler{handler: fn}
	githubBaseURL = "https://mock.github.test"
	t.Cleanup(func() {
		testRoundTripper = origRT
		githubBaseURL = origGH
	})
	return "https://mock.proxy.test"
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func setTestSigningKey(t *testing.T) func([]byte) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orig := signingPublicKeyHex
	signingPublicKeyHex = hex.EncodeToString(pub)
	t.Cleanup(func() { signingPublicKeyHex = orig })
	return func(data []byte) string {
		return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n"
	}
}

func setCurrentVersion(t *testing.T, ver, commit string) {
	t.Helper()
	origVer, origCommit := version.Version, version.Commit
	version.Version, version.Commit = ver, commit
	t.Cleanup(func() {
		version.Version = origVer
		version.Commit = origCommit
	})
}

func fullCommitHex(prefix string) string {
	if len(prefix) >= 40 {
		return prefix[:40]
	}
	return prefix + strings.Repeat("0", 40-len(prefix))
}

func manifestJSON(ver, shortSHA, tag, digest, notes string) []byte {
	if digest == "" {
		digest = strings.Repeat("a", 64)
	}
	m := releaseManifest{
		Version:      ver,
		Commit:       fullCommitHex(shortSHA),
		BuildTime:    "2026-12-29T00:00:00Z",
		Tag:          tag,
		Assets:       map[string]string{targetName(): digest},
		ReleaseNotes: notes,
	}
	b, _ := json.Marshal(m)
	return b
}

func testUpdater(cfg Config, dir string, hooks RestartHooks) *Updater {
	return New(func() Config { return cfg }, func() string { return dir }, testLogger(), hooks)
}

func TestCheckOnlyGitHubStableAndDev(t *testing.T) {
	sign := setTestSigningKey(t)
	setCurrentVersion(t, "v1.0.0", fullCommitHex("aaaaaaa"))
	manifest := manifestJSON("v1.4.0", "bbbbbbb", "v1.4.0", "", "## Release\n\n- feat: fast masque\n")

	setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/owner/repo/releases/latest/download/version.json":
			_, _ = w.Write(manifest)
		case "/owner/repo/releases/download/v1.4.0/version.json.sig":
			_, _ = w.Write([]byte(sign(manifest)))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	u := testUpdater(Config{Channel: "stable", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
	result, err := u.CheckOnly(context.Background())
	if err != nil {
		t.Fatalf("CheckOnly failed: %v", err)
	}
	if !result.HasUpdate || result.LatestVersion != "v1.4.0" || result.IsPrerelease || !strings.Contains(result.ReleaseNotes, "fast masque") {
		t.Fatalf("unexpected check result: %+v", result)
	}
}

func TestCheckOnlyDevAntiReplayAndSameCommit(t *testing.T) {
	sign := setTestSigningKey(t)
	setCurrentVersion(t, "dev-0042-20261228-aaaaaaa", fullCommitHex("aaaaaaa"))

	t.Run("rejects older run", func(t *testing.T) {
		manifest := manifestJSON("dev-0041-20261227-bbbbbbb", "bbbbbbb", "dev", "", "")
		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte(sign(manifest)))
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "dev", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		res, err := u.CheckOnly(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.HasUpdate {
			t.Fatalf("older dev run must not trigger update: %+v", res)
		}
	})

	t.Run("skips same commit", func(t *testing.T) {
		manifest := manifestJSON("dev-0043-20261229-aaaaaaa", "aaaaaaa", "dev", "", "")
		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte(sign(manifest)))
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "dev", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		res, err := u.CheckOnly(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.HasUpdate {
			t.Fatalf("same commit must not trigger update: %+v", res)
		}
	})
}

func TestProxySourceRequiresProxyURLAndPinsManifest(t *testing.T) {
	setCurrentVersion(t, "v1.0.0", fullCommitHex("aaaaaaa"))

	t.Run("empty proxy_url fails explicitly", func(t *testing.T) {
		u := testUpdater(Config{Channel: "stable", Source: "proxy", ProxyURL: "", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		_, err := u.CheckOnly(context.Background())
		if err == nil || !strings.Contains(err.Error(), "proxy_url") {
			t.Fatalf("expected proxy_url error, got %v", err)
		}
	})

	t.Run("proxy manifest notes win over proxy body", func(t *testing.T) {
		sign := setTestSigningKey(t)
		manifest := manifestJSON("v1.2.0", "bbbbbbb", "v1.2.0", "", "## Release\n\nmanifest notes")
		proxyURL := setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/releases/owner/repo/latest":
				_ = json.NewEncoder(w).Encode(proxyRelease{TagName: "v1.2.0", Body: "stale proxy notes"})
			case "/download/owner/repo/v1.2.0/version.json":
				_, _ = w.Write(manifest)
			case "/download/owner/repo/v1.2.0/version.json.sig":
				_, _ = w.Write([]byte(sign(manifest)))
			default:
				t.Errorf("unexpected proxy path: %s", r.URL.Path)
				http.NotFound(w, r)
			}
		})

		u := testUpdater(Config{Channel: "stable", Source: "proxy", ProxyURL: proxyURL, Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		res, err := u.CheckOnly(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !res.HasUpdate || res.ReleaseNotes != "## Release\n\nmanifest notes" {
			t.Fatalf("unexpected proxy check result: %+v", res)
		}
	})

	t.Run("proxy tag mismatch rejected", func(t *testing.T) {
		sign := setTestSigningKey(t)
		manifest := manifestJSON("v2.0.0", "bbbbbbb", "v2.0.0", "", "")
		proxyURL := setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/releases/owner/repo/latest":
				_ = json.NewEncoder(w).Encode(proxyRelease{TagName: "v1.2.0"})
			case "/download/owner/repo/v1.2.0/version.json":
				_, _ = w.Write(manifest)
			case "/download/owner/repo/v1.2.0/version.json.sig":
				_, _ = w.Write([]byte(sign(manifest)))
			default:
				http.NotFound(w, r)
			}
		})

		u := testUpdater(Config{Channel: "stable", Source: "proxy", ProxyURL: proxyURL, Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		if _, err := u.CheckOnly(context.Background()); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected tag mismatch error, got %v", err)
		}
	})
}

func TestOptionalSignaturePolicyMatrix(t *testing.T) {
	setCurrentVersion(t, "v1.0.0", fullCommitHex("aaaaaaa"))
	manifest := manifestJSON("v1.2.0", "bbbbbbb", "v1.2.0", "", "")

	t.Run("404 sig degrades to SHA256", func(t *testing.T) {
		setTestSigningKey(t)
		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "stable", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		res, err := u.CheckOnly(context.Background())
		if err != nil || !res.HasUpdate {
			t.Fatalf("expected 404 sig to degrade cleanly, got res=%+v err=%v", res, err)
		}
	})

	t.Run("200 bad sig hard rejected", func(t *testing.T) {
		setTestSigningKey(t)
		badSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte(badSig))
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "stable", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		if _, err := u.CheckOnly(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected bad signature error, got %v", err)
		}
	})

	t.Run("200 sig with empty embedded key hard rejected", func(t *testing.T) {
		orig := signingPublicKeyHex
		signingPublicKeyHex = ""
		t.Cleanup(func() { signingPublicKeyHex = orig })

		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))))
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "stable", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		if _, err := u.CheckOnly(context.Background()); err == nil || !strings.Contains(err.Error(), "public key") {
			t.Fatalf("expected unconfigured key error, got %v", err)
		}
	})

	t.Run("500 sig hard rejected", func(t *testing.T) {
		setTestSigningKey(t)
		setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(manifest)
		})

		u := testUpdater(Config{Channel: "stable", Source: "github", Repo: "owner/repo"}, t.TempDir(), RestartHooks{})
		if _, err := u.CheckOnly(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
			t.Fatalf("expected 500 error, got %v", err)
		}
	})
}

func TestDownloadAndReadyDismissFlow(t *testing.T) {
	sign := setTestSigningKey(t)
	setCurrentVersion(t, "dev-0001-20261228-aaaaaaa", fullCommitHex("aaaaaaa"))

	binPayload := []byte("compiled-warp-proxies-binary")
	sum := sha256.Sum256(binPayload)
	digest := hex.EncodeToString(sum[:])

	manifest := manifestJSON("dev-0002-20261229-bbbbbbb", "bbbbbbb", "dev", digest, "## Development build\n\n- feat: ota")
	checksums := []byte(digest + "  " + targetName() + "\n")

	setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/owner/repo/releases/download/dev/version.json":
			_, _ = w.Write(manifest)
		case "/owner/repo/releases/download/dev/version.json.sig":
			_, _ = w.Write([]byte(sign(manifest)))
		case "/owner/repo/releases/download/dev/SHA256SUMS":
			_, _ = w.Write(checksums)
		case "/owner/repo/releases/download/dev/SHA256SUMS.sig":
			_, _ = w.Write([]byte(sign(checksums)))
		case "/owner/repo/releases/download/dev/" + targetName():
			_, _ = w.Write(binPayload)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})

	dataDir := t.TempDir()

	u := testUpdater(Config{Enabled: true, Channel: "dev", Source: "github", Repo: "owner/repo"}, dataDir, RestartHooks{})
	u.checkAndUpdate(context.Background())

	st := u.Status()
	if st.State != "ready" || st.LatestVersion != "dev-0002-20261229-bbbbbbb" || !st.HasUpdate {
		t.Fatalf("expected ready state after dev download, got %+v", st)
	}
	if u.pendingBinaryPath == "" {
		t.Fatal("expected pendingBinaryPath to be populated")
	}
	pendingPath := u.pendingBinaryPath
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("pending binary missing on disk: %v", err)
	}

	manifest = manifestJSON("dev-0003-20261229-ccccccc", "ccccccc", "dev", digest, "next release")
	result, err := u.CheckOnly(t.Context())
	if err != nil || result.LatestVersion != "dev-0003-20261229-ccccccc" {
		t.Fatalf("checking for a newer build: %+v, %v", result, err)
	}
	if u.Status() != st || u.pendingTag != st.LatestVersion {
		t.Fatal("checking changed the staged version or its release notes")
	}
	if err := u.ApplyPending(result.LatestVersion); err == nil || u.Status().State != "ready" {
		t.Fatal("stale confirmation should leave the original package staged")
	}

	u.DismissPending()
	if st := u.Status(); st.State != "idle" || st.HasUpdate {
		t.Fatalf("expected idle after DismissPending, got %+v", st)
	}
	if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending binary should be removed on DismissPending")
	}
}

func TestBackgroundUpgradeStopsBeforeDownloadWhenMigrationRequired(t *testing.T) {
	setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("incompatible accounts should block automatic updates before contacting the release server")
	})
	u := testUpdater(Config{Enabled: true}, t.TempDir(), RestartHooks{
		CheckUpgrade: func() error { return errors.New("migration required") },
	})
	u.checkAndUpdate(t.Context())
	if st := u.Status(); st.State != "failed" || st.Error != "migration required" {
		t.Fatalf("expected migration message, got %+v", st)
	}
}

func TestDevToStableWaitsForConfirmation(t *testing.T) {
	setCurrentVersion(t, "dev-0099-20261228-aaaaaaa", fullCommitHex("aaaaaaa"))
	data := []byte("stable")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sig"):
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "version.json"):
			w.Write(manifestJSON("v2.0.0", "bbbbbbb", "v2.0.0", digest, "stable notes"))
		case strings.HasSuffix(r.URL.Path, "SHA256SUMS"):
			io.WriteString(w, digest+"  "+targetName()+"\n")
		default:
			w.Write(data)
		}
	})
	cfg := Config{Enabled: true, Channel: "stable", Repo: "owner/repo"}
	dir := t.TempDir()
	u := New(func() Config { return cfg }, func() string { return dir }, testLogger(), RestartHooks{
		BeforeExec: func(string) error { return errors.New("unexpected restart") },
	})
	u.checkAndUpdate(t.Context())
	if st := u.Status(); st.State != "ready" || st.LatestVersion != "v2.0.0" || st.IsPrerelease {
		t.Fatalf("expected a staged stable release, got %+v", st)
	}
	path := u.pendingBinaryPath
	previous := cfg
	cfg.Channel = "dev"
	u.PolicyChanged(previous)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || u.Status().State != "idle" {
		t.Fatal("changing channel should discard the old download")
	}
}

func TestParseSHA256SUMSStrictMatching(t *testing.T) {
	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)

	sums := d1 + "  warp-proxies-linux-arm64\n" + d2 + "  warp-proxies-linux-amd64\n"
	got, err := parseSHA256SUMS([]byte(sums), "warp-proxies-linux-arm64")
	if err != nil || got != d1 {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := parseSHA256SUMS([]byte(sums), "warp-proxies-linux-arm"); err == nil {
		t.Fatal("expected substring mismatch error")
	}
	if _, err := parseSHA256SUMS([]byte(d1+"  ./warp-proxies-linux-amd64\n"), "warp-proxies-linux-amd64"); err == nil {
		t.Fatal("expected path prefix rejection")
	}
	if _, err := parseSHA256SUMS([]byte(d1+"  warp-proxies-linux-amd64\n"+d2+"  warp-proxies-linux-amd64\n"), "warp-proxies-linux-amd64"); err == nil {
		t.Fatal("expected duplicate entry rejection")
	}
}

func TestWaitForIdleHonorsCancellation(t *testing.T) {
	var busy atomic.Bool
	busy.Store(true)
	u := testUpdater(Config{}, t.TempDir(), RestartHooks{
		IsBusy: func() bool { return busy.Load() },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := u.waitForIdle(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

func TestWindowsUpdateScriptContract(t *testing.T) {
	if script := buildWindowsUpdateScript("app.exe", "new.exe", "update.ps1", ".", nil, 1); strings.Contains(script, "-ArgumentList") {
		t.Fatal("Start-Process cannot bind an empty ArgumentList")
	}
	script := buildWindowsUpdateScript(
		`C:\Program Files\O'Brien\warp-proxies.exe`,
		`C:\Data\updates\warp-proxies-v1.2.3.exe`,
		`C:\Data\updates\.warp-proxies-update.ps1`,
		`C:\Program Files\O'Brien`,
		[]string{"-data", `C:\Data`},
		4321,
	)
	for _, want := range []string{
		"$env:WARP_PROXIES_UPDATE_READY_FILE = $readyPath",
		"AddSeconds(60)",
		"Start-Sleep -Milliseconds 250",
		"$newProcess.HasExited",
		"Move-Item -LiteralPath $backupPath -Destination $oldPath -Force",
		"O''Brien",
		"Wait-Process -Id $processId",
		`-ArgumentList @('-data', 'C:\Data')`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("Windows PS1 script missing %q", want)
		}
	}
}

func TestUpdateSchedulerRespondsToPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := normalizeConfig(Config{})
		var checks atomic.Int32
		u := New(func() Config { return cfg }, nil, testLogger(), RestartHooks{
			CheckUpgrade: func() error {
				checks.Add(1)
				return errors.New("no network in scheduler test")
			},
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		u.StartBackground(ctx)
		u.StartBackground(ctx)
		synctest.Wait()
		check := func(after time.Duration, want int32) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if got := checks.Load(); got != want {
				t.Fatalf("checks = %d, want %d", got, want)
			}
		}
		check(time.Hour, 0)
		prev := cfg
		cfg.Enabled = true
		u.PolicyChanged(prev)
		synctest.Wait()
		check(31*time.Second, 1)
		prev = cfg
		cfg.CheckInterval = 60
		u.PolicyChanged(prev)
		synctest.Wait()
		check(61*time.Second, 2)
		prev = cfg
		cfg.Enabled = false
		u.PolicyChanged(prev)
		synctest.Wait()
		check(2*time.Hour, 2)
	})
}

func TestPolicyChangeCancelsDownload(t *testing.T) {
	setCurrentVersion(t, "dev-0001-20261228-aaaaaaa", fullCommitHex("aaaaaaa"))
	cfg := normalizeConfig(Config{Channel: "dev", Repo: "owner/repo"})
	started := make(chan struct{})
	digest := strings.Repeat("b", 64)
	setMockHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sig"):
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "version.json"):
			w.Write(manifestJSON("dev-0002-20261229-bbbbbbb", "bbbbbbb", "dev", digest, "new"))
		case strings.HasSuffix(r.URL.Path, "SHA256SUMS"):
			io.WriteString(w, digest+"  "+targetName()+"\n")
		default:
			close(started)
			<-r.Context().Done()
			http.Error(w, "canceled", http.StatusRequestTimeout)
		}
	})
	dir := t.TempDir()
	u := New(func() Config { return cfg }, func() string { return dir }, testLogger(), RestartHooks{})
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan struct{})
	run := u.reserveUpdate(ctx, "", false)
	if run == nil {
		t.Fatal("could not reserve update")
	}
	go func() {
		run()
		close(done)
	}()
	select {
	case <-started:
	case <-done:
		t.Fatalf("download did not start: %+v", u.Status())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if u.StartUpdate("") {
		t.Fatal("overlapping update was accepted")
	}
	prev := cfg
	cfg.Repo = "owner/other"
	u.PolicyChanged(prev)
	select {
	case <-done:
		if st := u.Status(); st.State != "idle" || st.HasUpdate || st.LatestVersion != "" || st.ReleaseNotes != "" || u.pendingBinaryPath != "" {
			t.Fatalf("old feed data survived cancellation: %+v", st)
		}
		files, err := os.ReadDir(dir + "/updates")
		if err != nil || len(files) != 0 {
			t.Fatalf("canceled download left files: %v, %v", files, err)
		}
	case <-ctx.Done():
		t.Fatal("old download was not canceled")
	}
}

func TestUpdateHTTPConnectionReuse(t *testing.T) {
	remotes := make(chan string, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remotes <- r.RemoteAddr
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "content")
	}))
	defer srv.Close()
	u := testUpdater(Config{}, t.TempDir(), RestartHooks{})
	defer u.client.CloseIdleConnections()
	var remote string
	for _, path := range []string{"/manifest", "/missing", "/checksums"} {
		_, err := u.httpGet(t.Context(), srv.URL+path, 1024)
		if (path == "/missing" && !errors.Is(err, errReleaseNotFound)) || (path != "/missing" && err != nil) {
			t.Fatalf("%s: %v", path, err)
		}
		addr := <-remotes
		if remote != "" && remote != addr {
			t.Error("metadata and short 404 responses did not reuse the connection")
		}
		remote = addr
	}
}
