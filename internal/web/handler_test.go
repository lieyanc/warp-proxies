package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/updater"
	"github.com/lieyan/warp-proxies/internal/warp"
)

func TestParseCloudflareTrace(t *testing.T) {
	sample := `fl=123f45
h=1.1.1.1
ip=104.28.200.15
ts=1798471234.123
visit_scheme=https
uag=Go-http-client/1.1
colo=NRT
sliver=none
http=http/1.1
loc=JP
tls=TLSv1.3
sni=off
warp=on
gateway=off
`
	trace := parseCloudflareTrace(strings.NewReader(sample))
	if trace["ip"] != "104.28.200.15" {
		t.Errorf("ip = %q, want 104.28.200.15", trace["ip"])
	}
	if trace["warp"] != "on" {
		t.Errorf("warp = %q, want on", trace["warp"])
	}
	if trace["loc"] != "JP" {
		t.Errorf("loc = %q, want JP", trace["loc"])
	}
	if trace["colo"] != "NRT" {
		t.Errorf("colo = %q, want NRT", trace["colo"])
	}
}

func newTestServer(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings := st.GetSettings()
	settings.ProxyPass = "super-secret-proxy-pass"
	settings.WebUser = "admin"
	settings.WebPass = "super-secret-web-pass"
	if err := st.SetSettings(settings); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(st.EngineConfig, new(slog.LevelVar))
	upd := updater.New(
		func() updater.Config { return st.GetSettings().Update },
		st.Dir,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		updater.RestartHooks{},
	)
	logs := NewLogBuffer(64)
	h := NewHandler(st, eng, warp.NewClient(), upd, logs)
	srv := NewServer(":0", func() (string, string) {
		cur := st.GetSettings()
		return cur.WebUser, cur.WebPass
	}, h)
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:super-secret-web-pass"))
	return srv, st, authHeader
}

func TestSettingsDesensitizationAndPasswordPreservation(t *testing.T) {
	srv, st, auth := newTestServer(t)

	// Unauthenticated request to settings & update endpoints must return 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/settings"},
		{http.MethodGet, "/api/update/status"},
		{http.MethodPost, "/api/update/check"},
		{http.MethodPost, "/api/update/apply"},
		{http.MethodPost, "/api/update/dismiss"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// GET /api/settings must NEVER leak plaintext passwords.
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings = %d: %s", rec.Code, rec.Body.String())
	}
	rawBody := rec.Body.String()
	if strings.Contains(rawBody, "super-secret-proxy-pass") || strings.Contains(rawBody, "super-secret-web-pass") {
		t.Fatalf("GET /api/settings leaked plaintext secret: %s", rawBody)
	}
	var got SettingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.ProxyPassSet || !got.WebPassSet {
		t.Fatalf("expected *_pass_set=true, got %+v", got)
	}

	// PUT /api/settings with empty passwords preserves existing passwords on disk.
	putBody := `{"proxy_host":"0.0.0.0","proxy_pass":"","web_pass":"","update":{"source":"github","channel":"dev","check_interval":1800}}`
	req = httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(putBody))
	req.Header.Set("Authorization", auth)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d: %s", rec.Code, rec.Body.String())
	}
	saved := st.GetSettings()
	if saved.ProxyPass != "super-secret-proxy-pass" || saved.WebPass != "super-secret-web-pass" {
		t.Fatalf("empty password overwrite detected: proxy=%q web=%q", saved.ProxyPass, saved.WebPass)
	}
	if saved.Update.Channel != "dev" || saved.Update.CheckInterval != 1800 {
		t.Fatalf("update settings not persisted: %+v", saved.Update)
	}

	// PUT /api/settings with source=proxy and empty proxy_url must be rejected.
	badProxy := `{"update":{"source":"proxy","proxy_url":""}}`
	req = httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(badProxy))
	req.Header.Set("Authorization", auth)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for proxy source without proxy_url, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestVersionAndUpdateEndpoints(t *testing.T) {
	srv, _, auth := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/version", nil)
	req.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/version = %d", rec.Code)
	}
	var ver map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &ver); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"version", "commit", "build_time", "update_channel", "update_repo", "update_source"} {
		if _, ok := ver[field]; !ok {
			t.Errorf("/api/version missing field %q", field)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/api/update/status", nil)
	req.Header.Set("Authorization", auth)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/update/status = %d", rec.Code)
	}
}

func testRequest(t *testing.T, srv *Server, auth, method, path, body string, want int) string {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, want, rec.Body.String())
	}
	return rec.Body.String()
}

func TestLegacySettingsBlockApplyUntilExplicitlyRemoved(t *testing.T) {
	srv, st, auth := newTestServer(t)
	cfg := st.GetSettings()
	cfg.ClashAPIPort, cfg.ClashAPISecret = 9097, "legacy-secret"
	if err := st.SetSettings(cfg); err != nil {
		t.Fatal(err)
	}
	testRequest(t, srv, auth, "PUT", "/api/settings", `{"clear_web_pass":true}`, 400)
	body := testRequest(t, srv, auth, "PUT", "/api/settings", `{"log_level":"debug"}`, 200)
	if strings.Contains(body, cfg.ClashAPISecret) || st.GetSettings().ClashAPISecret != cfg.ClashAPISecret {
		t.Fatal("unrelated settings change exposed or discarded the Clash secret")
	}
	if body := testRequest(t, srv, auth, "GET", "/api/status", "", 200); !strings.Contains(body, "upgrade_blocked") {
		t.Fatal("expected migration notice")
	}
	testRequest(t, srv, auth, "POST", "/api/update/apply", "{}", 409)
	testRequest(t, srv, auth, "PUT", "/api/settings", `{"disable_clash_api":true}`, 200)
	if st.CheckUpgrade() != nil || st.GetSettings().ClashAPISecret != "" {
		t.Fatal("Clash settings were not removed")
	}
	testRequest(t, srv, auth, "POST", "/api/update/apply", `{"pending":true,"version":"v1.0.0"}`, 409)
	testRequest(t, srv, auth, "PUT", "/api/settings", `{"web_user":"","clear_web_pass":true}`, 200)
	if st.GetSettings().WebPass != "" {
		t.Fatal("failed to clear password when disabling authentication")
	}
}

type migrationClient struct {
	warpAPI
	fail  string
	calls []string
}

func (c *migrationClient) EnrollMASQUE(_ context.Context, a store.Account, _ string, _ uint16, _ string) (*store.Account, error) {
	c.calls = append(c.calls, a.ID)
	if c.fail == a.ID {
		return nil, errors.New("enrollment unavailable")
	}
	a.Protocol = store.ProtocolMASQUE
	return &a, nil
}

func TestRetryEnrollmentPreservesCompletedAccount(t *testing.T) {
	srv, st, auth := newTestServer(t)
	account := store.Account{ID: "node", Enabled: true}
	if err := st.AddAccount(account); err != nil {
		t.Fatal(err)
	}
	client := &migrationClient{fail: account.ID}
	srv.handler.warpClient = client
	const path = "/api/accounts/node/enroll"
	testRequest(t, srv, auth, "POST", path, "{}", 502)
	testRequest(t, srv, auth, "POST", "/api/update/apply", "{}", 409)
	client.fail = ""
	testRequest(t, srv, auth, "POST", path, "{}", 200)
	testRequest(t, srv, auth, "POST", path, "{}", 200)
	if got := strings.Join(client.calls, ","); got != "node,node" {
		t.Fatalf("unexpected enrollment calls: %s", got)
	}
	if err := store.CheckUpgrade(st.Dir()); err != nil {
		t.Fatal(err)
	}
}

func TestLogsRequireAuthorizationHeader(t *testing.T) {
	srv, _, auth := newTestServer(t)
	srv.handler.cancel()
	testRequest(t, srv, "", "GET", "/api/logs?auth="+strings.TrimPrefix(auth, "Basic "), "", 401)
	testRequest(t, srv, auth, "GET", "/api/logs", "", 200)
}

func TestSPABundleAndHealthEndpoints(t *testing.T) {
	srv, _, _ := newTestServer(t)

	// /healthz and /api/auth/info must be accessible without auth.
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/info", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"auth_required":true`) {
		t.Fatalf("GET /api/auth/info = %d %s", rec.Code, rec.Body.String())
	}

	if BundleAvailable() {
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / = %d", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("index.html Cache-Control = %q, want no-store", cc)
		}
	}
}

type cancelBatchClient struct {
	warpAPI
	calls  int
	cancel context.CancelFunc
}

func (c *cancelBatchClient) Register(ctx context.Context, name, protocol, endpoint string, port uint16, sni string) (*store.Account, error) {
	c.calls++
	c.cancel()
	return &store.Account{ID: name, Name: name}, nil
}

func TestBatchCancelStopsBetweenRegistrations(t *testing.T) {
	srv, st, auth := newTestServer(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &cancelBatchClient{cancel: cancel}
	srv.handler.warpClient = client
	req := httptest.NewRequestWithContext(ctx, "POST", "/api/accounts/batch", strings.NewReader(`{"count":2}`))
	req.Header.Set("Authorization", auth)
	done := make(chan struct{})
	go func() {
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()
	select {
	case <-done:
		if client.calls != 1 || srv.handler.IsBusy() || st.AccountSummary().Total != 1 {
			t.Fatal("failed to preserve completed registration or ran extra work")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled batch still sleeping")
	}
}

type blockedEnrollment struct {
	warpAPI
	started chan struct{}
	resume  chan struct{}
}

func (c *blockedEnrollment) EnrollMASQUE(ctx context.Context, a store.Account, _ string, _ uint16, _ string) (*store.Account, error) {
	close(c.started)
	select {
	case <-c.resume:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	a.Protocol = store.ProtocolMASQUE
	return &a, nil
}

func TestAccountEditsExcludeConcurrentEnrollment(t *testing.T) {
	srv, st, auth := newTestServer(t)
	defer srv.handler.cancel()
	if err := st.AddAccount(store.Account{ID: "node"}, store.Account{ID: "other"}); err != nil {
		t.Fatal(err)
	}
	api := &blockedEnrollment{started: make(chan struct{}), resume: make(chan struct{})}
	srv.handler.warpClient = api
	req := httptest.NewRequest("POST", "/api/accounts/node/enroll", strings.NewReader("{}"))
	req.Header.Set("Authorization", auth)
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		done <- rec.Code
	}()
	select {
	case <-api.started:
	case <-time.After(time.Second):
		t.Fatal("enrollment did not start")
	}
	testRequest(t, srv, auth, "POST", "/api/accounts/node/enroll", "{}", 409)
	testRequest(t, srv, auth, "DELETE", "/api/accounts/node", "", 409)
	testRequest(t, srv, auth, "PATCH", "/api/accounts/node", `{"enabled":true}`, 409)
	testRequest(t, srv, auth, "PATCH", "/api/accounts/other", `{"enabled":true}`, 200)
	close(api.resume)
	if status := <-done; status != 200 {
		t.Fatalf("enrollment result = %d", status)
	}
	testRequest(t, srv, auth, "PATCH", "/api/accounts/node", `{"enabled":true}`, 200)
}

func TestAPILimitsAndAccountRevision(t *testing.T) {
	srv, st, auth := newTestServer(t)
	testRequest(t, srv, auth, "PUT", "/api/settings", strings.Repeat("x", maxAPIRequestBytes+1), 413)
	testRequest(t, srv, auth, "PUT", "/api/settings", `{"http_port":3456,"socks_port":3456}`, 400)
	rev := func() string {
		var status struct {
			Revision string `json:"accounts_revision"`
		}
		body := testRequest(t, srv, auth, "GET", "/api/status", "", 200)
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		return status.Revision
	}
	a := rev()
	testRequest(t, srv, auth, "POST", "/api/engine/mode", `{"mode":"fixed"}`, 200)
	if a == "" || rev() != a {
		t.Fatal("settings change invalidated account snapshot")
	}
	if err := st.AddAccount(store.Account{ID: "one"}); err != nil {
		t.Fatal(err)
	}
	b := rev()
	testRequest(t, srv, auth, "PATCH", "/api/accounts/one", `{"name":"renamed"}`, 200)
	if a == b || b == rev() {
		t.Fatal("account revision did not track edits")
	}
}

func TestRestartEngineReportsFailure(t *testing.T) {
	srv, st, auth := newTestServer(t)
	defer srv.handler.engine.Stop()
	testRequest(t, srv, auth, "POST", "/api/engine/restart", "", 200)
	if err := st.AddAccount(store.Account{ID: "broken", Enabled: true, Protocol: store.ProtocolMASQUE}); err != nil {
		t.Fatal(err)
	}
	testRequest(t, srv, auth, "POST", "/api/engine/restart", "", 500)
	if srv.handler.IsBusy() {
		t.Fatal("failed restart still busy")
	}
}

func TestStatusTracksAppliedConfigAcrossFailedRestart(t *testing.T) {
	srv, st, auth := newTestServer(t)
	defer srv.handler.engine.Stop()
	kp, err := warp.GenerateECKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddAccount(store.Account{
		ID: "one", Name: "one", Enabled: true, Protocol: store.ProtocolMASQUE,
		IPv4: "172.16.0.2/32", PrivateKey: kp.PrivateKeyBase64, PeerPublicKey: kp.PublicKeyBase64,
	}); err != nil {
		t.Fatal(err)
	}
	settings := st.GetSettings()
	settings.SocksPort, settings.HTTPPort = 0, 0
	settings.RotationMode = "fixed"
	if err := st.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	check := func(pending bool, wantActive, wantSaved string) {
		t.Helper()
		var status struct {
			Pending bool   `json:"pending_restart"`
			Running bool   `json:"running"`
			Mode    string `json:"mode"`
			Active  string `json:"active_mode"`
			Count   int    `json:"active_tunnels"`
			Socks   string `json:"socks_addr"`
		}
		body := testRequest(t, srv, auth, "GET", "/api/status", "", 200)
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		if status.Pending != pending || !status.Running || status.Mode != wantSaved || status.Active != wantActive || status.Count != 1 || status.Socks != "" {
			t.Fatalf("unexpected runtime status: %s", body)
		}
	}
	testRequest(t, srv, auth, "POST", "/api/engine/restart", "", 200)
	check(false, "fixed", "fixed")
	settings.Update.Enabled = !settings.Update.Enabled
	if err := st.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	check(false, "fixed", "fixed")
	testRequest(t, srv, auth, "PATCH", "/api/accounts/one", `{"name":"renamed"}`, 200)
	check(true, "fixed", "fixed")
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	settings.SocksPort = occupied.Addr().(*net.TCPAddr).AddrPort().Port()
	settings.RotationMode = "random"
	if err := st.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	testRequest(t, srv, auth, "POST", "/api/engine/restart", "", 500)
	check(true, "fixed", "random")
	settings.SocksPort = 0
	if err := st.SetSettings(settings); err != nil {
		t.Fatal(err)
	}
	testRequest(t, srv, auth, "POST", "/api/engine/restart", "", 200)
	check(false, "random", "random")
}

func TestAPIRejectsExtraOrOversizedChunkedJSONBeforeSaving(t *testing.T) {
	srv, st, auth := newTestServer(t)
	before := st.GetSettings()
	for _, tc := range []struct {
		suffix string
		code   int
	}{
		{"{}", http.StatusBadRequest},
		{strings.Repeat(" ", maxAPIRequestBytes), http.StatusRequestEntityTooLarge},
	} {
		req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"http_port":3456}`+tc.suffix))
		req.Header.Set("Authorization", auth)
		req.ContentLength = -1
		req.TransferEncoding = []string{"chunked"}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.code || st.GetSettings() != before {
			t.Errorf("chunked body with %d bytes after JSON: status %d, want %d without persisting settings", len(tc.suffix), rec.Code, tc.code)
		}
	}
}
