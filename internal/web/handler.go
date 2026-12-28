package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type Handler struct {
	store      *store.Store
	engine     *engine.Engine
	warpClient *warp.Client
	version    string
	binDir     string
}

func NewHandler(s *store.Store, e *engine.Engine, w *warp.Client, version, binDir string) *Handler {
	return &Handler{store: s, engine: e, warpClient: w, version: version, binDir: binDir}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) GetStatus(w http.ResponseWriter, r *http.Request) {
	accounts := h.store.GetEnabledAccounts()
	settings := h.store.GetSettings()

	status := map[string]any{
		"running":          h.engine.IsRunning(),
		"mode":             settings.RotationMode,
		"fixed_account_id": settings.FixedAccountID,
		"log_level":        store.NormalizeLogLevel(settings.LogLevel),
		"account_count":    len(accounts),
		"current":          "",
	}

	b := h.engine.Box()
	if b != nil {
		status["current"] = engine.GetCurrentOutbound(b.Outbound())
	}

	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) GetAccounts(w http.ResponseWriter, r *http.Request) {
	accounts := h.store.GetAccounts()
	type safeAccount struct {
		ID            string    `json:"id"`
		Name          string    `json:"name"`
		Protocol      string    `json:"protocol"`
		PublicKey     string    `json:"public_key"`
		PeerPublicKey string    `json:"peer_public_key"`
		Endpoint      string    `json:"endpoint"`
		EndpointPort  uint16    `json:"endpoint_port"`
		SNI           string    `json:"sni,omitempty"`
		IPv4          string    `json:"ipv4"`
		IPv6          string    `json:"ipv6"`
		Enabled       bool      `json:"enabled"`
		CreatedAt     time.Time `json:"created_at"`
		GoolOuterID   string    `json:"gool_outer_id,omitempty"`
	}

	safe := make([]safeAccount, len(accounts))
	for i, a := range accounts {
		safe[i] = safeAccount{
			ID:            a.ID,
			Name:          a.Name,
			Protocol:      a.EffectiveProtocol(),
			PublicKey:     a.PublicKey,
			PeerPublicKey: a.PeerPublicKey,
			Endpoint:      a.Endpoint,
			EndpointPort:  a.EndpointPort,
			SNI:           a.SNI,
			IPv4:          a.IPv4,
			IPv6:          a.IPv6,
			Enabled:       a.Enabled,
			CreatedAt:     a.CreatedAt,
			GoolOuterID:   a.GoolOuterID,
		}
	}

	writeJSON(w, http.StatusOK, safe)
}

func (h *Handler) CreateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Protocol     string `json:"protocol"`
		Endpoint     string `json:"endpoint"`
		EndpointPort uint16 `json:"endpoint_port"`
		SNI          string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Name == "" {
		req.Name = fmt.Sprintf("warp-%d", len(h.store.GetAccounts())+1)
	}

	account, err := h.warpClient.Register(req.Name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
	if err != nil {
		slog.Error("register WARP account", "protocol", req.Protocol, "err", err)
		writeError(w, http.StatusInternalServerError, "registration failed: "+err.Error())
		return
	}

	if err := h.store.AddAccount(*account); err != nil {
		writeError(w, http.StatusInternalServerError, "save account: "+err.Error())
		return
	}

	slog.Info("registered WARP account", "name", account.Name, "protocol", account.EffectiveProtocol(), "id", account.ID)

	writeJSON(w, http.StatusCreated, map[string]string{
		"id":       account.ID,
		"name":     account.Name,
		"protocol": account.EffectiveProtocol(),
	})
}

func (h *Handler) BatchCreateAccounts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Count        int    `json:"count"`
		Protocol     string `json:"protocol"`
		Endpoint     string `json:"endpoint"`
		EndpointPort uint16 `json:"endpoint_port"`
		SNI          string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Count <= 0 || req.Count > 20 {
		writeError(w, http.StatusBadRequest, "count must be between 1 and 20")
		return
	}

	existing := len(h.store.GetAccounts())
	var results []map[string]string

	for i := 0; i < req.Count; i++ {
		name := fmt.Sprintf("warp-%d", existing+i+1)
		account, err := h.warpClient.Register(name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
		if err != nil {
			slog.Error("batch register failed", "index", i, "err", err)
			results = append(results, map[string]string{
				"name":  name,
				"error": err.Error(),
			})
			continue
		}

		if err := h.store.AddAccount(*account); err != nil {
			results = append(results, map[string]string{
				"name":  name,
				"error": "save: " + err.Error(),
			})
			continue
		}

		results = append(results, map[string]string{
			"id":       account.ID,
			"name":     account.Name,
			"protocol": account.EffectiveProtocol(),
		})

		slog.Info("batch registered WARP account", "name", account.Name, "protocol", account.EffectiveProtocol(), "id", account.ID)

		if i < req.Count-1 {
			time.Sleep(2 * time.Second)
		}
	}

	writeJSON(w, http.StatusCreated, results)
}

func (h *Handler) CreateGoolPair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Protocol     string `json:"protocol"`
		Endpoint     string `json:"endpoint"`
		EndpointPort uint16 `json:"endpoint_port"`
		SNI          string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	outer, inner, err := h.warpClient.RegisterGoolPair(req.Name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
	if err != nil {
		slog.Error("register gool pair", "err", err)
		writeError(w, http.StatusInternalServerError, "registration failed: "+err.Error())
		return
	}

	if err := h.store.AddAccount(*outer); err != nil {
		writeError(w, http.StatusInternalServerError, "save outer account: "+err.Error())
		return
	}
	if err := h.store.AddAccount(*inner); err != nil {
		writeError(w, http.StatusInternalServerError, "save inner account: "+err.Error())
		return
	}

	slog.Info("registered gool pair", "name", req.Name, "protocol", inner.EffectiveProtocol(), "outer_id", outer.ID, "inner_id", inner.ID)

	writeJSON(w, http.StatusCreated, map[string]any{"outer": outer, "inner": inner})
}

// EnrollAccountMASQUE upgrades an existing WARP account (and its paired gool outer, if any)
// to MASQUE mode by enrolling a freshly generated ECDSA P-256 key with Cloudflare.
func (h *Handler) EnrollAccountMASQUE(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing account id")
		return
	}

	var req struct {
		Endpoint     string `json:"endpoint"`
		EndpointPort uint16 `json:"endpoint_port"`
		SNI          string `json:"sni"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}

	acc, found := h.store.GetAccountByID(id)
	if !found {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}

	updated, err := h.warpClient.EnrollMASQUE(acc, req.Endpoint, req.EndpointPort, req.SNI)
	if err != nil {
		slog.Error("enroll account to MASQUE", "id", id, "err", err)
		writeError(w, http.StatusBadGateway, "MASQUE enrollment failed: "+err.Error())
		return
	}

	if err := h.store.UpdateAccount(id, func(a *store.Account) {
		*a = *updated
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "save enrolled account: "+err.Error())
		return
	}

	// If this is a gool inner account whose outer is still WireGuard, upgrade the outer too.
	if acc.GoolOuterID != "" {
		if outerAcc, ok := h.store.GetAccountByID(acc.GoolOuterID); ok && outerAcc.EffectiveProtocol() != store.ProtocolMASQUE {
			if updatedOuter, outerErr := h.warpClient.EnrollMASQUE(outerAcc, req.Endpoint, req.EndpointPort, req.SNI); outerErr != nil {
				slog.Warn("failed to enroll paired gool outer account to MASQUE", "outer_id", outerAcc.ID, "err", outerErr)
			} else if err := h.store.UpdateAccount(outerAcc.ID, func(a *store.Account) {
				*a = *updatedOuter
			}); err != nil {
				slog.Warn("failed to save enrolled gool outer account", "outer_id", outerAcc.ID, "err", err)
			}
		}
	}

	slog.Info("enrolled WARP account to MASQUE", "name", updated.Name, "id", updated.ID, "endpoint", updated.Endpoint, "port", updated.EndpointPort)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "enrolled",
		"id":            updated.ID,
		"protocol":      updated.EffectiveProtocol(),
		"endpoint":      updated.Endpoint,
		"endpoint_port": updated.EndpointPort,
		"sni":           updated.SNI,
	})
}

func (h *Handler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing account id")
		return
	}

	// Prevent direct deletion of an outer account while its inner account exists.
	allAccounts := h.store.GetAccounts()
	for _, a := range allAccounts {
		if a.GoolOuterID == id {
			writeError(w, http.StatusBadRequest,
				fmt.Sprintf("cannot delete outer account while inner account '%s' exists; delete the inner account first", a.Name))
			return
		}
	}

	// Check if the account being deleted is a gool inner (has a paired outer).
	var goolOuterID string
	for _, a := range allAccounts {
		if a.ID == id {
			goolOuterID = a.GoolOuterID
			break
		}
	}

	account, found, err := h.store.RemoveAccount(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "remove account: "+err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}

	// If this was an inner account, cascade-delete the paired outer account.
	var outerAcc store.Account
	var outerFound bool
	if goolOuterID != "" {
		outerAcc, outerFound, _ = h.store.RemoveAccount(goolOuterID)
		if outerFound {
			slog.Info("deleted paired outer WARP account", "name", outerAcc.Name, "id", outerAcc.ID)
		}
	}

	// Try to delete from CF (best effort).
	go func() {
		if err := h.warpClient.Delete(account.ID, account.Token); err != nil {
			slog.Warn("failed to delete account from CF", "id", account.ID, "err", err)
		}
		if outerFound {
			if err := h.warpClient.Delete(outerAcc.ID, outerAcc.Token); err != nil {
				slog.Warn("failed to delete outer account from CF", "id", outerAcc.ID, "err", err)
			}
		}
	}()

	slog.Info("deleted WARP account", "name", account.Name, "id", account.ID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) UpdateAccount(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing account id")
		return
	}

	var req struct {
		Name         *string `json:"name"`
		Enabled      *bool   `json:"enabled"`
		Endpoint     *string `json:"endpoint"`
		EndpointPort *uint16 `json:"endpoint_port"`
		SNI          *string `json:"sni"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.store.UpdateAccount(id, func(a *store.Account) {
		if req.Name != nil {
			a.Name = *req.Name
		}
		if req.Enabled != nil {
			a.Enabled = *req.Enabled
		}
		if req.Endpoint != nil {
			a.Endpoint = strings.TrimSpace(*req.Endpoint)
		}
		if req.EndpointPort != nil {
			a.EndpointPort = *req.EndpointPort
		}
		if req.SNI != nil {
			a.SNI = strings.TrimSpace(*req.SNI)
		}
	})
	if err != nil {
		if errors.Is(err, store.ErrAccountNotFound) {
			writeError(w, http.StatusNotFound, "account not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "update account: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) GetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.store.GetSettings())
}

func (h *Handler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	settings := h.store.GetSettings()
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	settings.LogLevel = store.NormalizeLogLevel(settings.LogLevel)

	if err := h.store.SetSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "save settings: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) RestartEngine(w http.ResponseWriter, r *http.Request) {
	go h.restartEngine()
	writeJSON(w, http.StatusOK, map[string]string{"status": "restarting"})
}

// restartEngine restarts the sing-box engine and re-creates the rotator if needed.
func (h *Handler) restartEngine() {
	h.engine.Restart()
	if !h.engine.IsRunning() {
		return
	}
	settings := h.store.GetSettings()
	if !engine.IsRotatingMode(settings.RotationMode) {
		return
	}
	accounts := h.store.GetEnabledAccounts()
	tags := engine.SelectorTagsForAccounts(accounts)
	if len(tags) == 0 {
		return
	}
	rotator := engine.NewRotator(
		settings.RotationMode,
		time.Duration(settings.RandomInterval)*time.Second,
		tags,
		func() adapter.OutboundManager {
			bx := h.engine.Box()
			if bx == nil {
				return nil
			}
			return bx.Outbound()
		},
	)
	h.engine.SetRotator(rotator)
	rotator.Start()
}

func (h *Handler) SwitchMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode           string  `json:"mode"`
		FixedAccountID *string `json:"fixed_account_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	mode := strings.ToLower(req.Mode)
	if mode != "urltest" && mode != "random" && mode != "roundrobin" && mode != "fixed" {
		writeError(w, http.StatusBadRequest, "mode must be 'urltest', 'random', 'roundrobin', or 'fixed'")
		return
	}

	settings := h.store.GetSettings()
	settings.RotationMode = mode
	if req.FixedAccountID != nil {
		settings.FixedAccountID = strings.TrimSpace(*req.FixedAccountID)
	}
	if err := h.store.SetSettings(settings); err != nil {
		slog.Error("persist mode switch", "err", err)
		writeError(w, http.StatusInternalServerError, "save settings: "+err.Error())
		return
	}

	slog.Info("saved rotation mode (pending restart)", "mode", mode)
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved", "mode": mode})
}

func (h *Handler) GetVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": h.version})
}

func (h *Handler) CheckUpdate(w http.ResponseWriter, r *http.Request) {
	settings := h.store.GetSettings()
	channel := settings.UpdateChannel
	if channel == "" {
		channel = "dev"
	}

	const repo = "lieyanc/warp-proxies"
	var apiURL string
	if channel == "stable" {
		apiURL = "https://api.github.com/repos/" + repo + "/releases/latest"
	} else {
		apiURL = "https://api.github.com/repos/" + repo + "/releases/tags/dev"
	}

	client := &http.Client{Timeout: 10 * time.Second}
	req, _ := http.NewRequestWithContext(r.Context(), "GET", apiURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to check update: "+err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != 200 {
		writeError(w, http.StatusBadGateway, "GitHub API error")
		return
	}

	var release struct {
		Name    string `json:"name"`
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		writeError(w, http.StatusBadGateway, "failed to parse release info")
		return
	}

	var latest string
	if channel == "stable" {
		latest = release.TagName
	} else {
		// name: "Dev Build (dev-0005-20260227-abc1234)"
		if start := strings.Index(release.Name, "("); start != -1 {
			if end := strings.Index(release.Name[start:], ")"); end != -1 {
				latest = release.Name[start+1 : start+end]
			}
		}
		if latest == "" {
			latest = release.TagName
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"current":    h.version,
		"latest":     latest,
		"channel":    channel,
		"has_update": latest != "" && latest != h.version,
	})
}

func (h *Handler) TriggerUpdate(w http.ResponseWriter, r *http.Request) {
	script := filepath.Join(h.binDir, "start.sh")

	cmd := exec.Command("bash", script)
	cmd.Dir = h.binDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		slog.Error("trigger update failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to start update: "+err.Error())
		return
	}

	go cmd.Wait()

	slog.Info("update triggered", "pid", cmd.Process.Pid)
	writeJSON(w, http.StatusOK, map[string]string{"status": "updating"})
}

func (h *Handler) CheckAccountIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing account id")
		return
	}

	b := h.engine.Box()
	if b == nil {
		writeError(w, http.StatusServiceUnavailable, "engine not running")
		return
	}

	enabledAccounts := h.store.GetEnabledAccounts()
	outTag := engine.OutboundTagForAccount(enabledAccounts, id)
	if outTag == "" {
		for _, a := range h.store.GetAccounts() {
			if a.ID == id {
				writeError(w, http.StatusBadRequest, "account is disabled")
				return
			}
		}
		writeError(w, http.StatusNotFound, "account not found")
		return
	}

	targetOut, loaded := b.Outbound().Outbound(outTag)
	if !loaded {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("outbound %s not found (restart engine to apply account changes)", outTag))
		return
	}

	// Dial Cloudflare's 1.1.1.1 trace endpoint directly by IP through targetOut.
	// Using a literal IP completely avoids global dns-proxy lookup (which routes
	// through "proxy" and would fail if another node currently selected by "proxy" is down).
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				return targetOut.DialContext(dialCtx, network, M.ParseSocksaddr(addr))
			},
		},
		Timeout: 15 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, "GET", "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "build request: "+err.Error())
		return
	}

	resp, err := client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "IP check failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("IP check failed: status %d", resp.StatusCode))
		return
	}

	trace := parseCloudflareTrace(io.LimitReader(resp.Body, 4096))
	if trace["ip"] == "" {
		writeError(w, http.StatusBadGateway, "parse response: missing ip in trace output")
		return
	}

	slog.Info("IP check", "account_id", id, "tag", outTag, "ip", trace["ip"], "warp", trace["warp"], "loc", trace["loc"], "colo", trace["colo"])
	writeJSON(w, http.StatusOK, map[string]string{
		"ip":   trace["ip"],
		"warp": trace["warp"],
		"loc":  trace["loc"],
		"colo": trace["colo"],
	})
}

func parseCloudflareTrace(r io.Reader) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if k, v, ok := strings.Cut(line, "="); ok {
			result[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return result
}

func (h *Handler) StreamLogs(w http.ResponseWriter, r *http.Request) {
	logPath := filepath.Join(h.binDir, "warp-proxies.log")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	f, err := os.Open(logPath)
	if err != nil {
		fmt.Fprintf(w, "data: [log file not found: warp-proxies.log]\n\n")
		flusher.Flush()
		return
	}
	defer f.Close()

	// Seek to last ~16KB so the client sees recent history immediately
	const tailBytes int64 = 16 * 1024
	if info, err := f.Stat(); err == nil && info.Size() > tailBytes {
		f.Seek(-tailBytes, io.SeekEnd)
		// Discard the partial first line
		oneByte := make([]byte, 1)
		for {
			n, err := f.Read(oneByte)
			if err != nil || n == 0 || oneByte[0] == '\n' {
				break
			}
		}
	}

	ctx := r.Context()
	buf := make([]byte, 4096)
	var pending []byte

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, readErr := f.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			for {
				idx := bytes.IndexByte(pending, '\n')
				if idx < 0 {
					break
				}
				line := bytes.TrimRight(pending[:idx], "\r")
				pending = pending[idx+1:]
				fmt.Fprintf(w, "data: %s\n\n", line)
			}
			flusher.Flush()
		}
		if readErr == io.EOF {
			select {
			case <-ctx.Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
		} else if readErr != nil {
			return
		}
	}
}
