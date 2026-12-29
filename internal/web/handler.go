package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/updater"
	"github.com/lieyan/warp-proxies/internal/version"
)

type warpAPI interface {
	Register(name, protocol, endpoint string, port uint16, sni string) (*store.Account, error)
	RegisterGoolPair(name, protocol, endpoint string, port uint16, sni string) (*store.Account, *store.Account, error)
	EnrollMASQUE(store.Account, string, uint16, string) (*store.Account, error)
	Delete(id, token string) error
}

type Handler struct {
	store       *store.Store
	engine      *engine.Engine
	warpClient  warpAPI
	updater     *updater.Updater
	logs        *LogBuffer
	activeJobs  atomic.Int32
	streams     context.Context
	stopStreams context.CancelFunc
}

func NewHandler(s *store.Store, e *engine.Engine, w warpAPI, u *updater.Updater, logs *LogBuffer) *Handler {
	streams, stopStreams := context.WithCancel(context.Background())
	return &Handler{
		streams:     streams,
		stopStreams: stopStreams,
		store:       s,
		engine:      e,
		warpClient:  w,
		updater:     u,
		logs:        logs,
	}
}

// IsBusy reports whether an account registration or enrollment task is in flight.
func (h *Handler) IsBusy() bool {
	return h.activeJobs.Load() > 0
}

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

func toSafeAccount(a store.Account) safeAccount {
	return safeAccount{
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

type SettingsResponse struct {
	ProxyHost        string               `json:"proxy_host"`
	SocksPort        uint16               `json:"socks_port"`
	HTTPPort         uint16               `json:"http_port"`
	ProxyUser        string               `json:"proxy_user"`
	ProxyPassSet     bool                 `json:"proxy_pass_set"`
	WebAddr          string               `json:"web_addr"`
	WebUser          string               `json:"web_user"`
	WebPassSet       bool                 `json:"web_pass_set"`
	LogLevel         string               `json:"log_level"`
	RotationMode     string               `json:"rotation_mode"`
	FixedAccountID   string               `json:"fixed_account_id"`
	URLTestURL       string               `json:"urltest_url"`
	URLTestInterval  int                  `json:"urltest_interval"`
	URLTestTolerance uint16               `json:"urltest_tolerance"`
	RandomInterval   int                  `json:"random_interval"`
	ClashAPIPort     uint16               `json:"clash_api_port,omitempty"`
	Update           store.UpdateSettings `json:"update"`
}

func toSettingsResponse(s store.Settings) SettingsResponse {
	return SettingsResponse{
		ProxyHost:        s.ProxyHost,
		SocksPort:        s.SocksPort,
		HTTPPort:         s.HTTPPort,
		ProxyUser:        s.ProxyUser,
		ProxyPassSet:     s.ProxyPass != "",
		WebAddr:          s.WebAddr,
		WebUser:          s.WebUser,
		WebPassSet:       s.WebPass != "",
		LogLevel:         store.NormalizeLogLevel(s.LogLevel),
		RotationMode:     s.RotationMode,
		FixedAccountID:   s.FixedAccountID,
		URLTestURL:       s.URLTestURL,
		URLTestInterval:  s.URLTestInterval,
		URLTestTolerance: s.URLTestTolerance,
		RandomInterval:   s.RandomInterval,
		ClashAPIPort:     s.ClashAPIPort,
		Update:           store.NormalizeUpdateSettings(s.Update),
	}
}

type updateSettingsPatch struct {
	Enabled       *bool   `json:"enabled"`
	Channel       *string `json:"channel"`
	CheckInterval *int    `json:"check_interval"`
	Source        *string `json:"source"`
	ProxyURL      *string `json:"proxy_url"`
	Repo          *string `json:"repo"`
}

type settingsUpdateRequest struct {
	ProxyHost        *string              `json:"proxy_host"`
	SocksPort        *uint16              `json:"socks_port"`
	HTTPPort         *uint16              `json:"http_port"`
	ProxyUser        *string              `json:"proxy_user"`
	ProxyPass        *string              `json:"proxy_pass"`
	ClearProxyPass   bool                 `json:"clear_proxy_pass"`
	WebAddr          *string              `json:"web_addr"`
	WebUser          *string              `json:"web_user"`
	WebPass          *string              `json:"web_pass"`
	ClearWebPass     bool                 `json:"clear_web_pass"`
	DisableClashAPI  bool                 `json:"disable_clash_api"`
	LogLevel         *string              `json:"log_level"`
	RotationMode     *string              `json:"rotation_mode"`
	FixedAccountID   *string              `json:"fixed_account_id"`
	URLTestURL       *string              `json:"urltest_url"`
	URLTestInterval  *int                 `json:"urltest_interval"`
	URLTestTolerance *uint16              `json:"urltest_tolerance"`
	RandomInterval   *int                 `json:"random_interval"`
	Update           *updateSettingsPatch `json:"update"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) GetStatus(w http.ResponseWriter, r *http.Request) {
	accounts := h.store.AccountSummary()
	settings := h.store.GetSettings()

	status := map[string]any{
		"running":          h.engine.IsRunning(),
		"mode":             settings.RotationMode,
		"fixed_account_id": settings.FixedAccountID,
		"log_level":        store.NormalizeLogLevel(settings.LogLevel),
		"account_count":    accounts.Enabled,
		"total_accounts":   accounts.Total,
		"masque_enabled":   accounts.MASQUE,
		"legacy_wg_count":  accounts.LegacyWG,
		"current":          h.engine.CurrentOutbound(),
		"proxy_host":       settings.ProxyHost,
		"socks_port":       settings.SocksPort,
		"http_port":        settings.HTTPPort,
		"web_addr":         settings.WebAddr,
		"version":          version.Version,
		"commit":           version.Commit,
	}

	if err := accounts.CheckUpgrade(settings.ClashAPIPort); err != nil {
		status["upgrade_blocked"] = err.Error()
		status["account_migration_required"] = accounts.MigrationError != nil
	}
	status["clash_api_port"] = settings.ClashAPIPort
	writeJSON(w, http.StatusOK, status)
}

func (h *Handler) GetAccounts(w http.ResponseWriter, r *http.Request) {
	accounts := h.store.GetAccounts()
	safe := make([]safeAccount, len(accounts))
	for i, a := range accounts {
		safe[i] = toSafeAccount(a)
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

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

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

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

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

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

	outer, inner, err := h.warpClient.RegisterGoolPair(req.Name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
	if err != nil {
		slog.Error("register gool pair", "err", err)
		writeError(w, http.StatusInternalServerError, "registration failed: "+err.Error())
		return
	}

	if err := h.store.AddAccount(*outer, *inner); err != nil {
		_ = h.warpClient.Delete(inner.ID, inner.Token)
		_ = h.warpClient.Delete(outer.ID, outer.Token)
		writeError(w, http.StatusInternalServerError, "save Gool pair: "+err.Error())
		return
	}

	slog.Info("registered gool pair", "name", req.Name, "protocol", inner.EffectiveProtocol(), "outer_id", outer.ID, "inner_id", inner.ID)

	writeJSON(w, http.StatusCreated, map[string]any{
		"outer": toSafeAccount(*outer),
		"inner": toSafeAccount(*inner),
	})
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

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

	// A retry after a partial migration must not rotate the successful node's key again.
	enroll := func(a store.Account) (store.Account, error) {
		if a.EffectiveProtocol() == store.ProtocolMASQUE {
			return a, nil
		}
		updated, err := h.warpClient.EnrollMASQUE(a, req.Endpoint, req.EndpointPort, req.SNI)
		if err != nil {
			return a, err
		}
		err = h.store.UpdateAccount(a.ID, func(current *store.Account) {
			updated.Enabled = current.Enabled
			updated.Name = current.Name
			*current = *updated
		})
		return *updated, err
	}

	if acc.GoolOuterID != "" {
		outer, ok := h.store.GetAccountByID(acc.GoolOuterID)
		if !ok {
			writeError(w, http.StatusConflict, "Gool outer account is missing. Disable or recreate the pair.")
			return
		}
		if _, err := enroll(outer); err != nil {
			writeError(w, http.StatusBadGateway, "Gool outer enrollment failed. Retry the pair: "+err.Error())
			return
		}
	}
	updated, err := enroll(acc)
	if err != nil {
		writeError(w, http.StatusBadGateway, "MASQUE enrollment failed. Retry this account: "+err.Error())
		return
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

	// Save the paired device for remote cleanup before the atomic local removal.
	inner, _ := h.store.GetAccountByID(id)
	var outerAcc store.Account
	var outerFound bool
	if inner.GoolOuterID != "" {
		outerAcc, outerFound = h.store.GetAccountByID(inner.GoolOuterID)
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
			a.Name = strings.TrimSpace(*req.Name)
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
	writeJSON(w, http.StatusOK, toSettingsResponse(h.store.GetSettings()))
}

func (h *Handler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req settingsUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	settings := h.store.GetSettings()
	previousUpdate := settings.Update

	if req.ProxyHost != nil {
		settings.ProxyHost = strings.TrimSpace(*req.ProxyHost)
	}
	if req.SocksPort != nil {
		settings.SocksPort = *req.SocksPort
	}
	if req.HTTPPort != nil {
		settings.HTTPPort = *req.HTTPPort
	}
	if req.ProxyUser != nil {
		settings.ProxyUser = strings.TrimSpace(*req.ProxyUser)
	}
	if req.ClearProxyPass {
		settings.ProxyPass = ""
	} else if req.ProxyPass != nil && *req.ProxyPass != "" {
		settings.ProxyPass = *req.ProxyPass
	}
	if req.WebAddr != nil {
		settings.WebAddr = strings.TrimSpace(*req.WebAddr)
	}
	if req.WebUser != nil {
		settings.WebUser = strings.TrimSpace(*req.WebUser)
	}
	if req.ClearWebPass {
		settings.WebPass = ""
	} else if req.WebPass != nil && *req.WebPass != "" {
		settings.WebPass = *req.WebPass
	}
	if settings.WebUser != "" && settings.WebPass == "" {
		writeError(w, http.StatusBadRequest, "set a WebUI password or clear the username to disable authentication")
		return
	}
	if req.DisableClashAPI {
		settings.ClashAPIPort = 0
		settings.ClashAPISecret = ""
	}
	if req.LogLevel != nil {
		settings.LogLevel = store.NormalizeLogLevel(*req.LogLevel)
	}
	if req.RotationMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.RotationMode))
		if mode != "urltest" && mode != "random" && mode != "roundrobin" && mode != "fixed" {
			writeError(w, http.StatusBadRequest, "rotation_mode must be 'urltest', 'random', 'roundrobin', or 'fixed'")
			return
		}
		settings.RotationMode = mode
	}
	if req.FixedAccountID != nil {
		settings.FixedAccountID = strings.TrimSpace(*req.FixedAccountID)
	}
	if req.URLTestURL != nil {
		settings.URLTestURL = strings.TrimSpace(*req.URLTestURL)
	}
	if req.URLTestInterval != nil {
		if *req.URLTestInterval < 5 {
			writeError(w, http.StatusBadRequest, "urltest_interval must be at least 5 seconds")
			return
		}
		settings.URLTestInterval = *req.URLTestInterval
	}
	if req.URLTestTolerance != nil {
		settings.URLTestTolerance = *req.URLTestTolerance
	}
	if req.RandomInterval != nil {
		if *req.RandomInterval < 1 {
			writeError(w, http.StatusBadRequest, "random_interval must be at least 1 second")
			return
		}
		settings.RandomInterval = *req.RandomInterval
	}
	if req.Update != nil {
		u := settings.Update
		if req.Update.Enabled != nil {
			u.Enabled = *req.Update.Enabled
		}
		if req.Update.Channel != nil {
			u.Channel = *req.Update.Channel
		}
		if req.Update.CheckInterval != nil {
			u.CheckInterval = *req.Update.CheckInterval
		}
		if req.Update.Source != nil {
			u.Source = *req.Update.Source
		}
		if req.Update.ProxyURL != nil {
			u.ProxyURL = *req.Update.ProxyURL
		}
		if req.Update.Repo != nil {
			u.Repo = *req.Update.Repo
		}
		if err := updater.ValidateConfig(u); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		settings.Update = store.NormalizeUpdateSettings(u)
	}

	if err := h.store.SetSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, "save settings: "+err.Error())
		return
	}

	if h.updater != nil && previousUpdate != settings.Update {
		h.updater.PolicyChanged(previousUpdate)
	}
	writeJSON(w, http.StatusOK, toSettingsResponse(h.store.GetSettings()))
}

func (h *Handler) RestartEngine(w http.ResponseWriter, r *http.Request) {
	go h.engine.Restart()
	writeJSON(w, http.StatusOK, map[string]string{"status": "restarting"})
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

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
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
	u := store.NormalizeUpdateSettings(h.store.GetSettings().Update)
	writeJSON(w, http.StatusOK, map[string]string{
		"version":        version.Version,
		"commit":         version.Commit,
		"build_time":     version.BuildTime,
		"update_channel": u.Channel,
		"update_repo":    u.Repo,
		"update_source":  u.Source,
	})
}

func (h *Handler) GetUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, http.StatusServiceUnavailable, "updater unavailable")
		return
	}
	writeJSON(w, http.StatusOK, h.updater.Status())
}

func (h *Handler) CheckUpdate(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, http.StatusServiceUnavailable, "updater unavailable")
		return
	}
	result, err := h.updater.CheckOnly(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) ApplyUpdate(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, http.StatusServiceUnavailable, "updater unavailable")
		return
	}
	var req struct {
		Version string `json:"version"`
		Pending *bool  `json:"pending"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.store.CheckUpgrade(); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	status := h.updater.Status()
	if req.Pending != nil && *req.Pending != (status.State == "ready") {
		writeError(w, http.StatusConflict, "update state changed, please check again")
		return
	}
	if status.State == "ready" {
		if err := h.updater.ApplyPending(req.Version); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
	} else {
		h.updater.StartUpdate(req.Version)
	}
	writeJSON(w, http.StatusAccepted, h.updater.Status())
}

func (h *Handler) DismissUpdate(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, http.StatusServiceUnavailable, "updater unavailable")
		return
	}
	h.updater.DismissPending()
	writeJSON(w, http.StatusOK, h.updater.Status())
}

func (h *Handler) CheckAccountIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "missing account id")
		return
	}

	if !h.engine.IsRunning() {
		writeError(w, http.StatusServiceUnavailable, "engine not running")
		return
	}

	acc, found := h.store.GetAccountByID(id)
	if !found {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if !acc.Enabled {
		writeError(w, http.StatusBadRequest, "account is disabled")
		return
	}
	if acc.EffectiveProtocol() != store.ProtocolMASQUE {
		writeError(w, http.StatusBadRequest, "account is legacy WireGuard; enroll it to MASQUE first")
		return
	}

	targetOut, loaded := h.engine.OutboundByAccountID(id)
	if !loaded {
		writeError(w, http.StatusInternalServerError, "tunnel not active (restart engine to apply account changes)")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext:       targetOut.DialContext,
		},
		Timeout: 15 * time.Second,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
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

	slog.Info("IP check", "account_id", id, "tag", targetOut.Tag(), "ip", trace["ip"], "warp", trace["warp"], "loc", trace["loc"], "colo", trace["colo"])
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
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	if h.logs == nil {
		fmt.Fprintf(w, "data: [log streaming unavailable]\n\n")
		flusher.Flush()
		return
	}

	history, ch, unsub := h.logs.Subscribe()
	defer unsub()

	for _, line := range history {
		fmt.Fprintf(w, "data: %s\n\n", line)
	}
	flusher.Flush()

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.streams.Done():
			return
		case line := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", line)
			flusher.Flush()
		case <-heartbeat.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
