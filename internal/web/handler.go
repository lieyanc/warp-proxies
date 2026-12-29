package web

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/updater"
	"github.com/lieyan/warp-proxies/internal/version"
)

type warpAPI interface {
	Register(ctx context.Context, name, protocol, endpoint string, port uint16, sni string) (*store.Account, error)
	EnrollMASQUE(context.Context, store.Account, string, uint16, string) (*store.Account, error)
	Delete(ctx context.Context, id, token string) error
}

type Handler struct {
	store      *store.Store
	engine     *engine.Engine
	warpClient warpAPI
	updater    *updater.Updater
	logs       *LogBuffer
	activeJobs atomic.Int32
	restarting atomic.Bool
	editMu     sync.Mutex
	editing    map[string]bool
	lifetime   context.Context
	cancel     context.CancelFunc
}

func NewHandler(s *store.Store, e *engine.Engine, w warpAPI, u *updater.Updater, logs *LogBuffer) *Handler {
	lifetime, cancel := context.WithCancel(context.Background())
	return &Handler{
		lifetime:   lifetime,
		editing:    make(map[string]bool),
		cancel:     cancel,
		store:      s,
		engine:     e,
		warpClient: w,
		updater:    u,
		logs:       logs,
	}
}

// IsBusy reports whether an account job or engine restart is in flight.
func (h *Handler) IsBusy() bool {
	return h.activeJobs.Load() > 0 || h.restarting.Load()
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
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Second))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// Consume exactly one JSON value before making changes. Reading through EOF
// also enforces MaxBytesReader on chunked requests with trailing whitespace.
func decodeRequest(w http.ResponseWriter, r *http.Request, dest any, optional bool) bool {
	dec := json.NewDecoder(r.Body)
	err := dec.Decode(dest)
	if err == nil {
		err = dec.Decode(&struct{}{})
		if err == io.EOF {
			return true
		}
	} else if optional && err == io.EOF {
		return true
	}
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
	} else {
		writeError(w, http.StatusBadRequest, "invalid request body")
	}
	return false
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type statusResponse struct {
	Running                  bool   `json:"running"`
	PendingRestart           bool   `json:"pending_restart"`
	ActiveMode               string `json:"active_mode"`
	ActiveTunnels            int    `json:"active_tunnels"`
	SocksAddr                string `json:"socks_addr"`
	HTTPAddr                 string `json:"http_addr"`
	Mode                     string `json:"mode"`
	FixedAccountID           string `json:"fixed_account_id"`
	LogLevel                 string `json:"log_level"`
	AccountCount             int    `json:"account_count"`
	TotalAccounts            int    `json:"total_accounts"`
	AccountsRevision         string `json:"accounts_revision"`
	MasqueEnabled            int    `json:"masque_enabled"`
	LegacyWGCount            int    `json:"legacy_wg_count"`
	Current                  string `json:"current"`
	ProxyHost                string `json:"proxy_host"`
	SocksPort                uint16 `json:"socks_port"`
	HTTPPort                 uint16 `json:"http_port"`
	WebAddr                  string `json:"web_addr"`
	Version                  string `json:"version"`
	Commit                   string `json:"commit"`
	ClashAPIPort             uint16 `json:"clash_api_port"`
	UpgradeBlocked           string `json:"upgrade_blocked,omitempty"`
	AccountMigrationRequired *bool  `json:"account_migration_required,omitempty"`
}

func (h *Handler) GetStatus(w http.ResponseWriter, r *http.Request) {
	accounts, settings := h.store.Status()
	active := h.engine.Status(accounts.Revision, settings)

	status := statusResponse{
		Running:          active.Running,
		PendingRestart:   active.PendingRestart,
		ActiveMode:       active.Mode,
		ActiveTunnels:    active.Selectable,
		SocksAddr:        active.SocksAddr,
		HTTPAddr:         active.HTTPAddr,
		Mode:             settings.RotationMode,
		FixedAccountID:   settings.FixedAccountID,
		LogLevel:         store.NormalizeLogLevel(settings.LogLevel),
		AccountCount:     accounts.Enabled,
		TotalAccounts:    accounts.Total,
		AccountsRevision: accounts.Revision,
		MasqueEnabled:    accounts.MASQUE,
		LegacyWGCount:    accounts.LegacyWG,
		Current:          active.Current,
		ProxyHost:        settings.ProxyHost,
		SocksPort:        settings.SocksPort,
		HTTPPort:         settings.HTTPPort,
		WebAddr:          settings.WebAddr,
		Version:          version.Version,
		Commit:           version.Commit,
		ClashAPIPort:     settings.ClashAPIPort,
	}
	if err := accounts.CheckUpgrade(settings.ClashAPIPort); err != nil {
		status.UpgradeBlocked = err.Error()
		status.AccountMigrationRequired = new(accounts.MigrationError != nil)
	}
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

func (h *Handler) discardRegistration(account store.Account) {
	ctx, cancel := context.WithTimeout(h.lifetime, 5*time.Second)
	defer cancel()
	if err := h.warpClient.Delete(ctx, account.ID, account.Token); err != nil {
		slog.Warn("failed to clean up unsaved account", "id", account.ID, "err", err)
	}
}

func (h *Handler) CreateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Protocol     string `json:"protocol"`
		Endpoint     string `json:"endpoint"`
		EndpointPort uint16 `json:"endpoint_port"`
		SNI          string `json:"sni"`
	}
	if !decodeRequest(w, r, &req, false) {
		return
	}

	if req.Name == "" {
		req.Name = fmt.Sprintf("warp-%d", h.store.AccountSummary().Total+1)
	}

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

	account, err := h.warpClient.Register(r.Context(), req.Name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
	if err != nil {
		slog.Error("register WARP account", "protocol", req.Protocol, "err", err)
		writeError(w, http.StatusInternalServerError, "registration failed: "+err.Error())
		return
	}

	if err := h.store.AddAccount(*account); err != nil {
		h.discardRegistration(*account)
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
	if !decodeRequest(w, r, &req, false) {
		return
	}
	if req.Count <= 0 || req.Count > 20 {
		writeError(w, http.StatusBadRequest, "count must be between 1 and 20")
		return
	}

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

	existing := h.store.AccountSummary().Total
	results := make([]map[string]string, 0, req.Count)

	for i := 0; i < req.Count; i++ {
		if r.Context().Err() != nil {
			return
		}
		name := fmt.Sprintf("warp-%d", existing+i+1)
		account, err := h.warpClient.Register(r.Context(), name, req.Protocol, req.Endpoint, req.EndpointPort, req.SNI)
		if err != nil {
			slog.Error("batch register failed", "index", i, "err", err)
			results = append(results, map[string]string{
				"name":  name,
				"error": err.Error(),
			})
			continue
		}

		if err := h.store.AddAccount(*account); err != nil {
			h.discardRegistration(*account)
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
			select {
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}

	writeJSON(w, http.StatusCreated, results)
}

// Serialize edits, deletions and remote key rotation for the same account.
// Unrelated accounts remain independently editable.
func (h *Handler) beginAccountEdit(w http.ResponseWriter, id string) (store.Account, func()) {
	h.editMu.Lock()
	a, found := h.store.GetAccountByID(id)
	if !found {
		h.editMu.Unlock()
		writeError(w, http.StatusNotFound, "account not found")
		return store.Account{}, nil
	}
	if h.editing[id] {
		h.editMu.Unlock()
		writeError(w, http.StatusConflict, "account is already being modified")
		return store.Account{}, nil
	}
	h.editing[id] = true
	h.editMu.Unlock()
	return a, func() {
		h.editMu.Lock()
		delete(h.editing, id)
		h.editMu.Unlock()
	}
}

// EnrollAccountMASQUE upgrades one legacy WARP account.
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
	if !decodeRequest(w, r, &req, true) {
		return
	}

	acc, release := h.beginAccountEdit(w, id)
	if release == nil {
		return
	}
	defer release()

	h.activeJobs.Add(1)
	defer h.activeJobs.Add(-1)

	// A retry must not rotate an already enrolled device's key again.
	updated := &acc
	if acc.EffectiveProtocol() != store.ProtocolMASQUE {
		if r.Context().Err() != nil {
			return
		}
		// Finish saving a started key rotation even if the browser disconnects.
		var err error
		updated, err = h.warpClient.EnrollMASQUE(h.lifetime, acc, req.Endpoint, req.EndpointPort, req.SNI)
		if err != nil {
			writeError(w, http.StatusBadGateway, "MASQUE enrollment failed. Retry this account: "+err.Error())
			return
		}
		if err := h.store.UpdateAccount(id, func(current *store.Account) {
			updated.Enabled = current.Enabled
			updated.Name = current.Name
			*current = *updated
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "save MASQUE account: "+err.Error())
			return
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

	_, release := h.beginAccountEdit(w, id)
	if release == nil {
		return
	}
	defer release()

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
		if err := h.warpClient.Delete(h.lifetime, account.ID, account.Token); err != nil {
			slog.Warn("failed to delete account from CF", "id", account.ID, "err", err)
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
	if !decodeRequest(w, r, &req, false) {
		return
	}

	_, release := h.beginAccountEdit(w, id)
	if release == nil {
		return
	}
	defer release()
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
	if !decodeRequest(w, r, &req, false) {
		return
	}

	var previousUpdate store.UpdateSettings
	var validationErr error
	settings, err := h.store.UpdateSettings(func(current *store.Settings) error {
		previousUpdate = current.Update
		validationErr = req.apply(current)
		return validationErr
	})
	if validationErr != nil {
		writeError(w, http.StatusBadRequest, validationErr.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "save settings: "+err.Error())
		return
	}
	if h.updater != nil && previousUpdate != settings.Update {
		h.updater.PolicyChanged(previousUpdate)
	}
	writeJSON(w, http.StatusOK, toSettingsResponse(settings))
}

func (req settingsUpdateRequest) apply(settings *store.Settings) error {
	if req.ProxyHost != nil {
		settings.ProxyHost = strings.TrimSpace(*req.ProxyHost)
	}
	if req.SocksPort != nil {
		settings.SocksPort = *req.SocksPort
	}
	if req.HTTPPort != nil {
		settings.HTTPPort = *req.HTTPPort
	}
	if (req.SocksPort != nil || req.HTTPPort != nil) && settings.SocksPort != 0 && settings.SocksPort == settings.HTTPPort {
		return errors.New("choose different ports for the SOCKS5 and HTTP listeners")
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
		return errors.New("set a WebUI password or clear the username to disable authentication")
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
			return errors.New("rotation_mode must be 'urltest', 'random', 'roundrobin', or 'fixed'")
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
			return errors.New("urltest_interval must be at least 5 seconds")
		}
		settings.URLTestInterval = *req.URLTestInterval
	}
	if req.URLTestTolerance != nil {
		settings.URLTestTolerance = *req.URLTestTolerance
	}
	if req.RandomInterval != nil {
		if *req.RandomInterval < 1 {
			return errors.New("random_interval must be at least 1 second")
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
			return err
		}
		settings.Update = store.NormalizeUpdateSettings(u)
	}

	return nil
}

func (h *Handler) RestartEngine(w http.ResponseWriter, r *http.Request) {
	if !h.restarting.CompareAndSwap(false, true) {
		writeError(w, http.StatusConflict, "engine restart already in progress")
		return
	}
	defer h.restarting.Store(false)
	if err := h.engine.Restart(); err != nil {
		slog.Error("restart engine", "err", err)
		writeError(w, http.StatusInternalServerError, "restart engine: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restarted"})
}

func (h *Handler) SwitchMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode           string  `json:"mode"`
		FixedAccountID *string `json:"fixed_account_id,omitempty"`
	}
	if !decodeRequest(w, r, &req, false) {
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "urltest" && mode != "random" && mode != "roundrobin" && mode != "fixed" {
		writeError(w, http.StatusBadRequest, "mode must be 'urltest', 'random', 'roundrobin', or 'fixed'")
		return
	}

	_, err := h.store.UpdateSettings(func(settings *store.Settings) error {
		settings.RotationMode = mode
		if req.FixedAccountID != nil {
			settings.FixedAccountID = strings.TrimSpace(*req.FixedAccountID)
		}
		return nil
	})
	if err != nil {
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
	if !decodeRequest(w, r, &req, true) {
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
	} else if !h.updater.StartUpdate(req.Version) {
		writeError(w, http.StatusConflict, "update already in progress or state changed")
		return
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
			DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return targetOut.DialContext(ctx, network, addr)
			},
		},
		Timeout: 15 * time.Second,
	}

	defer client.CloseIdleConnections()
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

	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	controller := http.NewResponseController(w)
	// Bound slow consumers without imposing an absolute lifetime on SSE.
	writeDeadline := func() {
		_ = controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
	}
	flush := func() error {
		err := controller.Flush()
		_ = controller.SetWriteDeadline(time.Time{})
		return err
	}
	writeDeadline()
	if h.logs == nil {
		_, _ = io.WriteString(w, "data: [log streaming unavailable]\n\n")
		_ = flush()
		return
	}

	history, ch, unsub := h.logs.Subscribe()
	defer unsub()
	for _, line := range history {
		if _, err := fmt.Fprintf(w, "data: %s\n\n", line); err != nil {
			return
		}
	}
	if flush() != nil {
		return
	}

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.lifetime.Done():
			return
		case line := <-ch:
			writeDeadline()
			// Drain a bounded burst into one flush without delaying single lines.
			for remaining := min(len(ch), 63); ; remaining-- {
				if _, err := fmt.Fprintf(w, "data: %s\n\n", line); err != nil {
					return
				}
				if remaining == 0 {
					break
				}
				line = <-ch
			}
		case <-heartbeat.C:
			writeDeadline()
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
		}
		if flush() != nil {
			return
		}
	}
}
