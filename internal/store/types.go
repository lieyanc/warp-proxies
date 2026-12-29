package store

import (
	"strings"
	"time"
)

const (
	ProtocolMASQUE    = "masque"
	ProtocolWireGuard = "wireguard"

	DefaultUpdateRepo = "lieyanc/warp-proxies"
)

type Account struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Protocol      string    `json:"protocol,omitempty"` // "masque" or "wireguard" (empty defaults to legacy detection)
	PrivateKey    string    `json:"private_key"`
	PublicKey     string    `json:"public_key"`
	PeerPublicKey string    `json:"peer_public_key"`
	Endpoint      string    `json:"endpoint"`
	EndpointPort  uint16    `json:"endpoint_port"`
	SNI           string    `json:"sni,omitempty"` // MASQUE TLS SNI (default: consumer-masque.cloudflareclient.com)
	IPv4          string    `json:"ipv4"`
	IPv6          string    `json:"ipv6"`
	Reserved      []uint8   `json:"reserved,omitempty"` // WireGuard only
	Token         string    `json:"token"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	// GoolOuterID non-empty means this is a gool inner account.
	// The value is the ID of the corresponding outer (primary) account.
	GoolOuterID string `json:"gool_outer_id,omitempty"`
}

// EffectiveProtocol returns the normalized tunnel protocol for this account.
// Legacy accounts without an explicit Protocol field default to WireGuard unless
// PeerPublicKey is a PEM-encoded ECDSA public key.
func (a Account) EffectiveProtocol() string {
	switch strings.ToLower(strings.TrimSpace(a.Protocol)) {
	case ProtocolMASQUE:
		return ProtocolMASQUE
	case ProtocolWireGuard:
		return ProtocolWireGuard
	default:
		if strings.Contains(a.PeerPublicKey, "BEGIN PUBLIC KEY") {
			return ProtocolMASQUE
		}
		return ProtocolWireGuard
	}
}

type UpdateSettings struct {
	Enabled       bool   `json:"enabled"`
	Channel       string `json:"channel"`        // "stable" | "dev"
	CheckInterval int    `json:"check_interval"` // seconds; <=0 defaults to 3600
	Source        string `json:"source"`         // "github" (default) | "proxy"
	ProxyURL      string `json:"proxy_url"`      // optional FireRepoDownloader base URL; empty by default
	Repo          string `json:"repo"`           // owner/name
}

type Settings struct {
	// Proxy listen
	ProxyHost string `json:"proxy_host"`
	SocksPort uint16 `json:"socks_port"`
	HTTPPort  uint16 `json:"http_port"`

	// Proxy auth
	ProxyUser string `json:"proxy_user"`
	ProxyPass string `json:"proxy_pass"`

	// WebUI
	WebAddr string `json:"web_addr"`
	WebUser string `json:"web_user"`
	WebPass string `json:"web_pass"`

	// Logging
	LogLevel string `json:"log_level,omitempty"` // "debug", "info", "warn", "error"

	// Rotation
	RotationMode     string `json:"rotation_mode"`
	FixedAccountID   string `json:"fixed_account_id"`
	URLTestURL       string `json:"urltest_url"`
	URLTestInterval  int    `json:"urltest_interval"`
	URLTestTolerance uint16 `json:"urltest_tolerance"`
	RandomInterval   int    `json:"random_interval"`

	// Retain legacy controller settings across migrations and binary rollbacks.
	ClashAPIPort   uint16 `json:"clash_api_port"` // Zero keeps the controller disabled on rollback.
	ClashAPISecret string `json:"clash_api_secret,omitempty"`

	// Unified OTA Update settings
	Update UpdateSettings `json:"update"`
}

func DefaultUpdateSettings() UpdateSettings {
	return UpdateSettings{
		Enabled:       false,
		Channel:       "stable",
		CheckInterval: 3600,
		Source:        "github",
		ProxyURL:      "",
		Repo:          DefaultUpdateRepo,
	}
}

func DefaultSettings() Settings {
	return Settings{
		ProxyHost:        "127.0.0.1",
		SocksPort:        1080,
		HTTPPort:         8080,
		WebAddr:          ":9090",
		WebUser:          "admin",
		WebPass:          "",
		LogLevel:         "info",
		RotationMode:     "urltest",
		URLTestURL:       "https://www.gstatic.com/generate_204",
		URLTestInterval:  300,
		URLTestTolerance: 50,
		RandomInterval:   30,
		Update:           DefaultUpdateSettings(),
	}
}

// NormalizeLogLevel returns a normalized log level ("debug", "info", "warn", "error"), defaulting to "info".
func NormalizeLogLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "fatal", "panic":
		return "error"
	default:
		return "info"
	}
}

func NormalizeUpdateSettings(u UpdateSettings) UpdateSettings {
	defaults := DefaultUpdateSettings()
	u.Channel = strings.ToLower(strings.TrimSpace(u.Channel))
	if u.Channel != "stable" && u.Channel != "dev" {
		u.Channel = defaults.Channel
	}
	u.Source = strings.ToLower(strings.TrimSpace(u.Source))
	if u.Source != "github" && u.Source != "proxy" {
		u.Source = defaults.Source
	}
	if u.CheckInterval <= 0 {
		u.CheckInterval = defaults.CheckInterval
	}
	u.ProxyURL = strings.TrimRight(strings.TrimSpace(u.ProxyURL), "/")
	u.Repo = strings.Trim(strings.TrimSpace(u.Repo), "/")
	if u.Repo == "" {
		u.Repo = defaults.Repo
	}
	return u
}

func NormalizeSettings(s Settings) Settings {
	defaults := DefaultSettings()
	s.ProxyHost = strings.TrimSpace(s.ProxyHost)
	if s.ProxyHost == "" {
		s.ProxyHost = defaults.ProxyHost
	}
	s.WebAddr = strings.TrimSpace(s.WebAddr)
	if s.WebAddr == "" {
		s.WebAddr = defaults.WebAddr
	}
	s.LogLevel = NormalizeLogLevel(s.LogLevel)
	switch strings.ToLower(strings.TrimSpace(s.RotationMode)) {
	case "urltest", "random", "roundrobin", "fixed":
		s.RotationMode = strings.ToLower(strings.TrimSpace(s.RotationMode))
	default:
		s.RotationMode = defaults.RotationMode
	}
	s.FixedAccountID = strings.TrimSpace(s.FixedAccountID)
	s.URLTestURL = strings.TrimSpace(s.URLTestURL)
	if s.URLTestURL == "" {
		s.URLTestURL = defaults.URLTestURL
	}
	if s.URLTestInterval <= 0 {
		s.URLTestInterval = defaults.URLTestInterval
	}
	if s.RandomInterval <= 0 {
		s.RandomInterval = defaults.RandomInterval
	}
	s.Update = NormalizeUpdateSettings(s.Update)
	return s
}
