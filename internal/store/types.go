package store

import (
	"strings"
	"time"
)

const (
	ProtocolMASQUE    = "masque"
	ProtocolWireGuard = "wireguard"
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
	FixedAccountID   string `json:"fixed_account_id,omitempty"`
	URLTestURL       string `json:"urltest_url"`
	URLTestInterval  int    `json:"urltest_interval"`
	URLTestTolerance uint16 `json:"urltest_tolerance"`
	RandomInterval   int    `json:"random_interval"`

	// Clash API
	ClashAPIPort   uint16 `json:"clash_api_port"`
	ClashAPISecret string `json:"clash_api_secret"`

	// Update
	UpdateChannel string `json:"update_channel"` // "dev" or "stable"
}

func DefaultSettings() Settings {
	return Settings{
		ProxyHost:        "127.0.0.1",
		SocksPort:        1080,
		HTTPPort:         8080,
		WebAddr:          ":9090",
		WebUser:          "admin",
		WebPass:          "admin",
		LogLevel:         "info",
		RotationMode:     "urltest",
		URLTestURL:       "https://www.gstatic.com/generate_204",
		URLTestInterval:  300,
		URLTestTolerance: 50,
		RandomInterval:   30,
		ClashAPIPort:     9097,
		ClashAPISecret:   "",
		UpdateChannel:    "dev",
	}
}

// NormalizeLogLevel returns a valid sing-box log level, defaulting to "info".
func NormalizeLogLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "trace", "debug", "info", "warn", "error", "fatal", "panic":
		return strings.ToLower(strings.TrimSpace(level))
	default:
		return "info"
	}
}
