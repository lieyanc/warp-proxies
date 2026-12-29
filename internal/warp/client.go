package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
)

const (
	apiBaseURL          = "https://api.cloudflareclient.com"
	maxAPIResponseBytes = 1 << 20

	DefaultMASQUEEndpoint   = "162.159.198.1"
	DefaultMASQUEPort       = 443
	DefaultMASQUESNI        = "consumer-masque.cloudflareclient.com"
	DefaultMASQUEConnectURI = "https://cloudflareaccess.com"

	keyTypeWG     = "curve25519"
	tunTypeWG     = "wireguard"
	keyTypeMASQUE = "secp256r1"
	tunTypeMASQUE = "masque"
)

type apiProfile struct {
	version       string
	userAgent     string
	clientVersion string
}

// apiProfiles lists Cloudflare WARP API client profiles in preference order.
// If Cloudflare deprecates an endpoint path (404/410), the client falls back to the next profile.
var apiProfiles = []apiProfile{
	{version: "v0a4471", userAgent: "WARP for Android", clientVersion: "a-6.35-4471"},
	{version: "v0a2158", userAgent: "okhttp/3.12.1", clientVersion: "a-6.11-2158"},
	{version: "v0a1922", userAgent: "okhttp/3.12.1", clientVersion: "a-6.3-1922"},
}

type Client struct {
	httpClient *http.Client
}

func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				IdleConnTimeout:       60 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		},
	}
}

func (c *Client) CloseIdleConnections() {
	c.httpClient.CloseIdleConnections()
}

func (c *Client) doAPI(ctx context.Context, method, suffix string, token string, payload any) ([]byte, int, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, fmt.Errorf("marshal request: %w", err)
		}
	}

	for i, prof := range apiProfiles {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}

		url := fmt.Sprintf("%s/%s/%s", apiBaseURL, prof.version, strings.TrimPrefix(suffix, "/"))
		req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
		if err != nil {
			return nil, 0, err
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		}
		req.Header.Set("User-Agent", prof.userAgent)
		req.Header.Set("CF-Client-Version", prof.clientVersion)
		req.Header.Set("Connection", "Keep-Alive")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			// The server may have committed a POST or PATCH even if the reply
			// was lost. Only fall back on an explicit retired API version.
			return nil, 0, err
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, 0, fmt.Errorf("read response: %w", readErr)
		}
		if len(respBody) > maxAPIResponseBytes {
			return nil, 0, fmt.Errorf("WARP API response exceeds %d bytes", maxAPIResponseBytes)
		}
		if i+1 < len(apiProfiles) && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone) {
			continue
		}
		return respBody, resp.StatusCode, nil
	}
	return nil, 0, fmt.Errorf("no WARP API profiles configured")
}

// Register creates a new MASQUE WARP account.
func (c *Client) Register(ctx context.Context, name, protocol, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "", store.ProtocolMASQUE:
		return c.RegisterMASQUE(ctx, name, endpoint, endpointPort, sni)
	default:
		return nil, fmt.Errorf("unsupported protocol %q (only 'masque' is supported)", protocol)
	}
}

// RegisterMASQUE registers a new Cloudflare WARP device and enrolls an ECDSA P-256 key
// for MASQUE (HTTP/3 / HTTP/2 CONNECT-IP) tunneling.
func (c *Client) RegisterMASQUE(ctx context.Context, name, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
	// Step 1: initial device registration (mimics official Android WARP client).
	dummyWG, err := GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate initial key: %w", err)
	}
	serial, err := generateRandomSerial()
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	regReq := RegisterRequest{
		Key:       dummyWG.PublicKey,
		InstallID: "",
		FCMToken:  "",
		Tos:       time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		Model:     "PC",
		Serial:    serial,
		OSVersion: "",
		KeyType:   keyTypeWG,
		TunType:   tunTypeWG,
		Locale:    "en_US",
	}

	respBody, status, err := c.doAPI(ctx, http.MethodPost, "reg", "", regReq)
	if err != nil {
		return nil, fmt.Errorf("register request: %w", err)
	}
	if status != http.StatusOK {
		return nil, formatAPIError("register failed", status, respBody)
	}

	var regResp RegisterResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, fmt.Errorf("decode register response: %w", err)
	}
	if regResp.ID == "" || regResp.Token == "" {
		return nil, fmt.Errorf("register response missing id or token")
	}

	// Step 2: generate P-256 ECDSA key pair and enroll device into MASQUE mode.
	baseAccount := store.Account{
		ID:        regResp.ID,
		Name:      name,
		Token:     regResp.Token,
		IPv4:      ensureCIDR(regResp.Config.Interface.Addresses.V4, "/32"),
		IPv6:      ensureCIDR(regResp.Config.Interface.Addresses.V6, "/128"),
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	enrolled, err := c.EnrollMASQUE(ctx, baseAccount, endpoint, endpointPort, sni)
	if err != nil {
		// Best-effort cleanup of half-registered device on enrollment error.
		c.discardRegistration(ctx, regResp.ID, regResp.Token)
		return nil, err
	}
	return enrolled, nil
}

// EnrollMASQUE generates a fresh ECDSA P-256 key pair and switches an existing WARP
// device (identified by acc.ID and acc.Token) to MASQUE mode.
func (c *Client) EnrollMASQUE(ctx context.Context, acc store.Account, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
	if acc.ID == "" || acc.Token == "" {
		return nil, fmt.Errorf("account missing id or token required for MASQUE enrollment")
	}

	ecKP, err := GenerateECKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate MASQUE key pair: %w", err)
	}

	patchReq := DeviceUpdateRequest{
		Key:     ecKP.PublicKeyBase64,
		KeyType: keyTypeMASQUE,
		TunType: tunTypeMASQUE,
		Name:    acc.Name,
	}

	respBody, status, err := c.doAPI(ctx, http.MethodPatch, "reg/"+acc.ID, acc.Token, patchReq)
	if err != nil {
		return nil, fmt.Errorf("enroll MASQUE key request: %w", err)
	}
	if status != http.StatusOK {
		return nil, formatAPIError("enroll MASQUE key failed", status, respBody)
	}

	var updated RegisterResponse
	if err := json.Unmarshal(respBody, &updated); err != nil {
		return nil, fmt.Errorf("decode enroll response: %w", err)
	}

	var peerPubKey string
	var cfEndpointV4 string
	if len(updated.Config.Peers) > 0 {
		peerPubKey = updated.Config.Peers[0].PublicKey
		cfEndpointV4 = extractEndpointHost(updated.Config.Peers[0].Endpoint.V4)
	}
	if peerPubKey == "" {
		return nil, fmt.Errorf("enroll response missing MASQUE peer public key")
	}
	if _, err := ParseECPublicKey(peerPubKey); err != nil {
		return nil, fmt.Errorf("invalid MASQUE peer public key in response: %w", err)
	}

	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		if cfEndpointV4 != "" {
			endpoint = cfEndpointV4
		} else {
			endpoint = DefaultMASQUEEndpoint
		}
	}
	if endpointPort == 0 {
		endpointPort = DefaultMASQUEPort
	}
	sni = strings.TrimSpace(sni)
	if sni == "" {
		sni = DefaultMASQUESNI
	}

	ipv4 := ensureCIDR(updated.Config.Interface.Addresses.V4, "/32")
	ipv6 := ensureCIDR(updated.Config.Interface.Addresses.V6, "/128")
	if ipv4 == "" {
		ipv4 = acc.IPv4
	}
	if ipv6 == "" {
		ipv6 = acc.IPv6
	}
	if addr, err := netip.ParsePrefix(ipv4); err != nil || !addr.Addr().Is4() {
		return nil, fmt.Errorf("enroll response missing a valid IPv4 address")
	}

	result := acc
	result.Protocol = store.ProtocolMASQUE
	result.PrivateKey = ecKP.PrivateKeyBase64
	result.PublicKey = ecKP.PublicKeyBase64
	result.PeerPublicKey = peerPubKey
	result.Endpoint = endpoint
	result.EndpointPort = endpointPort
	result.SNI = sni
	result.IPv4 = ipv4
	result.IPv6 = ipv6
	result.Reserved = nil
	if result.CreatedAt.IsZero() {
		result.CreatedAt = time.Now().UTC()
	}

	return &result, nil
}

// Give cleanup its own short deadline if the caller canceled mid-registration.
func (c *Client) discardRegistration(ctx context.Context, id, token string) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = c.Delete(cleanup, id, token)
}

func (c *Client) Delete(ctx context.Context, id, token string) error {
	respBody, status, err := c.doAPI(ctx, http.MethodDelete, "reg/"+id, token, nil)
	if err != nil {
		return fmt.Errorf("delete request: %w", err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return formatAPIError("delete failed", status, respBody)
	}
	return nil
}

func formatAPIError(prefix string, status int, body []byte) error {
	var apiErr APIError
	if err := json.Unmarshal(body, &apiErr); err == nil && apiErr.String() != "" {
		return fmt.Errorf("%s (status %d): %s", prefix, status, apiErr.String())
	}
	return fmt.Errorf("%s (status %d): %s", prefix, status, strings.TrimSpace(string(body)))
}

func extractEndpointHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	return strings.Trim(raw, "[]")
}

// ensureCIDR appends the default suffix if addr has no '/' prefix length.
func ensureCIDR(addr, defaultSuffix string) string {
	if addr == "" {
		return ""
	}
	if !strings.Contains(addr, "/") {
		return addr + defaultSuffix
	}
	return addr
}
