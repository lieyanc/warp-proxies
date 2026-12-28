package warp

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
)

const (
	apiBaseURL = "https://api.cloudflareclient.com"

	DefaultMASQUEEndpoint   = "162.159.198.1"
	DefaultMASQUEPort       = 443
	DefaultMASQUESNI        = "consumer-masque.cloudflareclient.com"
	DefaultMASQUEConnectURI = "https://cloudflareaccess.com"

	DefaultWGEndpoint = "engage.cloudflareclient.com"
	DefaultWGPort     = 2408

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
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
		},
	}
}

func (c *Client) doAPI(method, suffix string, token string, payload any) ([]byte, int, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, fmt.Errorf("marshal request: %w", err)
		}
	}

	var lastBody []byte
	var lastStatus int
	var lastErr error

	for _, prof := range apiProfiles {
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}

		url := fmt.Sprintf("%s/%s/%s", apiBaseURL, prof.version, strings.TrimPrefix(suffix, "/"))
		req, err := http.NewRequest(method, url, bodyReader)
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
			lastErr = err
			continue
		}
		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("read response: %w", readErr)
			continue
		}

		lastBody = respBody
		lastStatus = resp.StatusCode
		lastErr = nil

		// Retry next API version only if this endpoint version was retired.
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			continue
		}
		return respBody, resp.StatusCode, nil
	}

	if lastErr != nil {
		return nil, 0, lastErr
	}
	return lastBody, lastStatus, nil
}

// Register creates a new WARP account using the requested protocol (default: MASQUE).
func (c *Client) Register(name, protocol, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case store.ProtocolWireGuard:
		return c.RegisterWireGuard(name, endpoint, endpointPort)
	case "", store.ProtocolMASQUE:
		return c.RegisterMASQUE(name, endpoint, endpointPort, sni)
	default:
		return nil, fmt.Errorf("unsupported protocol %q (must be 'masque' or 'wireguard')", protocol)
	}
}

// RegisterMASQUE registers a new Cloudflare WARP device and enrolls an ECDSA P-256 key
// for MASQUE (HTTP/3 / HTTP/2 CONNECT-IP) tunneling.
func (c *Client) RegisterMASQUE(name, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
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

	respBody, status, err := c.doAPI(http.MethodPost, "reg", "", regReq)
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
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
	}
	enrolled, err := c.EnrollMASQUE(baseAccount, endpoint, endpointPort, sni)
	if err != nil {
		// Best-effort cleanup of half-registered device on enrollment error.
		_ = c.Delete(regResp.ID, regResp.Token)
		return nil, err
	}
	return enrolled, nil
}

// EnrollMASQUE generates a fresh ECDSA P-256 key pair and switches an existing WARP
// device (identified by acc.ID and acc.Token) to MASQUE mode.
func (c *Client) EnrollMASQUE(acc store.Account, endpoint string, endpointPort uint16, sni string) (*store.Account, error) {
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

	respBody, status, err := c.doAPI(http.MethodPatch, "reg/"+acc.ID, acc.Token, patchReq)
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

// RegisterWireGuard registers a legacy WireGuard WARP account.
func (c *Client) RegisterWireGuard(name string, endpoint string, endpointPort uint16) (*store.Account, error) {
	kp, err := GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate key pair: %w", err)
	}
	serial, err := generateRandomSerial()
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	reqBody := RegisterRequest{
		Key:       kp.PublicKey,
		InstallID: "",
		FCMToken:  "",
		Tos:       time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:     "PC",
		Serial:    serial,
		KeyType:   keyTypeWG,
		TunType:   tunTypeWG,
		Type:      "Android",
		Locale:    "en_US",
	}

	respBody, status, err := c.doAPI(http.MethodPost, "reg", "", reqBody)
	if err != nil {
		return nil, fmt.Errorf("register request: %w", err)
	}
	if status != http.StatusOK {
		return nil, formatAPIError("register failed", status, respBody)
	}

	var regResp RegisterResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}

	reserved, err := decodeClientID(regResp.Config.ClientID)
	if err != nil {
		return nil, fmt.Errorf("decode client_id: %w", err)
	}

	var peerPubKey string
	if len(regResp.Config.Peers) > 0 {
		peerPubKey = regResp.Config.Peers[0].PublicKey
	}

	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		endpoint = DefaultWGEndpoint
	}
	if endpointPort == 0 {
		endpointPort = DefaultWGPort
	}

	account := &store.Account{
		ID:            regResp.ID,
		Name:          name,
		Protocol:      store.ProtocolWireGuard,
		PrivateKey:    kp.PrivateKey,
		PublicKey:     kp.PublicKey,
		PeerPublicKey: peerPubKey,
		Endpoint:      endpoint,
		EndpointPort:  endpointPort,
		IPv4:          ensureCIDR(regResp.Config.Interface.Addresses.V4, "/32"),
		IPv6:          ensureCIDR(regResp.Config.Interface.Addresses.V6, "/128"),
		Reserved:      reserved,
		Token:         regResp.Token,
		Enabled:       true,
		CreatedAt:     time.Now().UTC(),
	}

	return account, nil
}

// RegisterGoolPair registers two WARP accounts as a gool (WARP-in-WARP) pair.
// The outer account acts as the underlying tunnel; the inner account routes through it.
// Caller is responsible for persisting both returned accounts.
func (c *Client) RegisterGoolPair(name, protocol, endpoint string, port uint16, sni string) (outer, inner *store.Account, err error) {
	outer, err = c.Register(name+"-outer", protocol, endpoint, port, sni)
	if err != nil {
		return nil, nil, fmt.Errorf("register outer: %w", err)
	}
	inner, err = c.Register(name, protocol, endpoint, port, sni)
	if err != nil {
		_ = c.Delete(outer.ID, outer.Token)
		return nil, nil, fmt.Errorf("register inner: %w", err)
	}
	inner.GoolOuterID = outer.ID
	return outer, inner, nil
}

func (c *Client) Delete(id, token string) error {
	respBody, status, err := c.doAPI(http.MethodDelete, "reg/"+id, token, nil)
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

func decodeClientID(clientID string) ([]uint8, error) {
	decoded, err := base64.StdEncoding.DecodeString(clientID)
	if err != nil {
		return nil, err
	}
	if len(decoded) < 3 {
		return nil, fmt.Errorf("client_id too short: %d bytes", len(decoded))
	}
	return []uint8{decoded[0], decoded[1], decoded[2]}, nil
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
