package warp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/lieyan/warp-proxies/internal/store"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func makeHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestECKeyPairAndSelfSignedCert(t *testing.T) {
	kp, err := GenerateECKeyPair()
	if err != nil {
		t.Fatalf("GenerateECKeyPair: %v", err)
	}

	priv, err := ParseECPrivateKey(kp.PrivateKeyBase64)
	if err != nil {
		t.Fatalf("ParseECPrivateKey: %v", err)
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: kp.PublicKeyDER,
	})
	pub, err := ParseECPublicKey(string(pubPEM))
	if err != nil {
		t.Fatalf("ParseECPublicKey(PEM): %v", err)
	}
	if !priv.PublicKey.Equal(pub) {
		t.Fatal("parsed public key does not match private key")
	}

	pubFromB64, err := ParseECPublicKey(kp.PublicKeyBase64)
	if err != nil {
		t.Fatalf("ParseECPublicKey(base64): %v", err)
	}
	if !priv.PublicKey.Equal(pubFromB64) {
		t.Fatal("base64 public key does not match private key")
	}

	certs, err := GenerateSelfSignedCert(priv)
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(certs))
	}
	parsedCert, err := x509.ParseCertificate(certs[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !priv.PublicKey.Equal(parsedCert.PublicKey) {
		t.Fatal("certificate public key mismatch")
	}
}

func TestExtractEndpointHost(t *testing.T) {
	cases := map[string]string{
		"162.159.198.1:0":             "162.159.198.1",
		"162.159.198.2:443":           "162.159.198.2",
		"[2606:4700:103::1]:0":        "2606:4700:103::1",
		"162.159.198.1":               "162.159.198.1",
		"engage.cloudflareclient.com": "engage.cloudflareclient.com",
		"":                            "",
	}
	for input, want := range cases {
		if got := extractEndpointHost(input); got != want {
			t.Errorf("extractEndpointHost(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRegisterAndEnrollMASQUEWithAPIFallback(t *testing.T) {
	peerKP, err := GenerateECKeyPair()
	if err != nil {
		t.Fatalf("GenerateECKeyPair: %v", err)
	}
	peerPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: peerKP.PublicKeyDER,
	}))

	var gotPatchBody DeviceUpdateRequest
	var hitV0a4471, hitV0a2158, hitPostReg bool

	c := &Client{
		httpClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg"):
					hitPostReg = true
					return makeHTTPResponse(http.StatusOK, `{
						"id": "dev-1",
						"token": "tok-123",
						"config": {
							"client_id": "xtJ4",
							"peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}],
							"interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}}
						}
					}`), nil

				case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v0a4471/reg/dev-1"):
					hitV0a4471 = true
					return makeHTTPResponse(http.StatusNotFound, `{"errors":[{"code":404,"message":"deprecated"}]}`), nil

				case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/v0a2158/reg/dev-1"):
					hitV0a2158 = true
					if r.Header.Get("Authorization") != "Bearer tok-123" {
						t.Errorf("unexpected auth header: %q", r.Header.Get("Authorization"))
					}
					if err := json.NewDecoder(r.Body).Decode(&gotPatchBody); err != nil {
						t.Errorf("decode patch body: %v", err)
					}
					return makeHTTPResponse(http.StatusOK, `{
						"id": "dev-1",
						"config": {
							"peers": [{
								"public_key": `+jsonString(peerPEM)+`,
								"endpoint": {
									"v4": "162.159.198.2:0",
									"v6": "[2606:4700:103::2]:0"
								}
							}],
							"interface": {
								"addresses": {
									"v4": "172.16.0.2",
									"v6": "2606:4700:110::2"
								}
							}
						}
					}`), nil
				default:
					return makeHTTPResponse(http.StatusBadRequest, `{"errors":[{"message":"unexpected"}]}`), nil
				}
			}),
		},
	}

	acc, err := c.Register(t.Context(), "warp-1", "", "", 0, "")
	if err != nil {
		t.Fatalf("Register(default MASQUE): %v", err)
	}
	if !hitPostReg || !hitV0a4471 || !hitV0a2158 {
		t.Fatalf("unexpected call trace: post=%v v0a4471=%v v0a2158=%v", hitPostReg, hitV0a4471, hitV0a2158)
	}
	if gotPatchBody.KeyType != keyTypeMASQUE || gotPatchBody.TunType != tunTypeMASQUE {
		t.Fatalf("unexpected patch request: %+v", gotPatchBody)
	}
	if acc.Protocol != store.ProtocolMASQUE {
		t.Errorf("protocol = %q, want masque", acc.Protocol)
	}
	if acc.Endpoint != "162.159.198.2" || acc.EndpointPort != DefaultMASQUEPort {
		t.Errorf("endpoint = %s:%d, want 162.159.198.2:443", acc.Endpoint, acc.EndpointPort)
	}
	if acc.SNI != DefaultMASQUESNI {
		t.Errorf("sni = %q, want %q", acc.SNI, DefaultMASQUESNI)
	}
	if acc.IPv4 != "172.16.0.2/32" || acc.IPv6 != "2606:4700:110::2/128" {
		t.Errorf("addresses = %s, %s", acc.IPv4, acc.IPv6)
	}
	if len(acc.Reserved) != 0 {
		t.Errorf("expected reserved cleared, got %v", acc.Reserved)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestWARPRequestLimitsAndRetries(t *testing.T) {
	for name, fn := range map[string]roundTripFunc{
		"transport error": func(*http.Request) (*http.Response, error) {
			return nil, io.ErrUnexpectedEOF
		},
		"oversized response": func(*http.Request) (*http.Response, error) {
			return makeHTTPResponse(http.StatusOK, strings.Repeat("x", maxAPIResponseBytes+1)), nil
		},
		"request canceled": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls int
			c := &Client{httpClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if name == "request canceled" {
					cancel()
				}
				return fn(req)
			})}}
			_, _, err := c.doAPI(ctx, http.MethodPost, "reg", "", nil)
			if err == nil || calls != 1 {
				t.Fatalf("calls = %d, err = %v", calls, err)
			}
		})
	}
}
