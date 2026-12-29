package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignVerifyAndBindings(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	digest := strings.Repeat("a", 64)
	commit := strings.Repeat("1", 40)
	manifestObj := map[string]any{
		"version":       "dev-0010-20261229-1111111",
		"commit":        commit,
		"build_time":    "2026-12-29T00:00:00Z",
		"tag":           "dev",
		"assets":        map[string]string{"warp-proxies-linux-amd64": digest},
		"release_notes": "## Development build\n",
	}
	manifestBytes, _ := json.Marshal(manifestObj)
	checksumBytes := []byte(digest + "  warp-proxies-linux-amd64\n")

	manifestPath := filepath.Join(dir, "version.json")
	checksumPath := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checksumPath, checksumBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Unsigned verification allowed when allowUnsigned=true.
	if err := verifyFile(nil, manifestPath, true); err != nil {
		t.Fatalf("unsigned verification failed: %v", err)
	}
	if err := verifyFile(pub, manifestPath, false); err == nil {
		t.Fatal("expected missing signature error when allowUnsigned=false")
	}

	// Sign and verify.
	signFile(priv, manifestPath)
	signFile(priv, checksumPath)
	if err := verifyFile(pub, manifestPath, false); err != nil {
		t.Fatalf("signed verification failed: %v", err)
	}
	// Present signature with missing public key must fail even with allowUnsigned=true.
	if err := verifyFile(nil, manifestPath, true); err == nil {
		t.Fatal("expected failure when .sig exists without public key")
	}
	// Corrupt signature must fail even with allowUnsigned=true.
	badSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := os.WriteFile(manifestPath+".sig", []byte(badSig+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFile(pub, manifestPath, true); err == nil {
		t.Fatal("expected failure on invalid signature")
	}

	if err := validateReleaseBinding(manifestBytes, "dev", commit); err != nil {
		t.Fatalf("validateReleaseBinding failed: %v", err)
	}
	if err := validateAssetBinding("warp-proxies-linux-amd64", manifestBytes, checksumBytes); err != nil {
		t.Fatalf("validateAssetBinding failed: %v", err)
	}
	if err := validateAssetBinding("warp-proxies-linux-arm64", manifestBytes, checksumBytes); err == nil {
		t.Fatal("expected missing asset error")
	}
}
