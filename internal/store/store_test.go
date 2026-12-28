package store

import (
	"testing"
)

func TestEffectiveProtocolAndLogLevel(t *testing.T) {
	legacyWG := Account{
		ID:            "a1",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
	}
	if got := legacyWG.EffectiveProtocol(); got != ProtocolWireGuard {
		t.Errorf("legacy WG protocol = %q, want wireguard", got)
	}

	legacyMASQUE := Account{
		ID:            "a2",
		PeerPublicKey: "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcD\n-----END PUBLIC KEY-----",
	}
	if got := legacyMASQUE.EffectiveProtocol(); got != ProtocolMASQUE {
		t.Errorf("legacy MASQUE protocol = %q, want masque", got)
	}

	explicitMASQUE := Account{ID: "a3", Protocol: ProtocolMASQUE}
	if got := explicitMASQUE.EffectiveProtocol(); got != ProtocolMASQUE {
		t.Errorf("explicit MASQUE protocol = %q, want masque", got)
	}

	if got := NormalizeLogLevel("DEBUG"); got != "debug" {
		t.Errorf("NormalizeLogLevel(DEBUG) = %q, want debug", got)
	}
	if got := NormalizeLogLevel("invalid"); got != "info" {
		t.Errorf("NormalizeLogLevel(invalid) = %q, want info", got)
	}
}
