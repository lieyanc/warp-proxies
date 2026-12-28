package engine

import (
	"context"
	"encoding/pem"
	"net/netip"
	"testing"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func makeTestMASQUEAccount(t *testing.T, id, name string) store.Account {
	t.Helper()
	clientKP, err := warp.GenerateECKeyPair()
	if err != nil {
		t.Fatalf("GenerateECKeyPair client: %v", err)
	}
	peerKP, err := warp.GenerateECKeyPair()
	if err != nil {
		t.Fatalf("GenerateECKeyPair peer: %v", err)
	}
	peerPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: peerKP.PublicKeyDER,
	}))
	return store.Account{
		ID:            id,
		Name:          name,
		Protocol:      store.ProtocolMASQUE,
		PrivateKey:    clientKP.PrivateKeyBase64,
		PublicKey:     clientKP.PublicKeyBase64,
		PeerPublicKey: peerPEM,
		Endpoint:      "162.159.198.1",
		EndpointPort:  443,
		SNI:           warp.DefaultMASQUESNI,
		IPv4:          "172.16.0.2/32",
		IPv6:          "2606:4700:110::2/128",
		Enabled:       true,
	}
}

func makeTestWGAccount(t *testing.T, id, name string) store.Account {
	t.Helper()
	kp, err := warp.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return store.Account{
		ID:            id,
		Name:          name,
		Protocol:      store.ProtocolWireGuard,
		PrivateKey:    kp.PrivateKey,
		PublicKey:     kp.PublicKey,
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
		Endpoint:      "162.159.192.1",
		EndpointPort:  2408,
		IPv4:          "172.16.0.2/32",
		IPv6:          "2606:4700:110::3/128",
		Reserved:      []uint8{1, 2, 3},
		Enabled:       true,
	}
}

func TestBuildOptionsMixedMASQUEAndWireGuard(t *testing.T) {
	m1 := makeTestMASQUEAccount(t, "id-m1", "warp-1")
	w1 := makeTestWGAccount(t, "id-w1", "warp-2")
	outer := makeTestMASQUEAccount(t, "id-outer", "jp1-outer")
	inner := makeTestMASQUEAccount(t, "id-inner", "jp1")
	inner.GoolOuterID = outer.ID

	accounts := []store.Account{m1, w1, outer, inner}

	if got := OutboundTagForAccount(accounts, m1.ID); got != "masque-warp-1" {
		t.Fatalf("tag m1 = %q, want masque-warp-1", got)
	}
	if got := OutboundTagForAccount(accounts, w1.ID); got != "wg-warp-2" {
		t.Fatalf("tag w1 = %q, want wg-warp-2", got)
	}
	if got := OutboundTagForAccount(accounts, outer.ID); got != "masque-jp1-outer-outer" {
		t.Fatalf("tag outer = %q, want masque-jp1-outer-outer", got)
	}
	if got := OutboundTagForAccount(accounts, inner.ID); got != "masque-jp1" {
		t.Fatalf("tag inner = %q, want masque-jp1", got)
	}

	selTags := SelectorTagsForAccounts(accounts)
	if len(selTags) != 3 {
		t.Fatalf("expected 3 selector tags (excluding outer), got %v", selTags)
	}

	settings := store.DefaultSettings()
	settings.LogLevel = "debug"
	settings.RotationMode = "fixed"
	settings.FixedAccountID = m1.ID
	settings.ClashAPIPort = 0

	opts, err := BuildOptions(accounts, settings)
	if err != nil {
		t.Fatalf("BuildOptions: %v", err)
	}
	if opts.Log.Level != "debug" {
		t.Errorf("log level = %q, want debug", opts.Log.Level)
	}
	if len(opts.Endpoints) != 1 {
		t.Errorf("expected 1 wireguard endpoint, got %d", len(opts.Endpoints))
	}
	// 3 MASQUE outbounds (m1, outer, inner) + 1 Selector ("proxy")
	if len(opts.Outbounds) != 4 {
		t.Errorf("expected 4 outbounds, got %d", len(opts.Outbounds))
	}
}

func TestSingBoxStartAndCloseWithMASQUEAndWireGuard(t *testing.T) {
	m1 := makeTestMASQUEAccount(t, "id-m1", "warp-1")
	w1 := makeTestWGAccount(t, "id-w1", "warp-2")

	for _, mode := range []string{"fixed", "roundrobin", "urltest"} {
		t.Run(mode, func(t *testing.T) {
			settings := store.DefaultSettings()
			settings.ProxyHost = "127.0.0.1"
			settings.SocksPort = 0
			settings.HTTPPort = 0
			settings.ClashAPIPort = 0
			settings.RotationMode = mode
			settings.FixedAccountID = m1.ID

			opts, err := BuildOptions([]store.Account{m1, w1}, settings)
			if err != nil {
				t.Fatalf("BuildOptions(%s): %v", mode, err)
			}
			// Disable auto_detect_interface in unit test sandbox environments.
			opts.Route.AutoDetectInterface = false
			// Avoid binding ports in unit test (keep inbounds empty).
			opts.Inbounds = nil

			inst, err := box.New(box.Options{
				Context: buildEngineContext(),
				Options: *opts,
			})
			if err != nil {
				t.Fatalf("box.New(%s): %v", mode, err)
			}
			if err := inst.Start(); err != nil {
				t.Fatalf("box.Start(%s): %v", mode, err)
			}

			if _, ok := inst.Outbound().Outbound("masque-warp-1"); !ok {
				t.Fatalf("missing masque-warp-1 outbound")
			}
			if _, ok := inst.Outbound().Outbound("wg-warp-2"); !ok {
				t.Fatalf("missing wg-warp-2 endpoint via Outbound()")
			}
			if cur := GetCurrentOutbound(inst.Outbound()); cur == "" {
				t.Fatalf("GetCurrentOutbound returned empty string")
			}

			if err := inst.Close(); err != nil {
				t.Fatalf("box.Close(%s): %v", mode, err)
			}
		})
	}
}

func TestMASQUEStackPacketEmission(t *testing.T) {
	addrs := []netip.Prefix{
		netip.MustParsePrefix("172.16.0.2/32"),
		netip.MustParsePrefix("2606:4700:110::2/128"),
	}
	st, err := newMASQUEStack(addrs, 1280)
	if err != nil {
		t.Fatalf("newMASQUEStack: %v", err)
	}
	defer st.Close()

	conn, err := st.DialContext(context.Background(), "udp", M.ParseSocksaddr("1.1.1.1:53"))
	if err != nil {
		t.Fatalf("DialContext udp: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello-dns")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("udp Write: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	buf := make([]byte, 2048)
	n, err := st.ReadPacket(ctx, buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if n < 28+len(payload) {
		t.Fatalf("packet too short: got %d bytes", n)
	}
	if buf[0]>>4 != 4 {
		t.Fatalf("expected IPv4 packet, got version %d", buf[0]>>4)
	}
}

// Keep option import referenced if needed across build tags.
var _ = option.Options{}
