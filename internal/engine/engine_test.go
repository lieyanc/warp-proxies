package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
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

func makeTestLegacyWGAccount(t *testing.T, id, name string) store.Account {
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

// pipeListener is a hermetic in-memory net.Listener backed by net.Pipe()
// so unit tests run reliably even in sandboxes that disallow loopback connect().
type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addr string) *pipeListener {
	return &pipeListener{
		addr:   pipeAddr(addr),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) DialContext(ctx context.Context) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

// mockOutbound implements Outbound using an in-memory pipeListener backend.
type mockOutbound struct {
	id      string
	tag     string
	delay   time.Duration
	backend *pipeListener
	dials   atomic.Int64
	tr      *http.Transport
}

func newMockOutbound(id, tag string, delay time.Duration, backend *pipeListener) *mockOutbound {
	m := &mockOutbound{id: id, tag: tag, delay: delay, backend: backend}
	m.tr = &http.Transport{DialContext: m.DialContext}
	return m
}

func (m *mockOutbound) Tag() string                    { return m.tag }
func (m *mockOutbound) AccountID() string              { return m.id }
func (m *mockOutbound) HTTPTransport() *http.Transport { return m.tr }

func (m *mockOutbound) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	m.dials.Add(1)
	if m.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(m.delay):
		}
	}
	if m.backend == nil {
		return nil, fmt.Errorf("mock backend not configured")
	}
	return m.backend.DialContext(ctx)
}

func (m *mockOutbound) ListenPacket(_ context.Context, _ netip.AddrPort) (net.PacketConn, error) {
	return nil, fmt.Errorf("mock ListenPacket not implemented")
}

func (m *mockOutbound) ResolveHost(_ context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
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

	conn, err := st.DialContext(context.Background(), "udp", netip.MustParseAddrPort("1.1.1.1:53"))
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

func TestEngineLifecycleGoolAndLegacySkip(t *testing.T) {
	m1 := makeTestMASQUEAccount(t, "id-m1", "warp-1")
	w1 := makeTestLegacyWGAccount(t, "id-w1", "legacy-wg")
	outer := makeTestMASQUEAccount(t, "id-outer", "jp1-outer")
	inner := makeTestMASQUEAccount(t, "id-inner", "jp1")
	inner.GoolOuterID = outer.ID

	accounts := []store.Account{m1, w1, outer, inner}

	for _, mode := range []string{"fixed", "roundrobin", "random", "urltest"} {
		t.Run(mode, func(t *testing.T) {
			lv := new(slog.LevelVar)
			eng := New(func() ([]store.Account, store.Settings) {
				s := store.DefaultSettings()
				s.ProxyHost = "127.0.0.1"
				s.SocksPort = 0 // disable listening ports in lifecycle test
				s.HTTPPort = 0
				s.RotationMode = mode
				s.FixedAccountID = inner.ID
				s.LogLevel = "debug"
				return accounts, s
			}, lv)

			if err := eng.Start(); err != nil {
				t.Fatalf("engine.Start(%s): %v", mode, err)
			}
			defer eng.Stop()

			if !eng.IsRunning() {
				t.Fatalf("expected engine running in mode %s", mode)
			}
			if lv.Level() != slog.LevelDebug {
				t.Errorf("log level = %v, want debug", lv.Level())
			}

			if _, ok := eng.OutboundByAccountID(m1.ID); !ok {
				t.Fatalf("missing MASQUE account %s", m1.ID)
			}
			if _, ok := eng.OutboundByAccountID(inner.ID); !ok {
				t.Fatalf("missing Gool inner account %s", inner.ID)
			}
			if _, ok := eng.OutboundByAccountID(outer.ID); !ok {
				t.Fatalf("missing Gool outer account %s", outer.ID)
			}
			if _, ok := eng.OutboundByAccountID(w1.ID); ok {
				t.Fatalf("legacy WireGuard account %s should have been skipped", w1.ID)
			}

			if mode == "fixed" && eng.CurrentOutbound() != "masque-jp1" {
				t.Fatalf("fixed CurrentOutbound = %q, want masque-jp1", eng.CurrentOutbound())
			}
			if cur := eng.CurrentOutbound(); cur == "" {
				t.Fatalf("CurrentOutbound empty")
			}

			if err := eng.Stop(); err != nil {
				t.Fatalf("engine.Stop(%s): %v", mode, err)
			}
			if eng.IsRunning() {
				t.Fatalf("expected engine stopped")
			}
		})
	}
}

func TestEngineIdleWhenOnlyLegacyAccounts(t *testing.T) {
	w1 := makeTestLegacyWGAccount(t, "id-w1", "legacy-wg")
	eng := New(func() ([]store.Account, store.Settings) {
		s := store.DefaultSettings()
		s.SocksPort = 0
		s.HTTPPort = 0
		return []store.Account{w1}, s
	}, nil)

	if err := eng.Start(); err != nil {
		t.Fatalf("Start with only legacy WG accounts should stay idle without error, got: %v", err)
	}
	if eng.IsRunning() {
		t.Fatalf("expected engine idle when no MASQUE accounts are enabled")
	}
}

func TestIncompleteGoolNeverBecomesDirectOutbound(t *testing.T) {
	outer := makeTestMASQUEAccount(t, "outer", "outer")
	inner := makeTestMASQUEAccount(t, "inner", "inner")
	inner.GoolOuterID = outer.ID
	disabledOuter, disabledInner := outer, inner
	disabledOuter.Enabled, disabledInner.Enabled = false, false
	for name, accounts := range map[string][]store.Account{
		"missing outer":  {inner},
		"legacy outer":   {makeTestLegacyWGAccount(t, outer.ID, outer.Name), inner},
		"disabled outer": {disabledOuter, inner},
		"disabled inner": {outer, disabledInner},
	} {
		t.Run(name, func(t *testing.T) {
			tunnels, selectable, err := buildAndStartTunnels(accounts)
			defer closeTunnelsReverse(tunnels)
			if err != ErrNoAccounts || len(tunnels) != 0 || len(selectable) != 0 {
				t.Fatalf("got %d tunnels, %d selectable, err=%v", len(tunnels), len(selectable), err)
			}
		})
	}
}

func TestBalancerModes(t *testing.T) {
	t.Run("fixed", func(t *testing.T) {
		m1 := newMockOutbound("a1", "masque-1", 0, nil)
		m2 := newMockOutbound("a2", "masque-2", 0, nil)
		bal, err := NewBalancer([]Outbound{m1, m2}, nil, BalancerConfig{
			Mode:           "fixed",
			FixedAccountID: "a2",
		})
		if err != nil {
			t.Fatalf("NewBalancer: %v", err)
		}
		defer bal.Close()
		for range 3 {
			got, err := bal.Pick()
			if err != nil || got.Tag() != "masque-2" {
				t.Fatalf("Pick() = (%v, %v), want masque-2", got, err)
			}
		}
	})

	t.Run("roundrobin", func(t *testing.T) {
		m1 := newMockOutbound("a1", "masque-1", 0, nil)
		m2 := newMockOutbound("a2", "masque-2", 0, nil)
		bal, err := NewBalancer([]Outbound{m1, m2}, nil, BalancerConfig{
			Mode: "roundrobin",
		})
		if err != nil {
			t.Fatalf("NewBalancer: %v", err)
		}
		defer bal.Close()
		want := []string{"masque-1", "masque-2", "masque-1", "masque-2"}
		for i, w := range want {
			got, err := bal.Pick()
			if err != nil || got.Tag() != w {
				t.Fatalf("step %d: Pick() = (%v, %v), want %s", i, got, err, w)
			}
		}
	})

	t.Run("urltest", func(t *testing.T) {
		backendLn := newPipeListener("probe-backend:80")
		probeSrv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}),
		}
		go probeSrv.Serve(backendLn)
		defer probeSrv.Close()

		slow := newMockOutbound("a1", "masque-slow", 120*time.Millisecond, backendLn)
		fast := newMockOutbound("a2", "masque-fast", 5*time.Millisecond, backendLn)

		bal, err := NewBalancer([]Outbound{slow, fast}, nil, BalancerConfig{
			Mode:             "urltest",
			URLTestURL:       "http://probe.internal/generate_204",
			URLTestInterval:  10 * time.Second,
			URLTestTolerance: 20 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewBalancer: %v", err)
		}
		bal.Start()
		defer bal.Close()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if bal.CurrentTag() == "masque-fast" {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("urltest did not select faster outbound; current = %q", bal.CurrentTag())
	})
}

func TestProxySOCKS5AndHTTPMixed(t *testing.T) {
	backendLn := newPipeListener("backend.internal:80")
	backendSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "hello-from-backend:"+r.URL.Path)
		}),
	}
	go backendSrv.Serve(backendLn)
	defer backendSrv.Close()

	mockOut := newMockOutbound("m1", "masque-test", 0, backendLn)
	bal, err := NewBalancer([]Outbound{mockOut}, nil, BalancerConfig{Mode: "fixed"})
	if err != nil {
		t.Fatalf("NewBalancer: %v", err)
	}
	defer bal.Close()

	socksLn := newPipeListener("socks-test:1080")
	socksSrv := newProxyServer("socks-test", socksLn, proxyProtocolSOCKS5, "alice", "secret", bal)
	defer socksSrv.Close()

	mixedLn := newPipeListener("mixed-test:8080")
	mixedSrv := newProxyServer("mixed-test", mixedLn, proxyProtocolMixed, "alice", "secret", bal)
	defer mixedSrv.Close()

	t.Run("HTTP_Forward_AuthAndSuccess", func(t *testing.T) {
		// Unauthenticated request must return 407.
		proxyURLNoAuth, _ := url.Parse("http://mixed.local:8080")
		clientNoAuth := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURLNoAuth),
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return mixedLn.DialContext(ctx)
				},
			},
		}
		resp, err := clientNoAuth.Get("http://backend.internal/unauth")
		if err != nil {
			t.Fatalf("GET without auth: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}

		// Authenticated HTTP request must succeed.
		proxyURL, _ := url.Parse("http://alice:secret@mixed.local:8080")
		client := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return mixedLn.DialContext(ctx)
				},
			},
		}
		resp, err = client.Get("http://backend.internal/ok")
		if err != nil {
			t.Fatalf("GET with auth: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "hello-from-backend:/ok" {
			t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
		}
	})

	t.Run("HTTP_CONNECT_Tunnel", func(t *testing.T) {
		conn, err := mixedLn.DialContext(context.Background())
		if err != nil {
			t.Fatalf("dial mixed: %v", err)
		}
		defer conn.Close()

		authHdr := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
		req := fmt.Sprintf("CONNECT backend.internal:80 HTTP/1.1\r\nHost: backend.internal:80\r\nProxy-Authorization: Basic %s\r\n\r\n", authHdr)
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			t.Fatalf("CONNECT status = %q, err = %v", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}

		if _, err := io.WriteString(conn, "GET /tunnel HTTP/1.1\r\nHost: backend.internal\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("write tunneled GET: %v", err)
		}
		rawResp, err := io.ReadAll(br)
		if err != nil {
			t.Fatalf("read tunneled response: %v", err)
		}
		if !strings.Contains(string(rawResp), "hello-from-backend:/tunnel") {
			t.Fatalf("unexpected tunneled body: %q", string(rawResp))
		}
	})

	t.Run("SOCKS5_CONNECT_DirectAndMixed", func(t *testing.T) {
		for name, ln := range map[string]*pipeListener{"socks": socksLn, "mixed": mixedLn} {
			conn, err := dialSOCKS5Pipe(ln, "alice", "secret", "backend.internal:80")
			if err != nil {
				t.Fatalf("dialSOCKS5(%s): %v", name, err)
			}
			_, _ = io.WriteString(conn, "GET /socks HTTP/1.1\r\nHost: backend.internal\r\nConnection: close\r\n\r\n")
			data, _ := io.ReadAll(conn)
			conn.Close()
			if !strings.Contains(string(data), "hello-from-backend:/socks") {
				t.Fatalf("SOCKS5(%s) unexpected body: %q", name, string(data))
			}
		}
	})

	t.Run("SOCKS5_AuthRejected", func(t *testing.T) {
		if _, err := dialSOCKS5Pipe(socksLn, "alice", "wrong", "backend.internal:80"); err == nil {
			t.Fatalf("expected SOCKS5 auth failure with wrong password")
		}
	})
}

func TestSOCKS5UDPEncodeDecode(t *testing.T) {
	v4Target := netip.MustParseAddrPort("1.1.1.1:53")
	pkt := encodeSOCKS5UDP(v4Target, []byte("dns-query"))
	host, port, payload, err := decodeSOCKS5UDP(pkt)
	if err != nil {
		t.Fatalf("decode IPv4: %v", err)
	}
	if host != "1.1.1.1" || port != 53 || string(payload) != "dns-query" {
		t.Fatalf("got (%q, %d, %q)", host, port, string(payload))
	}

	v6Target := netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
	pkt6 := encodeSOCKS5UDP(v6Target, []byte("quic-data"))
	host6, port6, payload6, err := decodeSOCKS5UDP(pkt6)
	if err != nil {
		t.Fatalf("decode IPv6: %v", err)
	}
	if host6 != "2606:4700:4700::1111" || port6 != 443 || string(payload6) != "quic-data" {
		t.Fatalf("got (%q, %d, %q)", host6, port6, string(payload6))
	}

	// Fragmented UDP packets must be rejected per RFC 1928.
	pkt[2] = 0x01
	if _, _, _, err := decodeSOCKS5UDP(pkt); err == nil {
		t.Fatalf("expected error on fragmented SOCKS5 UDP packet")
	}
}

func socks5AuthHandshake(conn net.Conn, user, pass string) error {
	if _, err := conn.Write([]byte{socksVersion5, 1, socksAuthPassword}); err != nil {
		return err
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return err
	}
	if methodResp[1] != socksAuthPassword {
		return fmt.Errorf("unexpected method %d", methodResp[1])
	}
	authReq := []byte{0x01, byte(len(user))}
	authReq = append(authReq, user...)
	authReq = append(authReq, byte(len(pass)))
	authReq = append(authReq, pass...)
	if _, err := conn.Write(authReq); err != nil {
		return err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		return err
	}
	if authResp[1] != 0x00 {
		return fmt.Errorf("auth rejected: %d", authResp[1])
	}
	return nil
}

func dialSOCKS5Pipe(ln *pipeListener, user, pass, target string) (net.Conn, error) {
	conn, err := ln.DialContext(context.Background())
	if err != nil {
		return nil, err
	}
	if err := socks5AuthHandshake(conn, user, pass); err != nil {
		conn.Close()
		return nil, err
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		conn.Close()
		return nil, err
	}
	portNum, _ := strconv.Atoi(portStr)

	req := []byte{socksVersion5, socksCmdConnect, 0x00, socksAtypDomain, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(portNum))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if repHdr[1] != socksRepSucceeded {
		conn.Close()
		return nil, fmt.Errorf("connect rejected: %d", repHdr[1])
	}
	if _, _, err := readSOCKS5Addr(conn, repHdr[3]); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
