package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

var masqueConnectTemplate = uritemplate.MustNew(warp.DefaultMASQUEConnectURI)

// MASQUETunnelConfig configures a standalone Cloudflare WARP MASQUE tunnel.
type MASQUETunnelConfig struct {
	AccountID     string
	Tag           string
	Server        string
	ServerPort    uint16
	SNI           string
	PrivateKey    string
	PeerPublicKey string
	LocalAddress  []netip.Prefix
	Keepalive     time.Duration
	FallbackH2    bool
}

// MASQUETunnel maintains a Cloudflare WARP MASQUE (HTTP/3 QUIC with HTTP/2 TCP
// fallback) CONNECT-IP session backed by a userspace gVisor TCP/IP stack.
type MASQUETunnel struct {
	cfg        MASQUETunnelConfig
	privKey    *ecdsa.PrivateKey
	peerPubKey *ecdsa.PublicKey
	sni        string
	keepalive  time.Duration

	stack    *masqueStack
	resolver *stackResolver
	httpTr   *http.Transport

	mu      sync.Mutex
	started bool
	closed  bool

	runCtx    context.Context
	runCancel context.CancelFunc
	loopDone  chan struct{}
	closeOnce sync.Once

	// Only the maintenance loop uses this hint. It applies to the exact
	// endpoint that accepted the fallback, never to another WARP account.
	h2Endpoint netip.AddrPort
	retryH3At  time.Time
}

func NewMASQUETunnel(cfg MASQUETunnelConfig) (*MASQUETunnel, error) {
	privKey, err := warp.ParseECPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse MASQUE private key: %w", err)
	}
	peerPubKey, err := warp.ParseECPublicKey(cfg.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("parse MASQUE peer public key: %w", err)
	}
	if cfg.Server == "" {
		cfg.Server = warp.DefaultMASQUEEndpoint
	}
	if cfg.ServerPort == 0 {
		cfg.ServerPort = warp.DefaultMASQUEPort
	}
	sni := cfg.SNI
	if sni == "" {
		sni = warp.DefaultMASQUESNI
	}
	keepalive := cfg.Keepalive
	if keepalive == 0 {
		keepalive = 30 * time.Second
	}

	cfg.LocalAddress = slices.Clone(cfg.LocalAddress)
	t := &MASQUETunnel{
		cfg:        cfg,
		privKey:    privKey,
		peerPubKey: peerPubKey,
		sni:        sni,
		keepalive:  keepalive,
	}
	t.httpTr = &http.Transport{
		// net/http may continue a dial after the request no longer needs it.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, proxyDialTimeout)
			defer cancel()
			return t.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return t, nil
}

func (t *MASQUETunnel) Tag() string       { return t.cfg.Tag }
func (t *MASQUETunnel) AccountID() string { return t.cfg.AccountID }

func (t *MASQUETunnel) HTTPTransport() *http.Transport { return t.httpTr }

func (t *MASQUETunnel) Start() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return net.ErrClosed
	}
	if t.started {
		return nil
	}
	// Check configuration eagerly, but don't start a full set of gVisor TCP
	// workers per account until the outbound is actually selected.
	if len(t.cfg.LocalAddress) == 0 {
		return errors.New("masque stack requires at least one IPv4 or IPv6 address")
	}
	for i, addr := range t.cfg.LocalAddress {
		if !addr.IsValid() || addr.Addr().Is4In6() {
			return fmt.Errorf("invalid MASQUE address %s", addr)
		}
		for _, prev := range t.cfg.LocalAddress[:i] {
			if prev.Addr() == addr.Addr() {
				return fmt.Errorf("duplicate MASQUE address %s", addr)
			}
		}
	}
	t.started = true
	return nil
}

// ensureStack publishes the stack, resolver and loop together. Once started
// they stay valid for concurrent callers, including those racing Close.
func (t *MASQUETunnel) ensureStack(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return net.ErrClosed
	}
	if !t.started {
		return errors.New("MASQUE tunnel is not started")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.stack != nil {
		return nil
	}
	st, err := newMASQUEStack(t.cfg.LocalAddress, masqueMTU)
	if err != nil {
		return fmt.Errorf("create MASQUE gVisor stack: %w", err)
	}
	t.stack = st
	t.resolver = newStackResolver(st)
	t.runCtx, t.runCancel = context.WithCancel(context.Background())
	t.loopDone = make(chan struct{})
	go t.maintainLoop()
	return nil
}

func (t *MASQUETunnel) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		t.mu.Unlock()
		t.httpTr.CloseIdleConnections()
		if t.runCancel != nil {
			t.runCancel()
			<-t.loopDone
			_ = t.stack.Close()
		}
	})
	return nil
}

// ResolveHost resolves a hostname through this tunnel's in-band DNS (1.1.1.1:53).
func (t *MASQUETunnel) ResolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := t.ensureStack(ctx); err != nil {
		return nil, err
	}
	return t.resolver.LookupAddrs(ctx, host)
}

// DialContext opens a TCP or UDP connection to address ("host:port") through the tunnel.
func (t *MASQUETunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := t.ensureStack(ctx); err != nil {
		return nil, err
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", address, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	port := uint16(portNum)

	slog.Debug("masque dial", "tag", t.cfg.Tag, "network", network, "dest", address)

	if addr, err := netip.ParseAddr(host); err == nil {
		return t.stack.DialContext(ctx, network, netip.AddrPortFrom(addr.Unmap(), port))
	}

	addrs, err := t.resolver.lookupHost(ctx, network, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	return dialResolved(ctx, network, addrs, port, t.stack.DialContext)
}

// ListenPacket opens an unconnected UDP PacketConn inside the tunnel stack.
func (t *MASQUETunnel) ListenPacket(ctx context.Context, targetHint netip.AddrPort) (net.PacketConn, error) {
	if err := t.ensureStack(ctx); err != nil {
		return nil, err
	}
	isV6 := targetHint.IsValid() && targetHint.Addr().Unmap().Is6()
	return t.stack.ListenPacket(isV6)
}

func (t *MASQUETunnel) resolveEndpoint(ctx context.Context) (netip.AddrPort, error) {
	ip, err := resolveEndpointHost(ctx, t.cfg.Server)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, t.cfg.ServerPort), nil
}

func (t *MASQUETunnel) buildTLSConfig(nextProto string) (*tls.Config, error) {
	certDER, err := warp.GenerateSelfSignedCert(t.privKey)
	if err != nil {
		return nil, err
	}
	// A transport's health-check timer can outlive its session. Keep only
	// the peer key in the verifier so it does not retain the tunnel stack.
	peerKey := t.peerPubKey
	return &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: certDER,
				PrivateKey:  t.privKey,
			},
		},
		ServerName:       t.sni,
		NextProtos:       []string{nextProto},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
		// Endpoint is usually an IP address while SNI is consumer-masque.cloudflareclient.com;
		// authentication is enforced by pinning the peer's ECDSA public key below.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("MASQUE server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return x509.ErrUnsupportedAlgorithm
			}
			if !ecPub.Equal(peerKey) {
				return errors.New("MASQUE server public key mismatch")
			}
			return nil
		},
	}, nil
}

// CONNECT-IP context ID 0 takes one byte immediately before the IP packet.
const packetHeadroom = 1

// ReadPacket consumes the packet even when it doesn't fit. Discard just
// that packet so a single oversized frame can't stop a tunnel or reconnect it.
func (t *MASQUETunnel) nextOutbound(ctx context.Context, buf []byte) (int, error) {
	for {
		n, err := t.stack.ReadPacket(ctx, buf[packetHeadroom:])
		if err != io.ErrShortBuffer {
			return n, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
}

func (t *MASQUETunnel) maintainLoop() {
	defer close(t.loopDone)
	buf := make([]byte, packetHeadroom+masqueMTU)
	backoff := time.Second

	for t.runCtx.Err() == nil {
		// Do not keep retrying a disconnected tunnel with no traffic.
		n, err := t.nextOutbound(t.runCtx, buf)
		if err != nil {
			return
		}
		// Resolve hostnames on reconnect so a stale address cannot permanently
		// pin the tunnel to an unreachable endpoint.
		epAddr, err := t.resolveEndpoint(t.runCtx)
		if err == nil {
			var received bool
			received, err = t.runSession(epAddr, buf, n)
			if received {
				// A working session ended. Wait for traffic, but don't make
				// the next request pay a failed-handshake backoff.
				backoff = time.Second
				slog.Debug("MASQUE session ended after traffic", "tag", t.cfg.Tag, "err", err)
				continue
			}
		}
		if t.runCtx.Err() != nil {
			return
		}
		slog.Warn("MASQUE session ended", "tag", t.cfg.Tag, "server", t.cfg.Server, "err", err, "backoff", backoff)
		if !sleepContext(t.runCtx, backoff) {
			return
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

func (t *MASQUETunnel) runSession(epAddr netip.AddrPort, buf []byte, n int) (bool, error) {
	ctx, cancel := context.WithCancel(t.runCtx)
	defer cancel()
	conn, transport, cleanup, err := t.dialTunnel(ctx, epAddr)
	if err != nil {
		return false, err
	}
	slog.Info("MASQUE tunnel connected", "tag", t.cfg.Tag, "endpoint", epAddr.String(), "transport", transport)
	// A blocked first write must be interruptible too. Both pumps finish
	// before reusing the transmit buffer for the next session.
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	var received bool
	wg.Go(func() { errs <- t.sendPackets(ctx, conn, buf, n) })
	wg.Go(func() {
		var readErr error
		received, readErr = t.receivePackets(conn)
		errs <- readErr
	})

	select {
	case err = <-errs:
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	cleanup()
	_ = conn.Close()
	wg.Wait()
	if !received {
		// A successful CONNECT without any return traffic does not prove
		// the fallback works. Try the primary transport on the next dial.
		t.h2Endpoint = netip.AddrPort{}
	}
	return received, err
}

func (t *MASQUETunnel) sendPackets(ctx context.Context, conn *connectip.Conn, buf []byte, n int) error {
	for {
		icmp, err := conn.WritePacketBuffer(buf, packetHeadroom, n)
		if err != nil {
			return fmt.Errorf("send packet: %w", err)
		}
		if len(icmp) > 0 {
			t.stack.DeliverPacket(icmp)
		}
		n, err = t.nextOutbound(ctx, buf)
		if err != nil {
			return err
		}
	}
}

func (t *MASQUETunnel) receivePackets(conn *connectip.Conn) (bool, error) {
	var received bool
	for {
		packet, err := conn.ReadPacketZeroCopy()
		if err != nil {
			// H2 returns raw stream errors (including EOF). Retrying on the
			// same stream would busy-loop forever instead of reconnecting.
			return received, fmt.Errorf("receive packet: %w", err)
		}
		received = true
		// DeliverPacket copies into gVisor-owned storage before the next read.
		t.stack.DeliverPacket(packet)
	}
}

// Leave time within a five-second request for the other transport to dial.
// The limit includes TLS, HTTP settings and the CONNECT response.
const primaryTunnelTimeout = 3 * time.Second

func (t *MASQUETunnel) dialTunnel(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, string, func(), error) {
	// Reconnecting over known-good TCP avoids repeating a UDP timeout on
	// every stream close. Don't extend the retry window on a cache hit.
	tryH2First := t.cfg.FallbackH2 && epAddr == t.h2Endpoint && time.Now().Before(t.retryH3At)
	var h2Err error
	if tryH2First {
		ipConn, cleanup, err := t.dialH2WithTimeout(sessCtx, epAddr, primaryTunnelTimeout)
		if err == nil {
			return ipConn, "HTTP/2", cleanup, nil
		}
		if sessCtx.Err() != nil {
			return nil, "", nil, err
		}
		h2Err = err
	}
	t.h2Endpoint = netip.AddrPort{}
	ipConn, cleanup, h3Err := t.dialH3(sessCtx, epAddr)
	if h3Err == nil {
		return ipConn, "HTTP/3", cleanup, nil
	}
	if !t.cfg.FallbackH2 || sessCtx.Err() != nil {
		return nil, "", nil, h3Err
	}
	if h2Err != nil {
		return nil, "", nil, fmt.Errorf("HTTP/2: %v; HTTP/3 retry: %w", h2Err, h3Err)
	}

	slog.Warn("MASQUE HTTP/3 failed, trying HTTP/2 over TCP fallback", "tag", t.cfg.Tag, "err", h3Err)
	ipConn, cleanup, h2Err = t.dialH2(sessCtx, epAddr)
	if h2Err != nil {
		return nil, "", nil, fmt.Errorf("HTTP/3: %v; HTTP/2 fallback: %w", h3Err, h2Err)
	}
	t.h2Endpoint = epAddr
	t.retryH3At = time.Now().Add(time.Minute)
	return ipConn, "HTTP/2", cleanup, nil
}

func (t *MASQUETunnel) dialH3(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	tlsCfg, err := t.buildTLSConfig(http3.NextProtoH3)
	if err != nil {
		return nil, nil, err
	}

	timeout := 10 * time.Second
	if t.cfg.FallbackH2 {
		timeout = primaryTunnelTimeout
	}
	dialCtx, dialCancel := context.WithTimeout(sessCtx, timeout)
	defer dialCancel()

	network := "udp4"
	if epAddr.Addr().Is6() {
		network = "udp6"
	}
	pktConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("listen UDP: %w", err)
	}

	quicCfg := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      t.keepalive,
		HandshakeIdleTimeout: min(timeout, 8*time.Second),
		MaxIdleTimeout:       90 * time.Second,
		// The first IP packet can already fill the link MTU. Allow space
		// for the QUIC short header, tag, DATAGRAM frame and both context
		// IDs before path MTU discovery has had a chance to run.
		InitialPacketSize: masqueMTU + 48,
	}

	qtr := &quic.Transport{Conn: pktConn}
	udpTarget := net.UDPAddrFromAddrPort(epAddr)
	qconn, err := qtr.Dial(dialCtx, udpTarget, tlsCfg, quicCfg)
	if err != nil {
		_ = qtr.Close()
		_ = pktConn.Close()
		return nil, nil, fmt.Errorf("QUIC dial: %w", err)
	}

	h3tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			// SETTINGS_H3_DATAGRAM_00 (still required by Cloudflare's MASQUE edge)
			0x276: 1,
		},
		DisableCompression: true,
	}
	hconn := h3tr.NewClientConn(qconn)

	cleanup := func() {
		_ = h3tr.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = pktConn.Close()
	}
	req, err := connectip.NewRequest(dialCtx, masqueConnectTemplate)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	req.SetProtocol("cf-connect-ip")
	req.SetIgnoreExtendedConnect(true)
	req.Header().Set("User-Agent", "")

	// connect-ip uses the request context to open the stream, but its
	// subsequent ReadResponse can block even after that context expires.
	stop := context.AfterFunc(dialCtx, func() { _ = qconn.CloseWithError(0, "") })
	ipConn, _, err := connectip.NewClientConn(hconn).Dial(req)
	if !stop() {
		err = dialCtx.Err()
	}
	if err != nil {
		cleanup()
		if ipConn != nil {
			_ = ipConn.Close()
		}
		return nil, nil, fmt.Errorf("connect-ip H3 dial: %w", err)
	}
	ipConn.SetAllowAnyRoute(true)
	return ipConn, cleanup, nil
}

func (t *MASQUETunnel) dialH2(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	return t.dialH2WithTimeout(sessCtx, epAddr, 12*time.Second)
}

func (t *MASQUETunnel) dialH2WithTimeout(sessCtx context.Context, epAddr netip.AddrPort, timeout time.Duration) (*connectip.Conn, func(), error) {
	tlsCfg, err := t.buildTLSConfig(http2.NextProtoTLS)
	if err != nil {
		return nil, nil, err
	}

	// A CONNECT-IP session owns one TCP socket. A pooled Transport cannot
	// close an active stream via CloseIdleConnections during shutdown.
	dialCtx, cancel := context.WithTimeout(sessCtx, timeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(dialCtx, "tcp", epAddr.String())
	if err != nil {
		return nil, nil, fmt.Errorf("connect-ip H2 TCP dial: %w", err)
	}

	// The request keeps the session context for streaming. Closing the
	// socket also interrupts the HTTP/2 preface and CONNECT response read.
	stop := context.AfterFunc(dialCtx, func() { _ = raw.Close() })
	defer stop()
	tlsConn := tls.Client(raw, tlsCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("connect-ip H2 handshake: %w", err)
	}
	tr := &http2.Transport{
		ReadIdleTimeout:    t.keepalive,
		PingTimeout:        10 * time.Second,
		WriteByteTimeout:   30 * time.Second,
		DisableCompression: true,
	}
	cc, err := tr.NewClientConn(tlsConn)
	if err != nil {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("connect-ip H2 connection: %w", err)
	}
	cleanup := func() { _ = cc.Close() }
	client := &http.Client{
		Transport:     cc,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	headers := http.Header{
		"User-Agent":       []string{""},
		"Capsule-Protocol": []string{"?1"},
	}
	ipConn, _, err := connectip.DialH2(sessCtx, client, masqueConnectTemplate, headers)
	if !stop() {
		err = dialCtx.Err()
	}
	if err != nil {
		cleanup()
		if ipConn != nil {
			_ = ipConn.Close()
		}
		return nil, nil, fmt.Errorf("connect-ip H2 dial: %w", err)
	}
	ipConn.SetAllowAnyRoute(true)
	return ipConn, cleanup, nil
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
