package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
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
	MTU           uint32
	Keepalive     time.Duration
	FallbackH2    bool
	Outer         *MASQUETunnel // Optional outer tunnel for Gool (MASQUE-in-MASQUE)
}

// MASQUETunnel maintains a Cloudflare WARP MASQUE (HTTP/3 QUIC with HTTP/2 TCP
// fallback) CONNECT-IP session backed by a userspace gVisor TCP/IP stack.
type MASQUETunnel struct {
	cfg        MASQUETunnelConfig
	privKey    *ecdsa.PrivateKey
	peerPubKey *ecdsa.PublicKey
	sni        string
	mtu        uint32
	keepalive  time.Duration
	outer      *MASQUETunnel

	stack    *masqueStack
	resolver *stackResolver
	httpTr   *http.Transport

	endpointMu   sync.RWMutex
	endpointAddr netip.AddrPort
	started      atomic.Bool

	runCtx    context.Context
	runCancel context.CancelFunc
	loopDone  chan struct{}
	closeOnce sync.Once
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
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	keepalive := cfg.Keepalive
	if keepalive == 0 {
		keepalive = 30 * time.Second
	}

	t := &MASQUETunnel{
		cfg:        cfg,
		privKey:    privKey,
		peerPubKey: peerPubKey,
		sni:        sni,
		mtu:        mtu,
		keepalive:  keepalive,
		outer:      cfg.Outer,
	}
	t.httpTr = &http.Transport{
		DialContext:           t.DialContext,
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
	st, err := newMASQUEStack(t.cfg.LocalAddress, t.mtu)
	if err != nil {
		return fmt.Errorf("create MASQUE gVisor stack: %w", err)
	}
	t.stack = st
	t.resolver = newStackResolver(st)

	if addr, err := netip.ParseAddr(t.cfg.Server); err == nil {
		t.setEndpointAddr(netip.AddrPortFrom(addr.Unmap(), t.cfg.ServerPort))
	}

	t.runCtx, t.runCancel = context.WithCancel(context.Background())
	t.loopDone = make(chan struct{})
	t.started.Store(true)
	go t.maintainLoop()
	return nil
}

func (t *MASQUETunnel) Close() error {
	t.closeOnce.Do(func() {
		t.started.Store(false)
		if t.httpTr != nil {
			t.httpTr.CloseIdleConnections()
		}
		if t.runCancel != nil {
			t.runCancel()
		}
		if t.stack != nil {
			_ = t.stack.Close()
		}
		if t.loopDone != nil {
			<-t.loopDone
		}
	})
	return nil
}

func (t *MASQUETunnel) getEndpointAddr() netip.AddrPort {
	t.endpointMu.RLock()
	defer t.endpointMu.RUnlock()
	return t.endpointAddr
}

func (t *MASQUETunnel) setEndpointAddr(addr netip.AddrPort) {
	t.endpointMu.Lock()
	t.endpointAddr = addr
	t.endpointMu.Unlock()
}

// ResolveHost resolves a hostname through this tunnel's in-band DNS (1.1.1.1:53).
func (t *MASQUETunnel) ResolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if !t.started.Load() {
		return nil, errors.New("MASQUE tunnel is not started")
	}
	return t.resolver.LookupAddrs(ctx, host)
}

// DialContext opens a TCP or UDP connection to address ("host:port") through the tunnel.
func (t *MASQUETunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !t.started.Load() {
		return nil, errors.New("MASQUE tunnel is not started")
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

	addrs, err := t.resolver.LookupAddrs(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}

	var lastErr error
	for i, ip := range addrs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if len(addrs) > 1 && i < len(addrs)-1 {
			attemptCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		conn, dialErr := t.stack.DialContext(attemptCtx, network, netip.AddrPortFrom(ip, port))
		if cancel != nil {
			cancel()
		}
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// ListenPacket opens an unconnected UDP PacketConn inside the tunnel stack.
func (t *MASQUETunnel) ListenPacket(_ context.Context, targetHint netip.AddrPort) (net.PacketConn, error) {
	if !t.started.Load() {
		return nil, errors.New("MASQUE tunnel is not started")
	}
	isV6 := targetHint.IsValid() && targetHint.Addr().Unmap().Is6()
	return t.stack.ListenPacket(isV6)
}

func (t *MASQUETunnel) resolveEndpoint(ctx context.Context) (netip.AddrPort, error) {
	ip, err := resolveEndpointHost(ctx, t.cfg.Server, t.outer)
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
			if !ecPub.Equal(t.peerPubKey) {
				return errors.New("MASQUE server public key mismatch")
			}
			return nil
		},
	}, nil
}

func (t *MASQUETunnel) maintainLoop() {
	defer close(t.loopDone)

	bufSize := int(t.mtu) + 128
	if bufSize < 2048 {
		bufSize = 2048
	}
	triggerBuf := make([]byte, bufSize)
	backoff := time.Second

	for {
		// Wait lazily for the first outbound packet so idle accounts hold zero sockets.
		n, err := t.stack.ReadPacket(t.runCtx, triggerBuf)
		if err != nil {
			return
		}
		firstPkt := make([]byte, n)
		copy(firstPkt, triggerBuf[:n])

		epAddr := t.getEndpointAddr()
		if !epAddr.IsValid() {
			epAddr, err = t.resolveEndpoint(t.runCtx)
			if err != nil {
				slog.Error("resolve MASQUE endpoint failed", "tag", t.cfg.Tag, "server", t.cfg.Server, "err", err)
				if !sleepContext(t.runCtx, backoff) {
					return
				}
				backoff = minDuration(backoff*2, 10*time.Second)
				continue
			}
			t.setEndpointAddr(epAddr)
		}

		sessCtx, sessCancel := context.WithCancel(t.runCtx)
		ipConn, transportName, cleanup, err := t.dialTunnel(sessCtx, epAddr)
		if err != nil {
			sessCancel()
			slog.Error("MASQUE connect failed", "tag", t.cfg.Tag, "endpoint", epAddr.String(), "err", err)
			if !sleepContext(t.runCtx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, 10*time.Second)
			continue
		}

		connectedAt := time.Now()
		slog.Info("MASQUE tunnel connected", "tag", t.cfg.Tag, "endpoint", epAddr.String(), "transport", transportName)

		// Deliver the trigger packet immediately instead of dropping the first SYN/DNS query.
		if icmp, writeErr := ipConn.WritePacket(firstPkt); writeErr != nil {
			slog.Warn("MASQUE initial packet write failed", "tag", t.cfg.Tag, "err", writeErr)
			sessCancel()
			_ = ipConn.Close()
			cleanup()
			if !sleepContext(t.runCtx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, 10*time.Second)
			continue
		} else if len(icmp) > 0 {
			t.stack.DeliverPacket(icmp)
		}

		errCh := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)

		// TX loop: gVisor stack -> MASQUE tunnel
		go func() {
			defer wg.Done()
			txBuf := make([]byte, bufSize)
			for {
				pktLen, readErr := t.stack.ReadPacket(sessCtx, txBuf)
				if readErr != nil {
					errCh <- readErr
					return
				}
				icmp, writeErr := ipConn.WritePacket(txBuf[:pktLen])
				if writeErr != nil {
					if errors.As(writeErr, new(*connectip.CloseError)) || sessCtx.Err() != nil {
						errCh <- writeErr
						return
					}
					slog.Debug("MASQUE write packet error", "tag", t.cfg.Tag, "err", writeErr)
					continue
				}
				if len(icmp) > 0 {
					t.stack.DeliverPacket(icmp)
				}
			}
		}()

		// RX loop: MASQUE tunnel -> gVisor stack
		go func() {
			defer wg.Done()
			rxBuf := make([]byte, bufSize)
			for {
				pktLen, readErr := ipConn.ReadPacket(rxBuf)
				if readErr != nil {
					if errors.As(readErr, new(*connectip.CloseError)) || sessCtx.Err() != nil {
						errCh <- readErr
						return
					}
					slog.Debug("MASQUE read packet error", "tag", t.cfg.Tag, "err", readErr)
					continue
				}
				if pktLen > 0 {
					t.stack.DeliverPacket(rxBuf[:pktLen])
				}
			}
		}()

		var reason error
		select {
		case <-t.runCtx.Done():
			reason = t.runCtx.Err()
		case reason = <-errCh:
		}

		sessCancel()
		_ = ipConn.Close()
		cleanup()
		wg.Wait()

		if t.runCtx.Err() != nil {
			return
		}

		if time.Since(connectedAt) > 10*time.Second {
			backoff = time.Second
		} else {
			backoff = minDuration(backoff*2, 10*time.Second)
		}
		slog.Warn("MASQUE tunnel disconnected", "tag", t.cfg.Tag, "transport", transportName, "err", reason)
		if !sleepContext(t.runCtx, backoff) {
			return
		}
	}
}

func (t *MASQUETunnel) dialTunnel(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, string, func(), error) {
	ipConn, cleanup, h3Err := t.dialH3(sessCtx, epAddr)
	if h3Err == nil {
		return ipConn, "HTTP/3", cleanup, nil
	}
	if !t.cfg.FallbackH2 || sessCtx.Err() != nil {
		return nil, "", nil, h3Err
	}

	slog.Warn("MASQUE HTTP/3 failed, trying HTTP/2 over TCP fallback", "tag", t.cfg.Tag, "err", h3Err)
	ipConn, cleanup, h2Err := t.dialH2(sessCtx, epAddr)
	if h2Err != nil {
		return nil, "", nil, fmt.Errorf("HTTP/3: %v; HTTP/2 fallback: %w", h3Err, h2Err)
	}
	return ipConn, "HTTP/2", cleanup, nil
}

func (t *MASQUETunnel) dialH3(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	tlsCfg, err := t.buildTLSConfig(http3.NextProtoH3)
	if err != nil {
		return nil, nil, err
	}

	dialCtx, dialCancel := context.WithTimeout(sessCtx, 10*time.Second)
	defer dialCancel()

	var pktConn net.PacketConn
	if t.outer != nil {
		pktConn, err = t.outer.ListenPacket(dialCtx, epAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("outer tunnel listen UDP: %w", err)
		}
	} else {
		bindIP := net.IPv4zero
		if epAddr.Addr().Is6() {
			bindIP = net.IPv6zero
		}
		pktConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
		if err != nil {
			return nil, nil, fmt.Errorf("listen UDP: %w", err)
		}
	}

	quicCfg := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      t.keepalive,
		HandshakeIdleTimeout: 8 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
	}
	if t.outer != nil {
		quicCfg.InitialPacketSize = 1200
		quicCfg.DisablePathMTUDiscovery = true
	} else {
		quicCfg.InitialPacketSize = 1242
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

	req, err := connectip.NewRequest(dialCtx, masqueConnectTemplate)
	if err != nil {
		_ = h3tr.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = pktConn.Close()
		return nil, nil, err
	}
	req.SetProtocol("cf-connect-ip")
	req.SetIgnoreExtendedConnect(true)
	req.Header().Set("User-Agent", "")

	ipConn, rsp, err := connectip.NewClientConn(hconn).Dial(req)
	if err != nil {
		_ = h3tr.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = pktConn.Close()
		return nil, nil, fmt.Errorf("connect-ip H3 dial: %w", err)
	}
	if rsp != nil && (rsp.StatusCode < 200 || rsp.StatusCode > 299) {
		_ = ipConn.Close()
		_ = h3tr.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = pktConn.Close()
		return nil, nil, fmt.Errorf("connect-ip H3 status: %s", rsp.Status)
	}

	ipConn.SetAllowAnyRoute(true)
	cleanup := func() {
		_ = h3tr.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = pktConn.Close()
	}
	return ipConn, cleanup, nil
}

func (t *MASQUETunnel) dialH2(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	tlsCfg, err := t.buildTLSConfig(http2.NextProtoTLS)
	if err != nil {
		return nil, nil, err
	}

	h2tr := &http2.Transport{
		TLSClientConfig: tlsCfg,
		ReadIdleTimeout: t.keepalive,
		PingTimeout:     10 * time.Second,
		DialTLSContext: func(ctx context.Context, _ string, _ string, cfg *tls.Config) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			var rawConn net.Conn
			var dialErr error
			if t.outer != nil {
				rawConn, dialErr = t.outer.DialContext(dialCtx, "tcp", epAddr.String())
			} else {
				var d net.Dialer
				rawConn, dialErr = d.DialContext(dialCtx, "tcp", epAddr.String())
			}
			if dialErr != nil {
				return nil, dialErr
			}
			tlsConn := tls.Client(rawConn, cfg.Clone())
			if err := tlsConn.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}

	// Keep the streaming CONNECT request bound to a child context of sessCtx;
	// cancel it only if the initial CONNECT handshake exceeds 12 seconds.
	reqCtx, reqCancel := context.WithCancel(sessCtx)
	handshakeTimer := time.AfterFunc(12*time.Second, reqCancel)

	client := &http.Client{Transport: h2tr}
	headers := http.Header{
		"User-Agent":       []string{""},
		"Capsule-Protocol": []string{"?1"},
	}

	ipConn, rsp, err := connectip.DialH2(reqCtx, client, masqueConnectTemplate, headers)
	if !handshakeTimer.Stop() && err == nil {
		_ = ipConn.Close()
		h2tr.CloseIdleConnections()
		return nil, nil, errors.New("connect-ip H2 handshake timed out")
	}
	if err != nil {
		reqCancel()
		h2tr.CloseIdleConnections()
		return nil, nil, fmt.Errorf("connect-ip H2 dial: %w", err)
	}
	if rsp != nil && (rsp.StatusCode < 200 || rsp.StatusCode > 299) {
		reqCancel()
		_ = ipConn.Close()
		h2tr.CloseIdleConnections()
		return nil, nil, fmt.Errorf("connect-ip H2 status: %s", rsp.Status)
	}

	ipConn.SetAllowAnyRoute(true)
	cleanup := func() {
		reqCancel()
		h2tr.CloseIdleConnections()
	}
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

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
