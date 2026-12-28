package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	adapterOutbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

// TypeMASQUE is the custom sing-box outbound type name for Cloudflare WARP MASQUE.
const TypeMASQUE = "masque"

var masqueConnectTemplate = uritemplate.MustNew(warp.DefaultMASQUEConnectURI)

// MASQUEOutboundOptions configures a Cloudflare WARP MASQUE outbound.
type MASQUEOutboundOptions struct {
	option.DialerOptions
	Server        string         `json:"server"`
	ServerPort    uint16         `json:"server_port"`
	SNI           string         `json:"sni,omitempty"`
	PrivateKey    string         `json:"private_key"`
	PeerPublicKey string         `json:"peer_public_key"`
	LocalAddress  []netip.Prefix `json:"local_address"`
	MTU           uint32         `json:"mtu,omitempty"`
	Keepalive     time.Duration  `json:"keepalive,omitempty"`
	FallbackH2    bool           `json:"fallback_h2,omitempty"`
}

// RegisterMASQUE registers the MASQUE outbound type with a sing-box outbound registry.
func RegisterMASQUE(registry *adapterOutbound.Registry) {
	adapterOutbound.Register[MASQUEOutboundOptions](registry, TypeMASQUE, NewMASQUEOutbound)
}

type MASQUEOutbound struct {
	adapterOutbound.Adapter
	ctx        context.Context
	dnsRouter  adapter.DNSRouter
	logger     log.ContextLogger
	options    MASQUEOutboundOptions
	privKey    *ecdsa.PrivateKey
	peerPubKey *ecdsa.PublicKey
	sni        string
	mtu        uint32
	keepalive  time.Duration
	dialer     N.Dialer

	stack        *masqueStack
	endpointAddr netip.AddrPort
	started      atomic.Bool

	runCtx    context.Context
	runCancel context.CancelFunc
	loopDone  chan struct{}
	closeOnce sync.Once
}

var (
	_ adapter.Outbound  = (*MASQUEOutbound)(nil)
	_ adapter.Lifecycle = (*MASQUEOutbound)(nil)
)

func NewMASQUEOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options MASQUEOutboundOptions) (adapter.Outbound, error) {
	privKey, err := warp.ParseECPrivateKey(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "parse MASQUE private key")
	}
	peerPubKey, err := warp.ParseECPublicKey(options.PeerPublicKey)
	if err != nil {
		return nil, E.Cause(err, "parse MASQUE peer public key")
	}
	if options.Server == "" {
		options.Server = warp.DefaultMASQUEEndpoint
	}
	if options.ServerPort == 0 {
		options.ServerPort = warp.DefaultMASQUEPort
	}
	sni := options.SNI
	if sni == "" {
		sni = warp.DefaultMASQUESNI
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = 1280
	}
	keepalive := options.Keepalive
	if keepalive == 0 {
		keepalive = 30 * time.Second
	}

	remoteAddr := M.ParseSocksaddrHostPort(options.Server, options.ServerPort)
	outDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteAddr.IsDomain(),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, E.Cause(err, "create MASQUE dialer")
	}

	return &MASQUEOutbound{
		Adapter:    adapterOutbound.NewAdapterWithDialerOptions(TypeMASQUE, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:        ctx,
		dnsRouter:  service.FromContext[adapter.DNSRouter](ctx),
		logger:     logger,
		options:    options,
		privKey:    privKey,
		peerPubKey: peerPubKey,
		sni:        sni,
		mtu:        mtu,
		keepalive:  keepalive,
		dialer:     outDialer,
	}, nil
}

func (o *MASQUEOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(o.Close)
	case adapter.StartStateStart:
		if err := dialer.InitializeDetour(o.dialer); err != nil {
			return err
		}
		st, err := newMASQUEStack(o.options.LocalAddress, o.mtu)
		if err != nil {
			return E.Cause(err, "create MASQUE gVisor stack")
		}
		o.stack = st
	case adapter.StartStatePostStart:
		epAddr, err := o.resolveEndpoint(o.ctx)
		if err != nil {
			// Non-fatal: retry resolution dynamically on first tunnel dial.
			o.logger.Warn("initial MASQUE endpoint resolve failed, will retry on dial: ", err)
		} else {
			o.endpointAddr = epAddr
		}
		o.runCtx, o.runCancel = context.WithCancel(context.Background())
		o.loopDone = make(chan struct{})
		o.started.Store(true)
		go o.maintainLoop()
	}
	return nil
}

func (o *MASQUEOutbound) Close() error {
	o.closeOnce.Do(func() {
		o.started.Store(false)
		if o.runCancel != nil {
			o.runCancel()
		}
		if o.stack != nil {
			_ = o.stack.Close()
		}
		if o.loopDone != nil {
			<-o.loopDone
		}
	})
	return nil
}

func (o *MASQUEOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if !o.started.Load() {
		return nil, E.New("MASQUE outbound is not started")
	}
	if destination.IsDomain() {
		addrs, err := o.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, o.stack, network, destination, addrs)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return o.stack.DialContext(ctx, network, destination)
}

func (o *MASQUEOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if !o.started.Load() {
		return nil, E.New("MASQUE outbound is not started")
	}
	if destination.IsDomain() {
		addrs, err := o.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		packetConn, _, err := N.ListenSerial(ctx, o.stack, destination, addrs)
		if err != nil {
			return nil, err
		}
		return packetConn, nil
	}
	return o.stack.ListenPacket(ctx, destination)
}

func (o *MASQUEOutbound) resolveEndpoint(ctx context.Context) (netip.AddrPort, error) {
	if addr, err := netip.ParseAddr(o.options.Server); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), o.options.ServerPort), nil
	}
	var qOpts adapter.DNSQueryOptions
	if rd, ok := o.dialer.(dialer.ResolveDialer); ok {
		qOpts = rd.QueryOptions()
	}
	addrs, err := o.dnsRouter.Lookup(ctx, o.options.Server, qOpts)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %s: %w", o.options.Server, err)
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no addresses returned for %s", o.options.Server)
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), o.options.ServerPort), nil
}

func (o *MASQUEOutbound) buildTLSConfig(nextProto string) (*tls.Config, error) {
	certDER, err := warp.GenerateSelfSignedCert(o.privKey)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: certDER,
				PrivateKey:  o.privKey,
			},
		},
		ServerName:       o.sni,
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
			if !ecPub.Equal(o.peerPubKey) {
				return errors.New("MASQUE server public key mismatch")
			}
			return nil
		},
	}, nil
}

func (o *MASQUEOutbound) maintainLoop() {
	defer close(o.loopDone)

	bufSize := int(o.mtu) + 128
	if bufSize < 2048 {
		bufSize = 2048
	}
	triggerBuf := make([]byte, bufSize)
	backoff := time.Second

	for {
		// Wait lazily for the first outbound packet so idle accounts hold zero sockets.
		n, err := o.stack.ReadPacket(o.runCtx, triggerBuf)
		if err != nil {
			return
		}
		firstPkt := make([]byte, n)
		copy(firstPkt, triggerBuf[:n])

		epAddr := o.endpointAddr
		if !epAddr.IsValid() {
			epAddr, err = o.resolveEndpoint(o.runCtx)
			if err != nil {
				o.logger.Error("resolve MASQUE endpoint failed: ", err)
				if !sleepContext(o.runCtx, backoff) {
					return
				}
				backoff = minDuration(backoff*2, 10*time.Second)
				continue
			}
			o.endpointAddr = epAddr
		}

		sessCtx, sessCancel := context.WithCancel(o.runCtx)
		ipConn, transportName, cleanup, err := o.dialTunnel(sessCtx, epAddr)
		if err != nil {
			sessCancel()
			o.logger.Error("MASQUE connect to ", epAddr, " failed: ", err)
			if !sleepContext(o.runCtx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, 10*time.Second)
			continue
		}

		connectedAt := time.Now()
		o.logger.Info("MASQUE tunnel connected to ", epAddr, " via ", transportName)

		// Deliver the trigger packet immediately instead of dropping the first SYN/DNS query.
		if icmp, writeErr := ipConn.WritePacket(firstPkt); writeErr != nil {
			o.logger.Warn("MASQUE initial packet write failed: ", writeErr)
			sessCancel()
			_ = ipConn.Close()
			cleanup()
			if !sleepContext(o.runCtx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, 10*time.Second)
			continue
		} else if len(icmp) > 0 {
			o.stack.DeliverPacket(icmp)
		}

		errCh := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)

		// TX loop: gVisor stack -> MASQUE tunnel
		go func() {
			defer wg.Done()
			txBuf := make([]byte, bufSize)
			for {
				pktLen, readErr := o.stack.ReadPacket(sessCtx, txBuf)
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
					o.logger.Debug("MASQUE write packet error: ", writeErr)
					continue
				}
				if len(icmp) > 0 {
					o.stack.DeliverPacket(icmp)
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
					o.logger.Debug("MASQUE read packet error: ", readErr)
					continue
				}
				if pktLen > 0 {
					o.stack.DeliverPacket(rxBuf[:pktLen])
				}
			}
		}()

		var reason error
		select {
		case <-o.runCtx.Done():
			reason = o.runCtx.Err()
		case reason = <-errCh:
		}

		sessCancel()
		_ = ipConn.Close()
		cleanup()
		wg.Wait()

		if o.runCtx.Err() != nil {
			return
		}

		if time.Since(connectedAt) > 10*time.Second {
			backoff = time.Second
		} else {
			backoff = minDuration(backoff*2, 10*time.Second)
		}
		o.logger.Warn("MASQUE tunnel disconnected (", transportName, "): ", reason)
		if !sleepContext(o.runCtx, backoff) {
			return
		}
	}
}

func (o *MASQUEOutbound) dialTunnel(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, string, func(), error) {
	ipConn, cleanup, h3Err := o.dialH3(sessCtx, epAddr)
	if h3Err == nil {
		return ipConn, "HTTP/3", cleanup, nil
	}
	if !o.options.FallbackH2 || sessCtx.Err() != nil {
		return nil, "", nil, h3Err
	}

	o.logger.Warn("MASQUE HTTP/3 failed (", h3Err, "), trying HTTP/2 over TCP fallback")
	ipConn, cleanup, h2Err := o.dialH2(sessCtx, epAddr)
	if h2Err != nil {
		return nil, "", nil, fmt.Errorf("HTTP/3: %v; HTTP/2 fallback: %w", h3Err, h2Err)
	}
	return ipConn, "HTTP/2", cleanup, nil
}

func (o *MASQUEOutbound) dialH3(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	tlsCfg, err := o.buildTLSConfig(http3.NextProtoH3)
	if err != nil {
		return nil, nil, err
	}

	dialCtx, dialCancel := context.WithTimeout(sessCtx, 10*time.Second)
	defer dialCancel()

	var pktConn net.PacketConn
	if o.options.Detour != "" {
		pktConn, err = o.dialer.ListenPacket(dialCtx, M.SocksaddrFromNetIP(epAddr))
		if err != nil {
			return nil, nil, fmt.Errorf("detour listen UDP: %w", err)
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
		KeepAlivePeriod:      o.keepalive,
		HandshakeIdleTimeout: 8 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
	}
	if o.options.Detour != "" {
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

func (o *MASQUEOutbound) dialH2(sessCtx context.Context, epAddr netip.AddrPort) (*connectip.Conn, func(), error) {
	tlsCfg, err := o.buildTLSConfig(http2.NextProtoTLS)
	if err != nil {
		return nil, nil, err
	}

	h2tr := &http2.Transport{
		TLSClientConfig: tlsCfg,
		ReadIdleTimeout: o.keepalive,
		PingTimeout:     10 * time.Second,
		DialTLSContext: func(ctx context.Context, network, _ string, cfg *tls.Config) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()

			var rawConn net.Conn
			var dialErr error
			if o.options.Detour != "" {
				rawConn, dialErr = o.dialer.DialContext(dialCtx, N.NetworkTCP, M.SocksaddrFromNetIP(epAddr))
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
