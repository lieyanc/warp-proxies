package engine

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type proxyProtocol int

const (
	proxyProtocolSOCKS5 proxyProtocol = iota
	proxyProtocolMixed                // HTTP/HTTPS proxy with automatic SOCKS5 detection
)

const (
	socksVersion5 = 0x05

	socksAuthNone     = 0x00
	socksAuthPassword = 0x02
	socksAuthNoAccept = 0xFF

	socksCmdConnect      = 0x01
	socksCmdUDPAssociate = 0x03

	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04

	socksRepSucceeded        = 0x00
	socksRepGeneralFailure   = 0x01
	socksRepHostUnreachable  = 0x04
	socksRepConnRefused      = 0x05
	socksRepCmdNotSupported  = 0x07
	socksRepAtypNotSupported = 0x08

	proxyDialTimeout     = 30 * time.Second
	proxyHeaderTimeout   = 30 * time.Second
	proxyMaxHeaderBytes  = 64 << 10
	proxyBodyIdleTimeout = 2 * time.Minute
)

type proxyAuth struct {
	user string
	pass string
}

func (a proxyAuth) enabled() bool { return a.user != "" }

func (a proxyAuth) verify(user, pass string) bool {
	if !a.enabled() {
		return true
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.user)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(a.pass)) == 1
	return uOK && pOK
}

// ProxyServer serves SOCKS5 or HTTP/HTTPS (Mixed) proxy connections over a Balancer.
type ProxyServer struct {
	name     string
	proto    proxyProtocol
	auth     proxyAuth
	balancer *Balancer
	ln       net.Listener

	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newProxyServer(name string, ln net.Listener, proto proxyProtocol, user, pass string, balancer *Balancer) *ProxyServer {
	ctx, cancel := context.WithCancel(context.Background())
	s := &ProxyServer{
		name:     name,
		proto:    proto,
		auth:     proxyAuth{user: user, pass: pass},
		balancer: balancer,
		ln:       ln,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()

	slog.Info("proxy listener started", "name", name, "addr", ln.Addr().String())
	return s
}

func (s *ProxyServer) Addr() net.Addr { return s.ln.Addr() }

func (s *ProxyServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.cancel()
		err = s.ln.Close()
		s.mu.Lock()
		conns := s.conns
		s.conns = nil
		s.mu.Unlock()
		for c := range conns {
			_ = c.SetDeadline(time.Now())
			_ = c.Close()
		}
		s.wg.Wait()
	})
	return err
}

func (s *ProxyServer) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *ProxyServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *ProxyServer) acceptLoop() {
	defer s.wg.Done()
	var retry time.Duration
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Back off on persistent failures such as descriptor exhaustion.
			retry = min(time.Second, max(5*time.Millisecond, 2*retry))
			slog.Debug("proxy accept error", "name", s.name, "err", err, "retry", retry)
			if !sleepContext(s.ctx, retry) {
				return
			}
			continue
		}
		retry = 0

		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *ProxyServer) handleConn(conn net.Conn) {
	input := &io.LimitedReader{R: conn, N: math.MaxInt64}
	br := bufio.NewReaderSize(input, 8192)
	bconn := &bufferedConn{Conn: conn, r: br}

	switch s.proto {
	case proxyProtocolSOCKS5:
		s.serveSOCKS5(bconn, br)
	case proxyProtocolMixed:
		_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		first, err := br.Peek(1)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}
		if first[0] == socksVersion5 {
			s.serveSOCKS5(bconn, br)
			return
		}
		s.serveHTTP(bconn, input)
	}
}

// ── SOCKS5 (RFC 1928 / RFC 1929) ─────────────────────────────────────────────

func (s *ProxyServer) serveSOCKS5(conn *bufferedConn, br *bufio.Reader) {
	_ = conn.SetDeadline(time.Now().Add(proxyHeaderTimeout))

	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	wantMethod := byte(socksAuthNone)
	if s.auth.enabled() {
		wantMethod = socksAuthPassword
	}
	if !bytesContains(methods, wantMethod) {
		_, _ = conn.Write([]byte{socksVersion5, socksAuthNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socksVersion5, wantMethod}); err != nil {
		return
	}

	if wantMethod == socksAuthPassword {
		if !s.handleSOCKS5PasswordAuth(conn, br) {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socksVersion5 {
		return
	}

	cmd := reqHdr[1]
	atyp := reqHdr[3]
	host, port, err := readSOCKS5Addr(br, atyp)
	if err != nil {
		_ = writeSOCKS5Reply(conn, socksRepAtypNotSupported, netip.AddrPort{})
		return
	}

	// Handshake finished; clear handshake deadline before tunneling.
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case socksCmdConnect:
		s.handleSOCKS5Connect(conn, host, port)
	case socksCmdUDPAssociate:
		s.handleSOCKS5UDPAssociate(conn)
	default:
		_ = writeSOCKS5Reply(conn, socksRepCmdNotSupported, netip.AddrPort{})
	}
}

func (s *ProxyServer) handleSOCKS5PasswordAuth(conn net.Conn, br *bufio.Reader) bool {
	ver, err := br.ReadByte()
	if err != nil || ver != 0x01 {
		return false
	}
	uLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	userBuf := make([]byte, uLen)
	if _, err := io.ReadFull(br, userBuf); err != nil {
		return false
	}
	pLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	passBuf := make([]byte, pLen)
	if _, err := io.ReadFull(br, passBuf); err != nil {
		return false
	}
	if !s.auth.verify(string(userBuf), string(passBuf)) {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err = conn.Write([]byte{0x01, 0x00})
	return err == nil
}

func (s *ProxyServer) handleSOCKS5Connect(conn *bufferedConn, host string, port uint16) {
	out, err := s.balancer.Pick()
	if err != nil {
		_ = writeSOCKS5Reply(conn, socksRepGeneralFailure, netip.AddrPort{})
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialCtx, cancel := context.WithTimeout(s.ctx, proxyDialTimeout)
	upstream, err := out.DialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		slog.Debug("socks5 dial failed", "tag", out.Tag(), "target", target, "err", err)
		_ = writeSOCKS5Reply(conn, socksErrorCode(err), netip.AddrPort{})
		return
	}
	defer upstream.Close()
	if !s.trackConn(upstream) {
		return
	}
	defer s.untrackConn(upstream)

	var bound netip.AddrPort
	if ta, ok := upstream.LocalAddr().(*net.TCPAddr); ok && ta != nil {
		bound = ta.AddrPort()
	}
	if err := writeSOCKS5Reply(conn, socksRepSucceeded, bound); err != nil {
		return
	}

	relay(conn, upstream)
}

func (s *ProxyServer) handleSOCKS5UDPAssociate(ctrlConn net.Conn) {
	out, err := s.balancer.Pick()
	if err != nil {
		_ = writeSOCKS5Reply(ctrlConn, socksRepGeneralFailure, netip.AddrPort{})
		return
	}

	bindIP := net.IPv4(127, 0, 0, 1)
	if la, ok := ctrlConn.LocalAddr().(*net.TCPAddr); ok && la != nil && la.IP != nil {
		bindIP = la.IP
	}
	localUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(ctrlConn, socksRepGeneralFailure, netip.AddrPort{})
		return
	}
	defer localUDP.Close()

	localAP := localUDP.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := writeSOCKS5Reply(ctrlConn, socksRepSucceeded, localAP); err != nil {
		return
	}

	relayCtx, relayCancel := context.WithCancel(s.ctx)
	var wg sync.WaitGroup
	defer func() {
		relayCancel()
		_ = ctrlConn.Close()
		wg.Wait()
	}()

	// The control stream owns the lifetime of all three packet sockets. A
	// blocked upstream WriteTo must also be interrupted on cancellation.
	context.AfterFunc(relayCtx, func() { _ = localUDP.Close() })
	wg.Go(func() {
		defer relayCancel()
		var buf [64]byte
		for {
			if _, err := ctrlConn.Read(buf[:]); err != nil {
				return
			}
		}
	})
	var (
		clientMu   sync.RWMutex
		clientAddr netip.AddrPort
		clientIP   netip.Addr
		upV4, upV6 net.PacketConn
	)
	if remote, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && remote != nil {
		clientIP = remote.AddrPort().Addr().Unmap()
	}

	getUpstream := func(target netip.AddrPort) (net.PacketConn, error) {
		slot := &upV4
		if target.Addr().Is6() {
			slot = &upV6
		}
		if *slot != nil {
			return *slot, nil
		}
		pc, err := out.ListenPacket(relayCtx, target)
		if err != nil {
			return nil, err
		}
		*slot = pc
		context.AfterFunc(relayCtx, func() {
			_ = pc.SetDeadline(time.Now())
			_ = pc.Close()
		})
		wg.Go(func() {
			defer relayCancel()
			buf := make([]byte, udpHeadroom+65535)
			for {
				n, raddr, err := pc.ReadFrom(buf[udpHeadroom:])
				if err != nil {
					return
				}
				src, ok := raddr.(*net.UDPAddr)
				if !ok || src == nil {
					continue
				}
				pkt := prependSOCKS5UDP(src.AddrPort(), buf[:udpHeadroom+n])
				if len(pkt) > 0 {
					clientMu.RLock()
					dst := clientAddr
					clientMu.RUnlock()
					_, _ = localUDP.WriteToUDPAddrPort(pkt, dst)
				}
			}
		})
		return pc, nil
	}

	var prevTarget netip.AddrPort
	var udpTarget *net.UDPAddr
	buf := make([]byte, 65535)
	for {
		n, src, err := localUDP.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if clientIP.IsValid() && src.Addr().Unmap() != clientIP {
			continue
		}
		dest, payload, err := decodeSOCKS5UDP(buf[:n])
		if err != nil {
			continue
		}
		if dest.domain != "" {
			resolveCtx, cancel := context.WithTimeout(relayCtx, 5*time.Second)
			addrs, resolveErr := out.ResolveHost(resolveCtx, dest.domain)
			cancel()
			if resolveErr != nil || len(addrs) == 0 {
				continue
			}
			dest.ip = addrs[0]
		}
		target := netip.AddrPortFrom(dest.ip.Unmap(), dest.port)
		if !target.IsValid() {
			continue
		}

		clientMu.Lock()
		clientAddr = src
		clientMu.Unlock()
		pc, err := getUpstream(target)
		if err != nil {
			continue
		}
		if target != prevTarget {
			udpTarget = net.UDPAddrFromAddrPort(target)
			prevTarget = target
		}
		_, _ = pc.WriteTo(payload, udpTarget)
	}
}

func readSOCKS5Addr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case socksAtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(ip).String()
	case socksAtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(ip).String()
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	default:
		return "", 0, fmt.Errorf("unsupported socks5 atyp %d", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, bound netip.AddrPort) error {
	if !bound.IsValid() {
		bound = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	// The address and port have the same layout in both reply formats.
	resp := prependSOCKS5UDP(bound, make([]byte, udpHeadroom))
	resp[0], resp[1] = socksVersion5, rep
	_, err := w.Write(resp)
	return err
}

type socks5UDPDestination struct {
	ip     netip.Addr
	domain string
	port   uint16
}

func decodeSOCKS5UDP(pkt []byte) (socks5UDPDestination, []byte, error) {
	var dest socks5UDPDestination
	if len(pkt) < 4 || pkt[0] != 0 || pkt[1] != 0 {
		return dest, nil, errors.New("invalid udp header")
	}
	if pkt[2] != 0 {
		return dest, nil, errors.New("udp fragmentation not supported")
	}
	pos := 4
	switch pkt[3] {
	case socksAtypIPv4, socksAtypIPv6:
		size := 4
		if pkt[3] == socksAtypIPv6 {
			size = 16
		}
		if len(pkt) < pos+size+2 {
			return dest, nil, errors.New("short udp address")
		}
		dest.ip, _ = netip.AddrFromSlice(pkt[pos : pos+size])
		pos += size
	case socksAtypDomain:
		if len(pkt) < pos+1 || pkt[pos] == 0 {
			return dest, nil, errors.New("missing udp domain")
		}
		dlen := int(pkt[pos])
		pos++
		if len(pkt) < pos+dlen+2 {
			return dest, nil, errors.New("short domain udp packet")
		}
		dest.domain = string(pkt[pos : pos+dlen])
		pos += dlen
	default:
		return dest, nil, errors.New("unsupported udp atyp")
	}
	dest.port = binary.BigEndian.Uint16(pkt[pos : pos+2])
	return dest, pkt[pos+2:], nil
}

// Reserve room for the largest SOCKS5 reply (IPv6), then write the header
// backwards from the payload boundary without copying the datagram.
const udpHeadroom = 4 + 16 + 2

func prependSOCKS5UDP(src netip.AddrPort, buf []byte) []byte {
	if !src.IsValid() || len(buf) < udpHeadroom {
		return nil
	}
	addr := src.Addr().Unmap()
	out := buf[udpHeadroom-(4+addr.BitLen()/8+2):]
	out[0], out[1], out[2] = 0, 0, 0
	if addr.Is4() {
		out[3] = socksAtypIPv4
	} else {
		out[3] = socksAtypIPv6
	}
	copy(out[4:], addr.AsSlice())
	binary.BigEndian.PutUint16(buf[udpHeadroom-2:], src.Port())
	return out
}

func socksErrorCode(err error) byte {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return socksRepConnRefused
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return socksRepHostUnreachable
	}
	return socksRepGeneralFailure
}

// ── HTTP / HTTPS Proxy (RFC 9110 / RFC 9112) ─────────────────────────────────

func (s *ProxyServer) serveHTTP(conn *bufferedConn, input *io.LimitedReader) {
	for {
		_ = conn.SetDeadline(time.Now().Add(proxyHeaderTimeout))
		// Count any pipelined header bytes already buffered by the last read.
		input.N = int64(proxyMaxHeaderBytes - conn.r.Buffered())
		req, err := http.ReadRequest(conn.r)
		if err != nil {
			if input.N == 0 {
				_, _ = io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			}
			return
		}
		input.N = math.MaxInt64

		// ReadRequest's Body.Close drains the entire body. Rejected requests
		// close the client connection, so do not wait for an unsent upload.
		if s.auth.enabled() && !s.checkHTTPProxyAuth(req) {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"warp-proxies\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if req.Method == http.MethodConnect {
			if req.Body != http.NoBody {
				_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
			_ = conn.SetDeadline(time.Time{})
			s.handleHTTPConnect(conn, req)
			return
		}

		if req.Body != http.NoBody {
			if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
				if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
					return
				}
				req.Header.Del("Expect")
			}
			req.Body = &proxyRequestBody{ReadCloser: req.Body, conn: conn}
		}
		_ = conn.SetDeadline(time.Time{})
		keepAlive := s.handleHTTPForward(conn, req)
		if err := req.Body.Close(); err != nil || !keepAlive {
			return
		}
	}
}

// A transport may close a request body asynchronously, even while a read is
// blocked. Interrupt that read before draining, and finish Close before reusing
// the buffered reader for another request.
type proxyRequestBody struct {
	io.ReadCloser
	conn   net.Conn
	mu     sync.Mutex
	closed bool
	err    error
}

func (b *proxyRequestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return 0, net.ErrClosed
	}
	_ = b.conn.SetReadDeadline(time.Now().Add(proxyBodyIdleTimeout))
	b.mu.Unlock()
	return b.ReadCloser.Read(p)
}

func (b *proxyRequestBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		_ = b.conn.SetReadDeadline(time.Now())
		b.err = b.ReadCloser.Close()
	}
	return b.err
}

type proxyResponseWriter struct{ net.Conn }

func (w proxyResponseWriter) Write(p []byte) (int, error) {
	_ = w.SetWriteDeadline(time.Now().Add(proxyBodyIdleTimeout))
	return w.Conn.Write(p)
}

func (s *ProxyServer) checkHTTPProxyAuth(req *http.Request) bool {
	hdr := req.Header.Get("Proxy-Authorization")
	const prefix = "Basic "
	if len(hdr) < len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	return s.auth.verify(user, pass)
}

func (s *ProxyServer) handleHTTPConnect(conn *bufferedConn, req *http.Request) {
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}

	out, err := s.balancer.Pick()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	dialCtx, cancel := context.WithTimeout(s.ctx, proxyDialTimeout)
	upstream, err := out.DialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		slog.Debug("http connect dial failed", "tag", out.Tag(), "target", target, "err", err)
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()
	if !s.trackConn(upstream) {
		return
	}
	defer s.untrackConn(upstream)

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	relay(conn, upstream)
}

func (s *ProxyServer) handleHTTPForward(conn net.Conn, req *http.Request) bool {
	conn = proxyResponseWriter{conn}
	out, err := s.balancer.Pick()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}

	outReq := req.WithContext(s.ctx)
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = outReq.Host
	}
	stripHopByHopHeaders(outReq.Header)

	resp, err := out.HTTPTransport().RoundTrip(outReq)
	if err != nil {
		slog.Debug("http forward failed", "tag", out.Tag(), "url", outReq.URL.String(), "err", err)
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	if req.Close {
		resp.Close = true
	}
	if err := resp.Write(conn); err != nil {
		return false
	}
	return !req.Close && !resp.Close
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	for _, field := range h["Connection"] {
		for _, token := range strings.Split(field, ",") {
			if name := strings.TrimSpace(token); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		if k == "Transfer-Encoding" {
			// Let Go's http.Response.Write manage chunked transfer encoding cleanly.
			continue
		}
		h.Del(k)
	}
}

// ── Helpers ──────────────────────────────────────────────────────────────────

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.r.Buffered() > 0 {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}

func tryCloseWrite(c net.Conn) bool {
	if bc, ok := c.(*bufferedConn); ok {
		c = bc.Conn
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

var relayBuffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

func copyHalf(dst, src net.Conn) {
	buf := relayBuffers.Get().(*[32 << 10]byte)
	_, err := io.CopyBuffer(dst, src, buf[:])
	relayBuffers.Put(buf)
	if err != nil {
		// A failed write can leave the reverse pump blocked on either end.
		_ = src.Close()
		_ = dst.Close()
		return
	}
	if !tryCloseWrite(dst) {
		_ = dst.Close()
	}
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() { copyHalf(b, a) })
	copyHalf(a, b)
	wg.Wait()
}

func bytesContains(haystack []byte, needle byte) bool {
	for _, b := range haystack {
		if b == needle {
			return true
		}
	}
	return false
}
