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

	proxyDialTimeout   = 30 * time.Second
	proxyHeaderTimeout = 30 * time.Second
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

func startProxyServer(name, listenAddr string, proto proxyProtocol, user, pass string, balancer *Balancer) (*ProxyServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s on %s: %w", name, listenAddr, err)
	}
	return newProxyServer(name, ln, proto, user, pass, balancer), nil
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
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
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
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Debug("proxy accept error", "name", s.name, "err", err)
			continue
		}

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
	br := bufio.NewReaderSize(conn, 8192)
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
		s.serveHTTP(bconn, br)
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
	defer relayCancel()

	// Close the UDP socket as soon as the TCP control connection closes.
	go func() {
		defer relayCancel()
		var buf [64]byte
		for {
			if _, err := ctrlConn.Read(buf[:]); err != nil {
				return
			}
		}
	}()
	go func() {
		<-relayCtx.Done()
		_ = localUDP.Close()
	}()

	var (
		clientMu   sync.RWMutex
		clientAddr *net.UDPAddr
		upMu       sync.Mutex
		upV4       net.PacketConn
		upV6       net.PacketConn
		upWG       sync.WaitGroup
	)
	defer func() {
		upMu.Lock()
		if upV4 != nil {
			_ = upV4.Close()
		}
		if upV6 != nil {
			_ = upV6.Close()
		}
		upMu.Unlock()
		upWG.Wait()
	}()

	getUpstream := func(target netip.AddrPort) (net.PacketConn, error) {
		isV6 := target.Addr().Unmap().Is6()
		upMu.Lock()
		defer upMu.Unlock()
		if isV6 && upV6 != nil {
			return upV6, nil
		}
		if !isV6 && upV4 != nil {
			return upV4, nil
		}
		pc, err := out.ListenPacket(relayCtx, target)
		if err != nil {
			return nil, err
		}
		if isV6 {
			upV6 = pc
		} else {
			upV4 = pc
		}
		upWG.Add(1)
		go func(upstream net.PacketConn) {
			defer upWG.Done()
			buf := make([]byte, 65535)
			for {
				n, raddr, readErr := upstream.ReadFrom(buf)
				if readErr != nil {
					return
				}
				clientMu.RLock()
				dst := clientAddr
				clientMu.RUnlock()
				if dst == nil {
					continue
				}
				udpSrc, ok := raddr.(*net.UDPAddr)
				if !ok || udpSrc == nil {
					continue
				}
				pkt := encodeSOCKS5UDP(udpSrc.AddrPort(), buf[:n])
				if len(pkt) > 0 {
					_, _ = localUDP.WriteToUDP(pkt, dst)
				}
			}
		}(pc)
		return pc, nil
	}

	buf := make([]byte, 65535)
	for {
		n, src, err := localUDP.ReadFromUDP(buf)
		if err != nil {
			return
		}
		host, port, payload, err := decodeSOCKS5UDP(buf[:n])
		if err != nil {
			continue
		}

		clientMu.Lock()
		clientAddr = src
		clientMu.Unlock()

		var dstAddr netip.Addr
		if parsed, err := netip.ParseAddr(host); err == nil {
			dstAddr = parsed.Unmap()
		} else {
			resolveCtx, cancel := context.WithTimeout(relayCtx, 5*time.Second)
			addrs, resolveErr := out.ResolveHost(resolveCtx, host)
			cancel()
			if resolveErr != nil || len(addrs) == 0 {
				continue
			}
			dstAddr = addrs[0]
		}

		target := netip.AddrPortFrom(dstAddr, port)
		pc, err := getUpstream(target)
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(payload, net.UDPAddrFromAddrPort(target))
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
	var resp []byte
	if bound.IsValid() {
		addr := bound.Addr().Unmap()
		if addr.Is4() {
			ip4 := addr.As4()
			resp = make([]byte, 0, 10)
			resp = append(resp, socksVersion5, rep, 0x00, socksAtypIPv4)
			resp = append(resp, ip4[:]...)
			resp = binary.BigEndian.AppendUint16(resp, bound.Port())
		} else {
			ip6 := addr.As16()
			resp = make([]byte, 0, 22)
			resp = append(resp, socksVersion5, rep, 0x00, socksAtypIPv6)
			resp = append(resp, ip6[:]...)
			resp = binary.BigEndian.AppendUint16(resp, bound.Port())
		}
	} else {
		resp = []byte{socksVersion5, rep, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	_, err := w.Write(resp)
	return err
}

func decodeSOCKS5UDP(pkt []byte) (string, uint16, []byte, error) {
	if len(pkt) < 4 {
		return "", 0, nil, errors.New("short udp packet")
	}
	if pkt[2] != 0x00 {
		return "", 0, nil, errors.New("udp fragmentation not supported")
	}
	atyp := pkt[3]
	pos := 4
	var host string
	switch atyp {
	case socksAtypIPv4:
		if len(pkt) < pos+4+2 {
			return "", 0, nil, errors.New("short ipv4 udp header")
		}
		host = netip.AddrFrom4([4]byte(pkt[pos : pos+4])).String()
		pos += 4
	case socksAtypIPv6:
		if len(pkt) < pos+16+2 {
			return "", 0, nil, errors.New("short ipv6 udp header")
		}
		host = netip.AddrFrom16([16]byte(pkt[pos : pos+16])).String()
		pos += 16
	case socksAtypDomain:
		if len(pkt) < pos+1 {
			return "", 0, nil, errors.New("short domain udp header")
		}
		dlen := int(pkt[pos])
		pos++
		if len(pkt) < pos+dlen+2 {
			return "", 0, nil, errors.New("short domain udp packet")
		}
		host = string(pkt[pos : pos+dlen])
		pos += dlen
	default:
		return "", 0, nil, errors.New("unsupported udp atyp")
	}
	port := binary.BigEndian.Uint16(pkt[pos : pos+2])
	pos += 2
	return host, port, pkt[pos:], nil
}

func encodeSOCKS5UDP(src netip.AddrPort, payload []byte) []byte {
	if !src.IsValid() {
		return nil
	}
	addr := src.Addr().Unmap()
	var out []byte
	if addr.Is4() {
		ip4 := addr.As4()
		out = make([]byte, 0, 10+len(payload))
		out = append(out, 0x00, 0x00, 0x00, socksAtypIPv4)
		out = append(out, ip4[:]...)
	} else {
		ip6 := addr.As16()
		out = make([]byte, 0, 22+len(payload))
		out = append(out, 0x00, 0x00, 0x00, socksAtypIPv6)
		out = append(out, ip6[:]...)
	}
	out = binary.BigEndian.AppendUint16(out, src.Port())
	out = append(out, payload...)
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

func (s *ProxyServer) serveHTTP(conn *bufferedConn, br *bufio.Reader) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
		req, err := http.ReadRequest(br)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil {
			return
		}

		if s.auth.enabled() && !s.checkHTTPProxyAuth(req) {
			_ = req.Body.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"warp-proxies\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}

		if req.Method == http.MethodConnect {
			_ = req.Body.Close()
			s.handleHTTPConnect(conn, req)
			return
		}

		keepAlive := s.handleHTTPForward(conn, req)
		_ = req.Body.Close()
		if !keepAlive {
			return
		}
	}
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

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	relay(conn, upstream)
}

func (s *ProxyServer) handleHTTPForward(conn net.Conn, req *http.Request) bool {
	out, err := s.balancer.Pick()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}

	outReq := req.Clone(s.ctx)
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = outReq.Host
	}
	stripHopByHopHeaders(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")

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

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = dst.Close()
			return
		}
		if !tryCloseWrite(dst) {
			_ = dst.Close()
		}
	}

	go copyHalf(b, a)
	go copyHalf(a, b)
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
