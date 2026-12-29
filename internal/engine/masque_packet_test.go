package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// Swapping addresses and ports preserves the UDP and IPv4 checksums.
// These test packets have no IPv4 options or IPv6 extension headers.
func reflectUDP(packet []byte) bool {
	var offset, size int
	switch {
	case len(packet) >= 28 && packet[0] == 0x45 && packet[9] == 17:
		offset, size = 12, 4
	case len(packet) >= 48 && packet[0]>>4 == 6 && packet[6] == 17:
		offset, size = 8, 16
	default:
		return false
	}
	for i := offset; i < offset+size; i++ {
		packet[i], packet[i+size] = packet[i+size], packet[i]
	}
	udp := packet[offset+2*size:]
	udp[0], udp[1], udp[2], udp[3] = udp[2], udp[3], udp[0], udp[1]
	return true
}

func serveH2Echo(w http.ResponseWriter, r *http.Request) {
	echoH2(w, r, false)
}

func echoH2(w http.ResponseWriter, r *http.Request, once bool) {
	w.WriteHeader(http.StatusOK)
	flusher := w.(http.Flusher)
	flusher.Flush()
	parser := http3.NewCapsuleParser(r.Body)
	for {
		typ, payload, err := parser.Next()
		if err != nil || typ != 0 {
			return
		}
		packet, err := io.ReadAll(payload)
		if err != nil || !reflectUDP(packet) {
			return
		}
		if err := http3.WriteCapsule(quicvarint.NewWriter(w), typ, packet); err != nil {
			return
		}
		flusher.Flush()
		if once {
			return
		}
	}
}

func serveH3Echo(w http.ResponseWriter, r *http.Request) {
	conn, err := new(connectip.Proxy).Proxy(w, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetAllowAnyRoute(true)
	for {
		packet, err := conn.ReadPacketZeroCopy()
		if err != nil || !reflectUDP(packet) {
			return
		}
		if _, err := conn.WritePacket(packet); err != nil {
			return
		}
	}
}

// Bind TCP and UDP to the same local port, retrying if the selected TCP
// port is already in use by a UDP socket.
func localH2Peer(t *testing.T, serverTLS *tls.Config, handler http.HandlerFunc, closed chan<- struct{}) net.PacketConn {
	t.Helper()
	for range 8 {
		h2 := httptest.NewUnstartedServer(handler)
		pc, err := net.ListenPacket("udp4", h2.Listener.Addr().String())
		if err != nil {
			_ = h2.Listener.Close()
			continue
		}
		if closed != nil {
			h2.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					select {
					case closed <- struct{}{}:
					default:
					}
				}
			}
		}
		h2.TLS = serverTLS.Clone()
		h2.EnableHTTP2 = true
		h2.StartTLS()
		t.Cleanup(h2.Close)
		t.Cleanup(func() { _ = pc.Close() })
		return pc
	}
	t.Fatal("failed to bind a common TCP and UDP port")
	return nil
}

func localPacketTunnel(t *testing.T, handler, fallback http.HandlerFunc) *MASQUETunnel {
	t.Helper()
	tun, serverTLS := testTunnel(t)
	tun.cfg.LocalAddress = append(tun.cfg.LocalAddress, netip.MustParsePrefix("2001:db8::2/128"))

	var pc net.PacketConn
	var err error
	if fallback != nil {
		tun.cfg.FallbackH2 = true
		pc = localH2Peer(t, serverTLS, fallback, nil)
	} else {
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
	}
	if handler != nil {
		// Size the local peer independently so it can echo a full IP packet
		// even before path MTU discovery has run.
		h3 := &http3.Server{
			TLSConfig: serverTLS, EnableDatagrams: true, Handler: handler,
			QUICConfig: &quic.Config{InitialPacketSize: 1350, DisablePathMTUDiscovery: true},
		}
		go h3.Serve(pc)
		t.Cleanup(func() { _ = h3.Close() })
	}
	tun.cfg.ServerPort = pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if err := tun.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun
}

func TestTunnelPacketRoundTrip(t *testing.T) {
	for _, transport := range []string{"H3", "H2Fallback"} {
		t.Run(transport, func(t *testing.T) {
			handler := serveH3Echo
			var fallback http.HandlerFunc
			if transport == "H2Fallback" {
				handler, fallback = rejectCONNECT, serveH2Echo
			}
			tun := localPacketTunnel(t, handler, fallback)
			for _, target := range []struct {
				addr       string
				maxPayload int
			}{
				{"192.0.2.1:8000", 1280 - 28},
				{"[2001:db8::1]:8000", 1280 - 48},
			} {
				c, err := tun.DialContext(t.Context(), "udp", target.addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(8 * time.Second))
				buf := make([]byte, 1500)
				for i := range 24 {
					size := 1 + (i*211)%target.maxPayload
					if i == 0 {
						// A full packet must make it through on a cold connection.
						size = target.maxPayload
					}
					payload := bytes.Repeat([]byte{byte(i + 1)}, size)
					if _, err := c.Write(payload); err != nil {
						t.Fatal(err)
					}
					n, err := c.Read(buf)
					if err != nil || !bytes.Equal(buf[:n], payload) {
						t.Fatalf("%s datagram %d: got %d bytes, want %d, error %v", target.addr, i, n, len(payload), err)
					}
				}
			}
		})
	}
}

func TestTunnelFallsBackOnStalledCONNECT(t *testing.T) {
	// QUIC and TLS complete normally, but the peer never answers CONNECT.
	canceled := make(chan struct{})
	tun := localPacketTunnel(t, func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(canceled)
	}, serveH2Echo)
	c, err := tun.DialContext(t.Context(), "udp", "192.0.2.1:8000")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "first"); err != nil {
		t.Fatal(err)
	}
	var buf [32]byte
	if n, err := c.Read(buf[:]); err != nil || string(buf[:n]) != "first" {
		t.Fatalf("stalled CONNECT fallback: got %q, %v", buf[:n], err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("stalled H3 request outlived fallback")
	}
}

func TestTunnelSkipsOversizedPacket(t *testing.T) {
	var opened atomic.Int32
	tun := localPacketTunnel(t, func(w http.ResponseWriter, r *http.Request) {
		opened.Add(1)
		serveH3Echo(w, r)
	}, nil)
	c, err := tun.DialContext(t.Context(), "udp", "192.0.2.1:8000")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	for _, payload := range []string{"cold", "connected"} {
		// A single packet outside the link MTU must not stop the maintenance
		// loop or force an established session to reconnect.
		tun.stack.outbound <- stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(make([]byte, masqueMTU+1)),
		})
		if _, err := io.WriteString(c, payload); err != nil {
			t.Fatal(err)
		}
		var buf [32]byte
		n, err := c.Read(buf[:])
		if err != nil || string(buf[:n]) != payload {
			t.Fatalf("%s: got %q, %v", payload, buf[:n], err)
		}
	}
	if n := opened.Load(); n != 1 {
		t.Fatalf("opened %d CONNECT sessions, want 1", n)
	}
}

func TestTunnelFallsBackOnSilentUDP(t *testing.T) {
	// The UDP port is bound but never responds. TCP serves CONNECT-IP on
	// the same port. Preserve the first packet within a normal probe budget.
	tun, serverTLS := testTunnel(t)
	closed := make(chan struct{}, 1)
	var requests atomic.Int32
	pc := localH2Peer(t, serverTLS, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		echoH2(w, r, true)
	}, closed)
	tun.cfg.FallbackH2 = true
	tun.cfg.ServerPort = pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if err := tun.Start(); err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	c, err := tun.DialContext(t.Context(), "udp", "192.0.2.1:8000")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var buf [128]byte
	for i, payload := range []string{"first datagram", "reconnected", "again"} {
		start := time.Now()
		_ = c.SetDeadline(start.Add(5 * time.Second))
		if _, err := io.WriteString(c, payload); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf[:])
		if err != nil || string(buf[:n]) != payload {
			t.Fatalf("silent UDP fallback %d got %q, %v", i, buf[:n], err)
		}
		elapsed := time.Since(start)
		t.Logf("datagram %d after %v", i, elapsed)
		if i > 0 && elapsed >= 2*time.Second {
			t.Fatalf("reconnect waited for silent UDP again: %v", elapsed)
		}
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("client did not release the ended H2 session")
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := c.Read(buf[:]); err == nil || n != 0 || requests.Load() != 3 {
		t.Fatalf("unexpected duplicate payload %q", buf[:n])
	}
}

func TestReconnectReturnsToHTTP3(t *testing.T) {
	tun, serverTLS := testTunnel(t)
	tun.cfg.FallbackH2 = true
	var attempts atomic.Int32
	pc := localH2Peer(t, serverTLS, func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}, nil)
	h3 := &http3.Server{TLSConfig: serverTLS, EnableDatagrams: true, Handler: http.HandlerFunc(serveH3Echo)}
	go h3.Serve(pc)
	defer h3.Close()
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, tc := range []struct {
		name     string
		endpoint netip.AddrPort
		expiry   time.Duration
		wantH2   int32
	}{
		{"TCP rejected", addr, time.Minute, 1},
		{"expired", addr, -time.Second, 0},
		{"changed endpoint", netip.MustParseAddrPort("192.0.2.1:443"), time.Minute, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts.Store(0)
			tun.h2Endpoint = tc.endpoint
			tun.retryH3At = time.Now().Add(tc.expiry)
			conn, protocol, cleanup, err := tun.dialTunnel(t.Context(), addr)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			defer conn.Close()
			if protocol != "HTTP/3" || attempts.Load() != tc.wantH2 || tun.h2Endpoint.IsValid() {
				t.Fatalf("transport %s, H2 attempts %d, remembered endpoint %v", protocol, attempts.Load(), tun.h2Endpoint)
			}
		})
	}
}

// Run both ends of a TCP stream in userspace and pass the IP packets through
// a local H3 CONNECT-IP server. A FIN on the client must still allow a reply.
func TestProxyThroughLocalH3Tunnel(t *testing.T) {
	for _, network := range []string{"IPv4", "IPv6Fallback"} {
		t.Run(network, func(t *testing.T) { testProxyTCP(t, network == "IPv6Fallback") })
	}
}

func testProxyTCP(t *testing.T, ipv6 bool) {
	addr := netip.MustParsePrefix("192.0.2.1/32")
	network := tcpip.NetworkProtocolNumber(header.IPv4ProtocolNumber)
	host := addr.Addr().String()
	if ipv6 {
		addr = netip.MustParsePrefix("2001:db8::1/128")
		network = header.IPv6ProtocolNumber
		host = "backend.test"
	}
	remote, err := newMASQUEStack([]netip.Prefix{addr}, masqueMTU)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	ln, err := gonet.ListenTCP(remote.ipStack, tcpip.FullAddress{NIC: masqueNICID, Port: 8080}, network)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	deadline := time.Now().Add(10 * time.Second)
	const size = 40 << 10
	payload := bytes.Repeat([]byte("echo"), size/4)
	finished := make(chan error, 1)
	go func() {
		peer, err := ln.Accept()
		if err == nil {
			defer peer.Close()
			_ = peer.SetDeadline(deadline)
			var got []byte
			got, err = io.ReadAll(io.LimitReader(peer, size+1))
			if err == nil {
				_, err = peer.Write(got)
			}
		}
		finished <- err
	}()

	tun := localPacketTunnel(t, serveH3Stack(remote), nil)
	if ipv6 {
		if err := tun.ensureStack(t.Context()); err != nil {
			t.Fatal(err)
		}
		// The first address has no listener. Only the IPv6 endpoint can
		// complete the handshake and receive the CONNECT payload.
		tun.resolver.cacheAddrs(host, []netip.Addr{netip.MustParseAddr("192.0.2.99"), addr.Addr()}, dnsCacheTTL)
	}
	bal, err := NewBalancer([]Outbound{tun}, BalancerConfig{Mode: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	defer bal.Close()
	proxy, err := startProxyServer("test", "127.0.0.1:0", proxyProtocolMixed, "", "", bal)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	c, err := net.DialTimeout("tcp", proxy.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	// Pipeline the first bytes with CONNECT to exercise buffered reads.
	if _, err := io.WriteString(c, "CONNECT "+host+":8080 HTTP/1.1\r\nHost: "+host+":8080\r\n\r\n"+string(payload[:16])); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	if _, err := c.Write(payload[16:]); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(br)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo: %d bytes returned, %v", len(got), err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func rejectCONNECT(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusServiceUnavailable)
}

func serveH3Stack(remote *masqueStack) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, err := new(connectip.Proxy).Proxy(w, nil)
		if err != nil {
			return
		}
		conn.SetAllowAnyRoute(true)
		peer := &MASQUETunnel{stack: remote}
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer cancel()
			_, _ = peer.receivePackets(conn)
		}()
		buf := make([]byte, 2048)
		if n, err := remote.ReadPacket(ctx, buf[packetHeadroom:]); err == nil {
			_ = peer.sendPackets(ctx, conn, buf, n)
		}
		_ = conn.Close()
		<-done
	}

}

func serveH2Stack(remote *masqueStack) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		flush := w.(http.Flusher).Flush
		flush()
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer cancel()
			parser := http3.NewCapsuleParser(r.Body)
			for {
				typ, payload, err := parser.Next()
				if err != nil || typ != 0 {
					return
				}
				packet, err := io.ReadAll(payload)
				if err != nil {
					return
				}
				remote.DeliverPacket(packet)
			}
		}()
		defer func() {
			_ = r.Body.Close()
			<-done
		}()
		buf := make([]byte, masqueMTU)
		writer := quicvarint.NewWriter(w)
		for {
			n, err := remote.ReadPacket(ctx, buf)
			if err != nil || http3.WriteCapsule(writer, 0, buf[:n]) != nil {
				return
			}
			flush()
		}
	}
}

// Exercise the application TLS handshake, connection reuse, and simultaneous
// uploads and downloads through both outer CONNECT-IP transports.
func TestTunnelHTTPS(t *testing.T) {
	for _, transport := range []string{"H3", "H2Fallback"} {
		t.Run(transport, func(t *testing.T) {
			origin := netip.MustParsePrefix("192.0.2.1/32")
			remote, err := newMASQUEStack([]netip.Prefix{origin}, masqueMTU)
			if err != nil {
				t.Fatal(err)
			}
			defer remote.Close()
			ln, err := gonet.ListenTCP(remote.ipStack, tcpip.FullAddress{NIC: masqueNICID, Port: 443}, header.IPv4ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			var opened atomic.Int32
			download := bytes.Repeat([]byte("response"), 12<<10)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					// An HTTP/1 server may drain the remaining request body
					// when it flushes the first chunk of the response.
					body, err := io.ReadAll(r.Body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					_, _ = w.Write(body)
					return
				}
				_, _ = w.Write(download)
			}))
			_ = srv.Listener.Close()
			srv.Listener = ln
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					opened.Add(1)
				}
			}
			srv.StartTLS()
			defer srv.Close()
			handler := serveH3Stack(remote)
			var fallback http.HandlerFunc
			if transport == "H2Fallback" {
				handler, fallback = rejectCONNECT, serveH2Stack(remote)
			}
			tun := localPacketTunnel(t, handler, fallback)
			if err := tun.ensureStack(t.Context()); err != nil {
				t.Fatal(err)
			}
			tun.resolver.cacheAddrs("secure.example.com", []netip.Addr{origin.Addr()}, dnsCacheTTL)
			pool := x509.NewCertPool()
			pool.AddCert(srv.Certificate())
			tr := tun.HTTPTransport()
			tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
			defer client.CloseIdleConnections()
			const target = "https://secure.example.com/"
			request := func(id int) {
				var resp *http.Response
				var err error
				want := download
				if id == 0 {
					resp, err = client.Get(target)
				} else {
					want = bytes.Repeat([]byte{byte(id)}, 64<<10)
					resp, err = client.Post(target, "application/octet-stream", bytes.NewReader(want))
				}
				if err != nil {
					t.Error(err)
					return
				}
				defer resp.Body.Close()
				got, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
					t.Errorf("request %d: status=%d, received %d/%d bytes, error %v", id, resp.StatusCode, len(got), len(want), err)
				}
			}
			request(0)
			request(1)
			if n := opened.Load(); n != 1 {
				t.Fatalf("expected one reused HTTPS connection, got %d", n)
			}
			var wg sync.WaitGroup
			for i := range 4 {
				wg.Go(func() { request(i) })
			}
			wg.Wait()
		})
	}
}
