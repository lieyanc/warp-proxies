package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/quic-go/quic-go/http3"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

func testTunnel(t *testing.T) (*MASQUETunnel, *tls.Config) {
	t.Helper()
	kp, err := warp.GenerateECKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tun, err := NewMASQUETunnel(MASQUETunnelConfig{
		PrivateKey: kp.PrivateKeyBase64, PeerPublicKey: kp.PublicKeyBase64,
		LocalAddress: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Server:       "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	cert, err := warp.GenerateSelfSignedCert(tun.privKey)
	if err != nil {
		t.Fatal(err)
	}
	return tun, &tls.Config{Certificates: []tls.Certificate{{Certificate: cert, PrivateKey: tun.privKey}}}
}

func TestTunnelLazyStartAndClose(t *testing.T) {
	tun, _ := testTunnel(t)
	if err := tun.Start(); err != nil {
		t.Fatal(err)
	}
	if tun.stack != nil || tun.loopDone != nil {
		t.Fatal("idle tunnel started packet workers")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := tun.ListenPacket(ctx, netip.AddrPort{}); !errors.Is(err, context.Canceled) || tun.stack != nil {
		t.Fatalf("canceled first use initialized tunnel or failed to cancel: %v", err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			pc, err := tun.ListenPacket(t.Context(), netip.AddrPort{})
			if err != nil {
				t.Error(err)
				return
			}
			_ = pc.Close()
		})
	}
	wg.Wait()
	st := tun.stack
	if err := tun.Start(); err != nil || st == nil || st != tun.stack {
		t.Fatalf("repeat start replaced active stack: %v", err)
	}
	for range 8 {
		wg.Go(func() { _ = tun.Close() })
		wg.Go(func() {
			pc, err := tun.ListenPacket(t.Context(), netip.AddrPort{})
			if err == nil {
				_ = pc.Close()
			} else if !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := tun.Start(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed tunnel restarted: %v", err)
	}
	if _, err := st.ListenPacket(false); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("opened UDP endpoint after close: %v", err)
	}
}

func TestStackCloseInterruptsDial(t *testing.T) {
	st, err := newMASQUEStack([]netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := st.DialContext(ctx, "tcp", netip.MustParseAddrPort("192.0.2.1:443"))
		result <- err
	}()
	if _, err := st.ReadPacket(ctx, make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if err := <-result; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("pending dial during shutdown: %v", err)
	}
}

func TestStackPacketViews(t *testing.T) {
	s := &masqueStack{outbound: make(chan *stack.PacketBuffer, 1), done: make(chan struct{})}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
		Payload:            buffer.MakeWithData([]byte("payload")),
	})
	copy(pkt.NetworkHeader().Push(4), "head")
	s.outbound <- pkt.IncRef()
	small := []byte{1, 2, 3}
	if n, err := s.ReadPacket(t.Context(), small); !errors.Is(err, io.ErrShortBuffer) || n != 0 {
		t.Fatalf("short packet buffer = %d, %v", n, err)
	}
	s.outbound <- pkt
	got := make([]byte, 100)
	if n, err := s.ReadPacket(t.Context(), got); err != nil || !bytes.Equal(got[:n], []byte("headpayload")) {
		t.Fatalf("packet = %q, %v", got[:n], err)
	}
}

func TestStackFullTransmitQueue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		proto tcpip.TransportProtocolNumber
		wait  time.Duration
	}{
		{"drained", tcp.ProtocolNumber, tcpQueueWait / 2},
		{"stalled", tcp.ProtocolNumber, tcpQueueWait},
		{"closed", tcp.ProtocolNumber, tcpQueueWait / 2},
		{"udp", udp.ProtocolNumber, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ep := &masqueLinkEndpoint{outbound: make(chan *stack.PacketBuffer, 1), done: make(chan struct{})}
				ep.outbound <- stack.NewPacketBuffer(stack.PacketBufferOptions{})
				released := false
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{OnRelease: func() { released = true }})
				pkt.TransportProtocolNumber = tc.proto
				var list stack.PacketBufferList
				list.PushBack(pkt)
				start := time.Now()
				switch tc.name {
				case "drained":
					time.AfterFunc(tc.wait, func() { (<-ep.outbound).DecRef() })
				case "closed":
					time.AfterFunc(tc.wait, func() { close(ep.done) })
				}
				_, err := ep.WritePackets(list)
				list.DecRef()
				if _, closed := err.(*tcpip.ErrClosedForSend); closed != (tc.name == "closed") || time.Since(start) != tc.wait {
					t.Fatalf("wait=%s, error=%v", time.Since(start), err)
				}
				queued := <-ep.outbound
				if (queued == pkt) != (tc.name == "drained") {
					t.Fatal("unexpected packet in transmit queue")
				}
				queued.DecRef()
				if !released {
					t.Fatal("packet reference leaked")
				}
			})
		})
	}
}

func TestH2StreamEOFEndsReceiveLoop(t *testing.T) {
	tun, serverTLS := testTunnel(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
	}))
	srv.TLS = serverTLS
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, cleanup, err := tun.dialH2(ctx, srv.Listener.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	defer conn.Close()
	result := make(chan error, 1)
	go func() {
		_, err := tun.receivePackets(conn)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected remote EOF, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("receive loop did not exit on EOF")
	}
}

func TestH2SessionReleasesActiveSocket(t *testing.T) {
	tun, serverTLS := testTunnel(t)
	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	srv.TLS = serverTLS
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, cleanup, err := tun.dialH2(ctx, srv.Listener.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	// Match runSession: the stream is still active when shutdown starts.
	cancel()
	cleanup()
	_ = conn.Close()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the HTTP/2 connection outlived its only CONNECT-IP session")
	}
}

func TestH2CancelWhileWaitingForConnectResponse(t *testing.T) { testCancelCONNECT(t, false) }
func TestH3CancelWhileWaitingForConnectResponse(t *testing.T) { testCancelCONNECT(t, true) }

func testCancelCONNECT(t *testing.T, useH3 bool) {
	t.Helper()
	tun, serverTLS := testTunnel(t)
	reached := make(chan struct{})
	release := make(chan struct{})
	block := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	var addr netip.AddrPort
	dial := tun.dialH2
	if useH3 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		srv := &http3.Server{TLSConfig: serverTLS, EnableDatagrams: true, Handler: block}
		go srv.Serve(pc)
		defer srv.Close()
		addr = pc.LocalAddr().(*net.UDPAddr).AddrPort()
		dial = tun.dialH3
	} else {
		srv := httptest.NewUnstartedServer(block)
		srv.TLS = serverTLS
		srv.EnableHTTP2 = true
		srv.StartTLS()
		defer srv.Close()
		addr = srv.Listener.Addr().(*net.TCPAddr).AddrPort()
	}
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, cleanup, err := dial(ctx, addr)
		if err == nil {
			cleanup()
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case <-reached:
		cancel()
	case err := <-result:
		t.Fatalf("CONNECT did not reach local server: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dial error = %v, want canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt CONNECT response read")
	}
}

func TestEngineRepeatStartAndRestartFailure(t *testing.T) {
	account := makeTestMASQUEAccount(t, "node", "node")
	settings := store.DefaultSettings()
	settings.SocksPort, settings.HTTPPort = 0, 0
	settings.RotationMode = "fixed"
	eng := New(func() store.EngineConfig {
		return store.EngineConfig{Accounts: []store.Account{account}, Settings: settings.EngineSettings()}
	}, nil)
	defer eng.Stop()
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	active := eng.balancer
	if err := eng.Start(); err != nil || eng.balancer != active {
		t.Fatalf("second Start replaced running engine: %v", err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	settings.SocksPort = uint16(occupied.Addr().(*net.TCPAddr).Port)
	account.Name = "updated"
	if err := eng.Restart(); err == nil {
		t.Fatal("expected restart to report listener failure")
	}
	if !eng.IsRunning() || eng.CurrentOutbound() != "masque-node" || eng.balancer != active {
		t.Fatal("conflicting port interrupted the running engine")
	}
	settings.SocksPort = 0
	valid := account.IPv4
	account.IPv4 = "invalid"
	if err := eng.Restart(); err == nil || eng.balancer != active {
		t.Fatal("invalid account interrupted the running engine")
	}
	account.IPv4 = valid
	if err := eng.Restart(); err != nil || eng.CurrentOutbound() != "masque-updated" {
		t.Fatalf("could not retry restart after correcting settings: %v", err)
	}
}

func TestRestartPreservesLiveClientOnConflictAndSwapsPorts(t *testing.T) {
	reserve := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	first, second, occupied := reserve(), reserve(), reserve()
	settings := store.DefaultSettings().EngineSettings()
	settings.RotationMode = "fixed"
	settings.SocksPort = first.Addr().(*net.TCPAddr).AddrPort().Port()
	settings.HTTPPort = second.Addr().(*net.TCPAddr).AddrPort().Port()
	acc := makeTestMASQUEAccount(t, "node", "node")
	eng := New(func() store.EngineConfig {
		return store.EngineConfig{Accounts: []store.Account{acc}, Settings: settings}
	}, nil)
	defer eng.Stop()
	_ = first.Close()
	_ = second.Close()
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	client, err := net.DialTimeout("tcp4", first.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	// Leave the first client's SOCKS handshake incomplete during the restart.
	if _, err := client.Write([]byte{5, 1}); err != nil {
		t.Fatal(err)
	}
	settings.HTTPPort = settings.SocksPort
	if err := eng.Restart(); err == nil {
		t.Fatal("both listeners were assigned the same port")
	}
	settings.HTTPPort = occupied.Addr().(*net.TCPAddr).AddrPort().Port()
	if err := eng.Restart(); err == nil {
		t.Fatal("restart unexpectedly took an occupied port")
	}
	if _, err := client.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err := io.ReadFull(client, response[:]); err != nil || response != [2]byte{5, 0} {
		t.Fatalf("original connection did not survive: %x, %v", response, err)
	}
	_ = client.Close()
	settings.HTTPPort = settings.SocksPort
	settings.SocksPort = second.Addr().(*net.TCPAddr).AddrPort().Port()
	if err := eng.Restart(); err != nil {
		t.Fatal(err)
	}
	if status := eng.Status("", settings); status.SocksAddr != second.Addr().String() || status.HTTPAddr != first.Addr().String() || status.PendingRestart {
		t.Fatalf("port swap did not take effect: %+v", status)
	}
}
