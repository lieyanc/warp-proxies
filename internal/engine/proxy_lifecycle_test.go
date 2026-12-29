package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func startProxyServer(name, listenAddr string, proto proxyProtocol, user, pass string, balancer *Balancer) (*ProxyServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s on %s: %w", name, listenAddr, err)
	}
	return newProxyServer(name, ln, proto, user, pass, balancer), nil
}

func newTestProxy(t *testing.T, user string) (*ProxyServer, *pipeListener, *pipeListener) {
	t.Helper()
	up := newPipeListener("backend.test:80")
	t.Cleanup(func() { _ = up.Close() })
	out := newMockOutbound("one", "one", 0, up)
	bal, err := NewBalancer([]Outbound{out}, BalancerConfig{Mode: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bal.Close)
	ln := newPipeListener("proxy.test:8080")
	srv := newProxyServer("test", ln, proxyProtocolMixed, user, "pass", bal)
	t.Cleanup(func() { _ = srv.Close() })
	return srv, ln, up
}

func TestProxyCloseInterruptsBlockedUpstreamWrite(t *testing.T) {
	srv, ln, backend := newTestProxy(t, "")
	client, err := ln.DialContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(client, "CONNECT example.test:80 HTTP/1.1\r\nHost: example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v, %v", resp, err)
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	// net.Pipe has no buffer. Once the client write returns, the relay is
	// trying to write to the backend, which intentionally never reads.
	if _, err := io.WriteString(client, "data"); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("proxy shutdown waiting for a blocked upstream")
	}
}

func TestProxyRejectsWithoutDrainingBody(t *testing.T) {
	for _, tc := range []struct {
		user, method string
		status       int
	}{
		{"alice", "POST", http.StatusProxyAuthRequired},
		{"", "CONNECT", http.StatusBadRequest},
	} {
		t.Run(tc.method, func(t *testing.T) {
			_, ln, _ := newTestProxy(t, tc.user)
			client, err := ln.DialContext(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_, err = fmt.Fprintf(client, "%s example.test:80 HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 12345\r\n\r\n", tc.method)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil || resp.StatusCode != tc.status {
				t.Fatalf("want %d without sending body, got %v, %v", tc.status, resp, err)
			}
			resp.Body.Close()
		})
	}
}

func TestProxyHeaderBudgetResetsForKeepAlive(t *testing.T) {
	_, ln, up := newTestProxy(t, "")
	const size = 100 << 10
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n != size {
			t.Errorf("received body length %d: %v", n, err)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go server.Serve(up)
	defer server.Close()
	client, err := ln.DialContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(client)
	for range 2 {
		_, err := fmt.Fprintf(client, "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: %d\r\nX-Test: %s\r\n\r\n%s", size, strings.Repeat("x", 40<<10), strings.Repeat("z", size))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusNoContent {
			t.Fatalf("keep-alive POST: %v, %v", resp, err)
		}
		resp.Body.Close()
	}
	go io.WriteString(client, "GET http://example.test/ HTTP/1.1\r\nX-Test: "+strings.Repeat("x", 128<<10)+"\r\n\r\n")
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header: %v, %v", resp, err)
	}
	resp.Body.Close()
}

type localUDPOutbound struct {
	*mockOutbound
	opened chan net.PacketConn
}

func (o *localUDPOutbound) ListenPacket(ctx context.Context, _ netip.AddrPort) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		o.opened <- pc
	}
	return pc, err
}

func TestSOCKS5UDPAssociationLifetime(t *testing.T) {
	out := &localUDPOutbound{newMockOutbound("m", "udp", 0, nil), make(chan net.PacketConn, 1)}
	bal, err := NewBalancer([]Outbound{out}, BalancerConfig{Mode: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	defer bal.Close()
	srv, err := startProxyServer("udp", "127.0.0.1:0", proxyProtocolSOCKS5, "", "", bal)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	deadline := time.Now().Add(4 * time.Second)
	ctrl, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	_ = ctrl.SetDeadline(deadline)
	_, err = ctrl.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err := io.ReadFull(ctrl, reply[:]); err != nil || reply[3] != 0 || reply[5] != 1 {
		t.Fatalf("association failed: %x, %v", reply, err)
	}
	relayAddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[6:10])), binary.BigEndian.Uint16(reply[10:]))
	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relayAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(deadline)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	dst := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, host := range [][]byte{
		{1, 127, 0, 0, 1},
		{3, 4, 't', 'e', 's', 't'},
	} {
		frame := append([]byte{0, 0, 0}, host...)
		frame = binary.BigEndian.AppendUint16(frame, dst.Port())
		if _, err := client.Write(append(frame, "hello"...)); err != nil {
			t.Fatal(err)
		}
		var buf [64]byte
		n, src, err := peer.ReadFromUDP(buf[:])
		if err != nil || string(buf[:n]) != "hello" {
			t.Fatalf("peer received %q: %v", buf[:n], err)
		}
		if _, err := peer.WriteToUDP([]byte("world"), src); err != nil {
			t.Fatal(err)
		}
		n, err = client.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		got, data, err := decodeSOCKS5UDP(buf[:n])
		if err != nil || got.ip != dst.Addr().Unmap() || got.port != dst.Port() || string(data) != "world" {
			t.Fatalf("client received %+v %q: %v", got, data, err)
		}
	}
	pc := <-out.opened
	_ = ctrl.Close()
	for {
		err := pc.SetDeadline(deadline)
		if errors.Is(err, net.ErrClosed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("upstream UDP socket survived control stream closure")
		}
		time.Sleep(time.Millisecond)
	}
}

func BenchmarkSOCKS5UDPFrame(b *testing.B) {
	buf := make([]byte, udpHeadroom+1200)
	src := netip.MustParseAddrPort("192.0.2.1:53")
	b.ReportAllocs()
	for b.Loop() {
		frame := prependSOCKS5UDP(src, buf)
		dest, data, err := decodeSOCKS5UDP(frame)
		if err != nil || dest.ip != src.Addr() || len(data) != 1200 {
			b.Fatal("invalid frame")
		}
	}
}

func TestProxyFinalResponseInterruptsUpload(t *testing.T) {
	_, ln, backend := newTestProxy(t, "")
	client, err := ln.DialContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = client.SetDeadline(deadline)
	_, err = io.WriteString(client, "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1234567\r\nExpect: 100-continue\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(client)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusContinue {
		t.Fatalf("missing 100 Continue: %v, %v", resp, err)
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	req, err := http.ReadRequest(bufio.NewReader(peer))
	if err != nil || req.Header.Get("Expect") != "" {
		t.Fatalf("invalid forwarded request: %v, %v", req, err)
	}
	// No more request bytes will arrive. The response must still reach the
	// client and both the body reader and the proxy connection must stop.
	if _, err := io.WriteString(peer, "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("unexpected early response: %v, %v", resp, err)
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("unfinished upload kept client connection open: %v", err)
	}
}

func TestProxyShutdownCancelsStalledResponse(t *testing.T) {
	srv, ln, backend := newTestProxy(t, "")
	client, err := ln.DialContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = client.SetDeadline(deadline)
	if _, err := io.WriteString(client, "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(peer, "HTTP/1.1 200 OK\r\nContent-Length: 128\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := http.ReadResponse(bufio.NewReader(client), nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server waited on stalled upstream response body")
	}
}
