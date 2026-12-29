package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

func TestDualStackDialFallback(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	for _, tc := range []struct {
		name      string
		mode      string
		wantDelay time.Duration
		wantV6    bool
	}{
		{"fast primary", "success", 0, false},
		{"refused primary", "refused", 0, true},
		{"stalled primary", "stall", tcpFallbackDelay, true},
		{"both connect", "late", tcpFallbackDelay, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				v4, peer4 := net.Pipe()
				v6, peer6 := net.Pipe()
				defer peer4.Close()
				defer peer6.Close()
				var triedV6 bool
				dial := func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
					if dst.Port() != 443 || network != "tcp" {
						t.Errorf("wrong destination: %s %v", network, dst)
					}
					if dst.Addr().Is6() {
						triedV6 = true
						return v6, nil
					}
					switch tc.mode {
					case "stall":
						<-ctx.Done()
						return nil, ctx.Err()
					case "late":
						// A connection may succeed while cancellation is in flight.
						<-ctx.Done()
					case "refused":
						return nil, errors.New("refused")
					}
					return v4, nil
				}
				got, err := dialResolved(t.Context(), "tcp", ips, 443, dial)
				if err != nil {
					t.Fatal(err)
				}
				defer got.Close()
				synctest.Wait()
				if (got == v6) != tc.wantV6 || triedV6 != tc.wantV6 || time.Since(start) != tc.wantDelay {
					t.Fatalf("IPv6 tried=%v won=%v delay=%v", triedV6, got == v6, time.Since(start))
				}
				if tc.mode == "late" {
					_ = peer4.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := peer4.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatalf("losing connection remained open: %v", err)
					}
				}
			})
		})
	}
}

func TestDialCancellationAndAddressFamilies(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	ips := []netip.Addr{v4, v6}
	for network, want := range map[string]netip.Addr{"tcp4": v4, "tcp6": v6, "udp4": v4, "udp6": v6, "udp": v4} {
		conn, peer := net.Pipe()
		dial := func(ctx context.Context, nw string, addr netip.AddrPort) (net.Conn, error) {
			if addr.Addr() != want || nw != network {
				t.Fatalf("%s selected %s", network, addr)
			}
			return conn, nil
		}
		got, err := dialResolved(t.Context(), network, ips, 53, dial)
		if err != nil || got != conn {
			t.Fatalf("failed to dial %s: %v", network, err)
		}
		_ = conn.Close()
		_ = peer.Close()
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		stopped := make(chan struct{}, 2)
		dial := func(ctx context.Context, _ string, _ netip.AddrPort) (net.Conn, error) {
			<-ctx.Done()
			stopped <- struct{}{}
			return nil, ctx.Err()
		}
		if _, err := dialResolved(ctx, "tcp", ips, 80, dial); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v on cancellation", err)
		}
		synctest.Wait()
		if len(stopped) != 2 {
			t.Fatal("pending dial survived cancellation")
		}
	})
}

func TestTCPDialAlternatesWithinFamily(t *testing.T) {
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				first := netip.MustParseAddr("192.0.2.1")
				if network == "tcp6" {
					first = netip.MustParseAddr("2001:db8::1")
				}
				ips := []netip.Addr{first, first.Next(), first.Next().Next()}
				winner, peer := net.Pipe()
				defer winner.Close()
				defer peer.Close()
				stopped := make(chan struct{}, 2)
				dial := func(ctx context.Context, nw string, target netip.AddrPort) (net.Conn, error) {
					if nw != network || target.Port() != 443 {
						t.Errorf("unexpected dial %s %s", nw, target)
					}
					if target.Addr() == ips[2] {
						return winner, nil
					}
					<-ctx.Done()
					stopped <- struct{}{}
					return nil, ctx.Err()
				}
				start := time.Now()
				got, err := dialResolved(ctx, network, ips, 443, dial)
				synctest.Wait()
				if got != winner || err != nil || len(stopped) != 2 || time.Since(start) >= 4*time.Second {
					t.Fatalf("last address: conn=%v, error=%v, canceled=%d, time=%v", got, err, len(stopped), time.Since(start))
				}
			})
		})
	}
}
