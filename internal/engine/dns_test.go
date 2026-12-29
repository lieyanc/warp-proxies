package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"golang.org/x/net/dns/dnsmessage"
)

func (r *stackResolver) cacheAddrs(key string, addrs []netip.Addr, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cacheAddrsLocked(key, addrs, ttl)
}

func readDNSQueries(t *testing.T, ctx context.Context, st *masqueStack, count int) [][]byte {
	t.Helper()
	// Read both queries before answering either so the 50ms wait starts
	// only once the test is ready to supply both responses.
	queries := make([][]byte, count)
	for i := range queries {
		buf := make([]byte, masqueMTU)
		n, err := st.ReadPacket(ctx, buf)
		if err != nil {
			t.Fatal(err)
		}
		queries[i] = buf[:n]
	}
	return queries
}

// Answer DNS directly on the tunnel's IP queue. Even AAAA queries travel to
// 1.1.1.1 over IPv4 when the local stack has both address families.
func TestTunnelDNSPartialReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop dnsmessage.Type
		want []netip.Addr
	}{
		{"both", 0, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}},
		{"lost AAAA", dnsmessage.TypeAAAA, []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{"lost A", dnsmessage.TypeA, []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := newMASQUEStack([]netip.Prefix{
				netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::2/128"),
			}, masqueMTU)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			resolver := newStackResolver(st)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			result := make(chan error, 1)
			started := time.Now()
			go func() {
				got, err := resolver.LookupAddrs(ctx, "warp-dns.test")
				if err == nil && !slices.Equal(got, tc.want) {
					err = errors.New("unexpected addresses or order")
				}
				result <- err
			}()
			for _, query := range readDNSQueries(t, ctx, st, 2) {
				respondDNS(t, st, query, tc.drop)
			}
			if err := <-result; err != nil {
				t.Fatalf("lookup after %v: %v", time.Since(started), err)
			}
			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("waited %v for the missing address family", elapsed)
			}
			got, err := resolver.LookupAddrs(ctx, "WARP-DNS.TEST.")
			if err != nil || !slices.Equal(got, tc.want) || len(st.outbound) != 0 {
				t.Fatalf("cache hit: got %v, %v", got, err)
			}
			waitDNSClosed(t, st)
		})
	}
}

func TestTunnelDNSRequestedFamily(t *testing.T) {
	st, err := newMASQUEStack([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::2/128"),
	}, masqueMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	resolver := newStackResolver(st)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	for _, tc := range []struct {
		network string
		queries int
		want    []netip.Addr
	}{
		{"tcp6", 1, []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		{"udp6", 0, []netip.Addr{netip.MustParseAddr("2001:db8::1")}},
		{"udp4", 1, []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{"tcp4", 0, []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{"tcp", 2, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}},
	} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			got, err := resolver.lookupHost(ctx, tc.network, "family.test")
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("%s lookup: %v, %v", tc.network, got, err)
			}
		}()
		for _, query := range readDNSQueries(t, ctx, st, tc.queries) {
			respondDNS(t, st, query, 0)
		}
		<-done
		if len(st.outbound) != 0 {
			t.Fatalf("unexpected extra query for %s", tc.network)
		}
	}
}

func TestTunnelDNSConcurrentCancellation(t *testing.T) {
	st, err := newMASQUEStack([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("2001:db8::2/128"),
	}, masqueMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := newStackResolver(st)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	const host = "burst.test"
	const clients = 24
	// Abandon a whole batch, then retry the same name with one surviving
	// caller. Canceling the original caller must not disrupt the survivor.
	for _, keepOne := range []bool{false, true} {
		batch, stop := context.WithCancel(ctx)
		canceled := make(chan error, clients)
		lookup := func() {
			_, err := r.LookupAddrs(batch, host)
			canceled <- err
		}
		go lookup()
		queries := readDNSQueries(t, ctx, st, 2)
		count := clients
		survivor := make(chan []netip.Addr, 1)
		if keepOne {
			count--
			go func() {
				addrs, _ := r.LookupAddrs(ctx, host)
				survivor <- addrs
			}()
		}
		for i := 1; i < count; i++ {
			go lookup()
		}
		for {
			r.mu.RLock()
			q := r.pending[host]
			ready := q != nil && q.waiters == clients
			r.mu.RUnlock()
			if ready {
				break
			}
			if ctx.Err() != nil {
				stop()
				t.Fatal("callers did not join the same DNS lookup")
			}
			time.Sleep(time.Millisecond)
		}
		stop()
		for range count {
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled lookup returned %v", err)
			}
		}
		if keepOne {
			for _, query := range queries {
				respondDNS(t, st, query, 0)
			}
			if got := <-survivor; len(got) != 2 {
				t.Fatalf("remaining caller got %v", got)
			}
		}
		waitDNSClosed(t, st)
		if len(st.outbound) != 0 {
			t.Fatal("duplicate queries sent during concurrent lookup")
		}
	}
}

func waitDNSClosed(t *testing.T, st *masqueStack) {
	t.Helper()
	limit := time.Now().Add(time.Second)
	for len(st.ipStack.RegisteredEndpoints()) != 0 {
		if time.Now().After(limit) {
			t.Fatal("canceled DNS lookup still holds a tunnel socket")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTunnelDNSCancel(t *testing.T) {
	st, err := newMASQUEStack([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, masqueMTU)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	resolver := newStackResolver(st)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := resolver.LookupAddrs(ctx, "cancel.test")
		result <- err
	}()
	if _, err := st.ReadPacket(ctx, make([]byte, masqueMTU)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled lookup: %v", err)
	}
	waitDNSClosed(t, st)
}

func respondDNS(t *testing.T, st *masqueStack, packet []byte, drop dnsmessage.Type) {
	t.Helper()
	if len(packet) < 28 || binary.BigEndian.Uint16(packet[22:24]) != 53 ||
		netip.AddrFrom4([4]byte(packet[16:20])) != cloudflareDNSv4.Addr() || !reflectUDP(packet) {
		t.Fatalf("expected an in-tunnel DNS query, got %x", packet)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(packet[28:]); err != nil || len(msg.Questions) != 1 {
		t.Fatalf("bad DNS request: %v", err)
	}
	q := msg.Questions[0]
	if q.Type == drop {
		return
	}
	msg.Response, msg.RecursionAvailable = true, true
	answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}}
	if q.Type == dnsmessage.TypeA {
		answer.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
	} else {
		answer.Body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}
	}
	msg.Answers = []dnsmessage.Resource{answer}
	reply, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	packet = append(packet[:28], reply...)
	ip := header.IPv4(packet)
	ip.SetTotalLength(uint16(len(packet)))
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(packet[20:])
	udp.SetLength(uint16(len(udp)))
	udp.SetChecksum(0)
	st.DeliverPacket(packet)
}
