package engine

import (
	"net/netip"
	"testing"

	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

func BenchmarkDNSCacheHit(b *testing.B) {
	r := newStackResolver(&masqueStack{
		inet4Address: netip.MustParseAddr("192.0.2.2"),
		inet6Address: netip.MustParseAddr("2001:db8::2"),
	})
	r.cacheAddrs("origin.test", []netip.Addr{netip.MustParseAddr("192.0.2.1")}, dnsCacheTTL)
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if addrs, err := r.lookupHost(ctx, "tcp", "origin.test"); err != nil || len(addrs) != 1 {
			b.Fatalf("DNS cache hit: %v, %v", addrs, err)
		}
	}
}

func BenchmarkReadPacket(b *testing.B) {
	s := &masqueStack{outbound: make(chan *stack.PacketBuffer, 1), done: make(chan struct{})}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: 64,
		Payload:            buffer.MakeWithData(make([]byte, 1200)),
	})
	defer pkt.DecRef()
	pkt.NetworkHeader().Push(20)
	dst := make([]byte, 1500)
	ctx := b.Context()
	b.SetBytes(int64(pkt.Size()))
	b.ReportAllocs()
	for b.Loop() {
		s.outbound <- pkt.IncRef()
		if n, err := s.ReadPacket(ctx, dst); err != nil || n != pkt.Size() {
			b.Fatalf("ReadPacket = %d, %v", n, err)
		}
	}
}

func BenchmarkIdleTunnel(b *testing.B) {
	kp, err := warp.GenerateECKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	cfg := MASQUETunnelConfig{
		PrivateKey: kp.PrivateKeyBase64, PeerPublicKey: kp.PublicKeyBase64,
		LocalAddress: []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
	}
	b.ReportAllocs()
	for b.Loop() {
		tun, err := NewMASQUETunnel(cfg)
		if err != nil {
			b.Fatal(err)
		}
		if err := tun.Start(); err != nil {
			b.Fatal(err)
		}
		if err := tun.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
