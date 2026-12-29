package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

type blockingProbe struct {
	*mockOutbound
	started chan struct{}
	stopped chan struct{}
}

func (p *blockingProbe) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	p.started <- struct{}{}
	<-ctx.Done()
	p.stopped <- struct{}{}
	return nil, ctx.Err()
}

func TestProbeConcurrencyAndCancellation(t *testing.T) {
	const count = maxConcurrentProbes * 3
	probe := &blockingProbe{
		newMockOutbound("one", "test", 0, nil), make(chan struct{}, count), make(chan struct{}, count),
	}
	nodes := make([]Outbound, count)
	for i := range nodes {
		nodes[i] = probe
	}
	bal, err := NewBalancer(nodes, BalancerConfig{URLTestURL: "http://probe.test/"})
	if err != nil {
		t.Fatal(err)
	}
	defer bal.Close()
	bal.Start()
	bal.Start()
	timeout := time.After(3 * time.Second)
	for range maxConcurrentProbes {
		select {
		case <-probe.started:
		case <-timeout:
			t.Fatal("probes did not start")
		}
	}
	bal.Close()
	for range maxConcurrentProbes {
		select {
		case <-probe.stopped:
		case <-timeout:
			t.Fatal("dial survived probe cancellation")
		}
	}
	if len(probe.started) != 0 {
		t.Fatal("started more probes than the worker limit")
	}
}

func TestDNSCacheEvictsIncrementally(t *testing.T) {
	r := newStackResolver(&masqueStack{inet4Address: netip.MustParseAddr("172.16.0.2")})
	ip := netip.MustParseAddr("192.0.2.1")
	for i := range dnsCacheMaxSize {
		r.cacheAddrs(fmt.Sprintf("host%d.test", i), []netip.Addr{ip}, dnsCacheTTL)
	}
	r.cacheAddrs("host1.test", []netip.Addr{ip}, dnsCacheTTL)
	r.cacheAddrs("new.test", []netip.Addr{ip}, dnsCacheTTL)
	if _, ok := r.cache["host0.test"]; ok || len(r.cache) != dnsCacheMaxSize {
		t.Fatal("cache should only evict the oldest entry")
	}
	for range 2 {
		got, err := r.LookupAddrs(t.Context(), "HOST1.test.")
		if err != nil || len(got) != 1 || got[0] != ip {
			t.Fatalf("lookup returned %v, %v", got, err)
		}
		got[0] = netip.Addr{}
	}
}

func TestSlowProbesWaitBetweenSweeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Two waves of three seconds each exceed the five-second interval.
		const count = maxConcurrentProbes + 1
		out := newMockOutbound("mock", "mock", 3*time.Second, nil)
		nodes := make([]Outbound, count)
		for i := range nodes {
			nodes[i] = out
		}
		bal, err := NewBalancer(nodes, BalancerConfig{
			URLTestURL: "http://probe.test/", URLTestInterval: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		bal.Start()
		defer bal.Close()
		// The second sweep finishes at 17s. An overdue ticker would launch
		// a third immediately, keeping the pool at full load continuously.
		time.Sleep(18 * time.Second)
		synctest.Wait()
		if got := out.dials.Load(); got != count*2 {
			t.Fatalf("after two sweeps: %d dials, want %d", got, count*2)
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if got := out.dials.Load(); got != count*2+maxConcurrentProbes {
			t.Fatalf("third sweep missing after rest interval: %d dials", got)
		}
	})
}
