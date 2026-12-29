package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	cloudflareDNSv4 = netip.MustParseAddrPort("1.1.1.1:53")
	cloudflareDNSv6 = netip.MustParseAddrPort("[2606:4700:4700::1111]:53")
)

const (
	dnsCacheTTL     = 60 * time.Second
	dnsCacheMaxSize = 1024
	// Give the second address family a chance to answer without making
	// a lost reply block an already usable address.
	dnsFamilyWait = 50 * time.Millisecond
	dnsPartialTTL = 5 * time.Second
)

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// All requests for the same name and address families share one lookup.
// Each caller keeps its own deadline. The last one to leave stops the I/O.
type dnsLookup struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	addrs   []netip.Addr
	err     error
}

// stackResolver resolves domain names through a specific MASQUE gVisor stack
// using Cloudflare DNS (1.1.1.1:53), ensuring DNS queries travel inside the
// encrypted WARP tunnel without leaking locally.
type stackResolver struct {
	stack   *masqueStack
	mu      sync.RWMutex
	pending map[string]*dnsLookup
	cache   map[string]dnsCacheEntry
	keys    []string // FIFO eviction, allocated only as entries arrive
	next    int
}

// A resolver can cancel one family while its exchange is blocked in Read.
// The socket deadline alone would retain that endpoint for several seconds.
type dnsConn struct {
	net.Conn
	stop func() bool
}

func (c *dnsConn) Close() error {
	if c.stop() {
		return c.Conn.Close()
	}
	return nil // the cancellation callback owns the close
}

// Preserve net.PacketConn on UDP only. net.Resolver uses this distinction
// to choose between datagram framing and length-prefixed DNS over TCP.
type packetReadWriter interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}

func newStackResolver(st *masqueStack) *stackResolver {
	return &stackResolver{
		stack:   st,
		cache:   make(map[string]dnsCacheEntry),
		pending: make(map[string]*dnsLookup),
	}
}

func (r *stackResolver) dialDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	dnsAddr := cloudflareDNSv4
	if !r.stack.HasIPv4() && r.stack.HasIPv6() {
		dnsAddr = cloudflareDNSv6
	}
	proto := "udp"
	if strings.HasPrefix(network, "tcp") {
		proto = "tcp"
	}
	conn, err := r.stack.DialContext(ctx, proto, dnsAddr)
	if err != nil {
		return nil, err
	}
	c := &dnsConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
	if pc, ok := conn.(net.PacketConn); ok {
		return struct {
			*dnsConn
			packetReadWriter
		}{c, pc}, nil
	}
	return c, nil
}

// LookupAddrs resolves host to IP addresses compatible with the underlying stack,
// ordered with IPv4 addresses first.
func (r *stackResolver) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}

	addrs, err := r.lookupHost(ctx, "ip", host)
	return slices.Clone(addrs), err
}

// The dial path only reads the immutable addresses. Public lookups clone
// them so callers cannot overwrite an entry shared across connections.
func (r *stackResolver) lookupHost(ctx context.Context, network, host string) ([]netip.Addr, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, fmt.Errorf("empty hostname")
	}
	v4 := r.stack.HasIPv4() && network != "tcp6" && network != "udp6"
	v6 := r.stack.HasIPv6() && network != "tcp4" && network != "udp4"
	if !v4 && !v6 {
		return nil, fmt.Errorf("no local address for %s", network)
	}
	// A family-specific answer must not hide the other family's addresses
	// from a later dual-stack dial.
	key := host
	if r.stack.HasIPv4() && r.stack.HasIPv6() && !(v4 && v6) {
		if v4 {
			key = "4:" + host
		} else {
			key = "6:" + host
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	entry := r.cache[key]
	r.mu.RUnlock()
	if time.Now().Before(entry.expiresAt) {
		return entry.addrs, nil
	}

	r.mu.Lock()
	// A lookup may have completed between releasing the read lock and now.
	if entry := r.cache[key]; time.Now().Before(entry.expiresAt) {
		r.mu.Unlock()
		return entry.addrs, nil
	}
	q := r.pending[key]
	if q == nil {
		lookupCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		q = &dnsLookup{done: make(chan struct{}), cancel: cancel}
		r.pending[key] = q
		go r.resolve(lookupCtx, q, key, host, v4, v6)
	}
	q.waiters++
	r.mu.Unlock()

	select {
	case <-q.done:
		return q.addrs, q.err
	case <-ctx.Done():
		r.mu.Lock()
		q.waiters--
		if q.waiters == 0 && r.pending[key] == q {
			delete(r.pending, key)
			q.cancel()
		}
		r.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (r *stackResolver) resolve(ctx context.Context, q *dnsLookup, key, host string, v4, v6 bool) {
	defer q.cancel()
	ttl := dnsCacheTTL
	switch {
	case v4 && v6:
		q.addrs, ttl, q.err = r.lookupDualStack(ctx, host)
	case v4:
		q.addrs, q.err = r.lookupFamily(ctx, "ip4", host)
	default:
		q.addrs, q.err = r.lookupFamily(ctx, "ip6", host)
	}
	r.mu.Lock()
	// A canceled query may finish after a fresh request for this name.
	if r.pending[key] == q {
		delete(r.pending, key)
		if q.err == nil {
			r.cacheAddrsLocked(key, q.addrs, ttl)
		}
	}
	r.mu.Unlock()
	close(q.done)
}

func (r *stackResolver) lookupFamily(ctx context.Context, family, host string) ([]netip.Addr, error) {
	// Do not let net.Resolver merge a new query with one already being
	// canceled. It keeps shared lookups running until the network timeout.
	resolver := net.Resolver{PreferGo: true, Dial: r.dialDNS}
	raw, err := resolver.LookupNetIP(ctx, family, host)
	if err != nil {
		return nil, err
	}
	addrs := raw[:0]
	for _, a := range raw {
		u := a.Unmap()
		if (family == "ip4" && u.Is4()) || (family == "ip6" && u.Is6()) {
			addrs = append(addrs, u)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no compatible IP addresses found for %s", host)
	}
	return addrs, nil
}

func (r *stackResolver) lookupDualStack(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type answer struct {
		ips []netip.Addr
		err error
	}
	answers := make(chan answer, 2)
	query := func(family string) {
		ips, err := r.lookupFamily(ctx, family, host)
		answers <- answer{ips, err}
	}
	go query("ip4")
	go query("ip6")

	first := <-answers
	var wait <-chan time.Time
	if first.err == nil {
		wait = time.After(dnsFamilyWait)
	}
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-wait:
		return first.ips, dnsPartialTTL, nil
	case second := <-answers:
		if first.err != nil && second.err != nil {
			return nil, 0, errors.Join(first.err, second.err)
		}
		if len(second.ips) > 0 && second.ips[0].Is4() {
			first, second = second, first
		}
		ttl := dnsCacheTTL
		if dnsErr, ok := errors.AsType[*net.DNSError](errors.Join(first.err, second.err)); ok && dnsErr.IsTemporary {
			ttl = dnsPartialTTL
		}
		return append(first.ips, second.ips...), ttl, nil
	}
}

func (r *stackResolver) cacheAddrsLocked(key string, addrs []netip.Addr, ttl time.Duration) {
	if _, exists := r.cache[key]; !exists {
		if len(r.keys) < dnsCacheMaxSize {
			r.keys = append(r.keys, key)
		} else {
			// A full cache should evict a single entry, not invalidate every
			// hostname at once and cause a burst of in-tunnel DNS lookups.
			delete(r.cache, r.keys[r.next])
			r.keys[r.next] = key
			r.next = (r.next + 1) % len(r.keys)
		}
	}
	r.cache[key] = dnsCacheEntry{addrs: addrs, expiresAt: time.Now().Add(ttl)}
}

var endpointDoHClient = &http.Client{Timeout: 5 * time.Second}

// resolveEndpointHost resolves a MASQUE endpoint server (IP literal or hostname).
// Try Cloudflare DoH first, preferring IPv4, and fall back to system DNS.
func resolveEndpointHost(ctx context.Context, server string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(server); err == nil {
		return addr.Unmap(), nil
	}
	if addr, err := lookupDoH(ctx, server, "A"); err == nil {
		return addr, nil
	}
	if addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", server); err == nil && len(addrs) > 0 {
		return addrs[0].Unmap(), nil
	}
	if addr, err := lookupDoH(ctx, server, "AAAA"); err == nil {
		return addr, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", server)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %s: %w", server, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("no addresses returned for %s", server)
	}
	return addrs[0].Unmap(), nil
}

func lookupDoH(ctx context.Context, host, qtype string) (netip.Addr, error) {
	reqURL := "https://1.1.1.1/dns-query?name=" + url.QueryEscape(host) + "&type=" + qtype
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := endpointDoHClient.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("DoH status %d", resp.StatusCode)
	}

	var payload struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err != nil {
		return netip.Addr{}, err
	}

	wantType := 1 // A
	if qtype == "AAAA" {
		wantType = 28
	}
	for _, ans := range payload.Answer {
		if ans.Type == wantType {
			if addr, err := netip.ParseAddr(ans.Data); err == nil {
				return addr.Unmap(), nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no %s record for %s", qtype, host)
}
