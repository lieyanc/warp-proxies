package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
)

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// stackResolver resolves domain names through a specific MASQUE gVisor stack
// using Cloudflare DNS (1.1.1.1:53), ensuring DNS queries travel inside the
// encrypted WARP tunnel without leaking locally.
type stackResolver struct {
	stack    *masqueStack
	resolver *net.Resolver

	mu    sync.RWMutex
	cache map[string]dnsCacheEntry
}

func newStackResolver(st *masqueStack) *stackResolver {
	r := &stackResolver{
		stack: st,
		cache: make(map[string]dnsCacheEntry),
	}
	r.resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dnsAddr := cloudflareDNSv4
			if !st.HasIPv4() && st.HasIPv6() {
				dnsAddr = cloudflareDNSv6
			}
			if strings.HasPrefix(network, "tcp") {
				return st.DialContext(ctx, "tcp", dnsAddr)
			}
			return st.DialContext(ctx, "udp", dnsAddr)
		},
	}
	return r
}

// LookupAddrs resolves host to IP addresses compatible with the underlying stack,
// ordered with IPv4 addresses first.
func (r *stackResolver) LookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}, nil
	}

	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return nil, fmt.Errorf("empty hostname")
	}

	now := time.Now()
	r.mu.RLock()
	if entry, ok := r.cache[key]; ok && now.Before(entry.expiresAt) {
		out := append([]netip.Addr(nil), entry.addrs...)
		r.mu.RUnlock()
		return out, nil
	}
	r.mu.RUnlock()

	network := "ip"
	switch {
	case r.stack.HasIPv4() && !r.stack.HasIPv6():
		network = "ip4"
	case !r.stack.HasIPv4() && r.stack.HasIPv6():
		network = "ip6"
	}

	rawAddrs, err := r.resolver.LookupNetIP(ctx, network, key)
	if err != nil {
		return nil, err
	}

	var v4, v6 []netip.Addr
	for _, a := range rawAddrs {
		u := a.Unmap()
		if u.Is4() && r.stack.HasIPv4() {
			v4 = append(v4, u)
		} else if u.Is6() && r.stack.HasIPv6() {
			v6 = append(v6, u)
		}
	}
	ordered := append(v4, v6...)
	if len(ordered) == 0 {
		return nil, fmt.Errorf("no compatible IP addresses found for %s", host)
	}

	r.mu.Lock()
	if len(r.cache) >= dnsCacheMaxSize {
		for k, v := range r.cache {
			if now.After(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= dnsCacheMaxSize {
			clear(r.cache)
		}
	}
	r.cache[key] = dnsCacheEntry{
		addrs:     ordered,
		expiresAt: now.Add(dnsCacheTTL),
	}
	r.mu.Unlock()

	return append([]netip.Addr(nil), ordered...), nil
}

var endpointDoHClient = &http.Client{Timeout: 5 * time.Second}

// resolveEndpointHost resolves a MASQUE endpoint server (IP literal or hostname).
// When outer is non-nil (Gool mode), resolution goes through the outer tunnel.
// Otherwise it tries Cloudflare DoH (1.1.1.1) preferring IPv4, falling back to system DNS.
func resolveEndpointHost(ctx context.Context, server string, outer *MASQUETunnel) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(server); err == nil {
		return addr.Unmap(), nil
	}
	if outer != nil {
		addrs, err := outer.ResolveHost(ctx, server)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("resolve %s via outer tunnel: %w", server, err)
		}
		return addrs[0], nil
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
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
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
