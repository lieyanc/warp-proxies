package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Outbound represents a single MASQUE tunnel (or mock tunnel in tests) capable
// of dialing TCP/UDP connections, opening UDP packet sockets, resolving DNS,
// and forwarding HTTP requests.
type Outbound interface {
	Tag() string
	AccountID() string
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket(ctx context.Context, targetHint netip.AddrPort) (net.PacketConn, error)
	ResolveHost(ctx context.Context, host string) ([]netip.Addr, error)
	HTTPTransport() *http.Transport
}

// BalancerConfig configures outbound selection and rotation behavior.
type BalancerConfig struct {
	Mode             string // "urltest", "random", "roundrobin", "fixed"
	FixedAccountID   string
	URLTestURL       string
	URLTestInterval  time.Duration
	URLTestTolerance time.Duration
	RandomInterval   time.Duration
}

// Balancer dispatches proxy traffic across selectable MASQUE tunnels according
// to the configured rotation mode.
type Balancer struct {
	cfg        BalancerConfig
	selectable []Outbound
	byAccount  map[string]Outbound
	byTag      map[string]Outbound

	selected atomic.Int64  // current index into selectable (used by urltest, random, fixed)
	rrIndex  atomic.Uint64 // round-robin counter

	mu        sync.RWMutex
	latencies map[string]time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func NewBalancer(selectable []Outbound, all []Outbound, cfg BalancerConfig) (*Balancer, error) {
	if len(selectable) == 0 {
		return nil, ErrNoAccounts
	}

	if cfg.Mode == "" {
		cfg.Mode = "urltest"
	}
	if cfg.URLTestURL == "" {
		cfg.URLTestURL = "https://www.gstatic.com/generate_204"
	}
	if cfg.URLTestInterval <= 0 {
		cfg.URLTestInterval = 300 * time.Second
	}
	if cfg.URLTestInterval < 5*time.Second {
		cfg.URLTestInterval = 5 * time.Second
	}
	if cfg.RandomInterval <= 0 {
		cfg.RandomInterval = 30 * time.Second
	}
	if cfg.RandomInterval < time.Second {
		cfg.RandomInterval = time.Second
	}

	byAccount := make(map[string]Outbound, len(all))
	byTag := make(map[string]Outbound, len(all))
	for _, out := range all {
		if out.AccountID() != "" {
			byAccount[out.AccountID()] = out
		}
		if out.Tag() != "" {
			byTag[out.Tag()] = out
		}
	}
	for _, out := range selectable {
		if out.AccountID() != "" {
			byAccount[out.AccountID()] = out
		}
		if out.Tag() != "" {
			byTag[out.Tag()] = out
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &Balancer{
		cfg:        cfg,
		selectable: append([]Outbound(nil), selectable...),
		byAccount:  byAccount,
		byTag:      byTag,
		latencies:  make(map[string]time.Duration),
		ctx:        ctx,
		cancel:     cancel,
	}

	initialIdx := 0
	switch cfg.Mode {
	case "fixed":
		if cfg.FixedAccountID != "" {
			for i, out := range b.selectable {
				if out.AccountID() == cfg.FixedAccountID {
					initialIdx = i
					break
				}
			}
		}
	case "random":
		if len(b.selectable) > 1 {
			initialIdx = rand.IntN(len(b.selectable))
		}
	}
	b.selected.Store(int64(initialIdx))

	return b, nil
}

// Start launches any background goroutines required by the balancer mode
// ("random" rotation ticker or "urltest" latency probes).
func (b *Balancer) Start() {
	switch b.cfg.Mode {
	case "random":
		if len(b.selectable) <= 1 {
			return
		}
		b.wg.Add(1)
		go b.runRandomLoop()
	case "urltest":
		if len(b.selectable) <= 1 {
			return
		}
		b.wg.Add(1)
		go b.runURLTestLoop()
	}
}

func (b *Balancer) Close() {
	b.closeOnce.Do(func() {
		b.cancel()
		b.wg.Wait()
	})
}

func (b *Balancer) Mode() string { return b.cfg.Mode }

// Pick selects an outbound for a new connection or request.
func (b *Balancer) Pick() (Outbound, error) {
	if len(b.selectable) == 0 {
		return nil, errors.New("no available outbounds")
	}
	if b.cfg.Mode == "roundrobin" {
		idx := b.rrIndex.Add(1) - 1
		return b.selectable[int(idx%uint64(len(b.selectable)))], nil
	}
	idx := int(b.selected.Load())
	if idx < 0 || idx >= len(b.selectable) {
		idx = 0
	}
	return b.selectable[idx], nil
}

// CurrentTag returns the tag of the currently selected (or next round-robin) outbound.
func (b *Balancer) CurrentTag() string {
	if len(b.selectable) == 0 {
		return ""
	}
	if b.cfg.Mode == "roundrobin" {
		idx := b.rrIndex.Load()
		return b.selectable[int(idx%uint64(len(b.selectable)))].Tag()
	}
	idx := int(b.selected.Load())
	if idx < 0 || idx >= len(b.selectable) {
		idx = 0
	}
	return b.selectable[idx].Tag()
}

func (b *Balancer) OutboundByAccountID(accountID string) (Outbound, bool) {
	out, ok := b.byAccount[accountID]
	return out, ok
}

func (b *Balancer) OutboundByTag(tag string) (Outbound, bool) {
	out, ok := b.byTag[tag]
	return out, ok
}

func (b *Balancer) runRandomLoop() {
	defer b.wg.Done()
	ticker := time.NewTicker(b.cfg.RandomInterval)
	defer ticker.Stop()

	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			idx := rand.IntN(len(b.selectable))
			b.selected.Store(int64(idx))
			slog.Info("rotated to outbound", "mode", "random", "tag", b.selectable[idx].Tag())
		}
	}
}

func (b *Balancer) runURLTestLoop() {
	defer b.wg.Done()

	// Run an initial probe immediately, then periodically.
	b.probeAll()

	ticker := time.NewTicker(b.cfg.URLTestInterval)
	defer ticker.Stop()

	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			b.probeAll()
		}
	}
}

func (b *Balancer) probeAll() {
	type result struct {
		idx int
		tag string
		rtt time.Duration
		err error
	}

	results := make([]result, len(b.selectable))
	var wg sync.WaitGroup

	for i, out := range b.selectable {
		wg.Add(1)
		go func(idx int, o Outbound) {
			defer wg.Done()
			rtt, err := probeOutbound(b.ctx, o, b.cfg.URLTestURL, 5*time.Second)
			results[idx] = result{idx: idx, tag: o.Tag(), rtt: rtt, err: err}
		}(i, out)
	}
	wg.Wait()

	if b.ctx.Err() != nil {
		return
	}

	bestIdx := -1
	var bestRTT time.Duration
	curIdx := int(b.selected.Load())
	var curRTT time.Duration
	curOK := false

	b.mu.Lock()
	for _, res := range results {
		if res.err != nil {
			delete(b.latencies, res.tag)
			slog.Debug("urltest probe failed", "tag", res.tag, "err", res.err)
			continue
		}
		b.latencies[res.tag] = res.rtt
		slog.Debug("urltest probe ok", "tag", res.tag, "rtt_ms", res.rtt.Milliseconds())
		if res.idx == curIdx {
			curOK = true
			curRTT = res.rtt
		}
		if bestIdx == -1 || res.rtt < bestRTT {
			bestIdx = res.idx
			bestRTT = res.rtt
		}
	}
	b.mu.Unlock()

	if bestIdx == -1 {
		slog.Warn("urltest: all outbounds failed probe")
		return
	}

	// Keep current outbound if it is still healthy and within tolerance of the fastest.
	if curOK && curRTT <= bestRTT+b.cfg.URLTestTolerance {
		return
	}

	if bestIdx != curIdx {
		b.selected.Store(int64(bestIdx))
		slog.Info("urltest selected outbound",
			"tag", b.selectable[bestIdx].Tag(),
			"rtt_ms", bestRTT.Milliseconds(),
		)
	}
}

func probeOutbound(parent context.Context, out Outbound, targetURL string, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       out.DialContext,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	return time.Since(start), nil
}
