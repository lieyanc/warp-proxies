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

// Limit simultaneous cold tunnel handshakes and DNS queries during a sweep.
const maxConcurrentProbes = 16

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

	selected atomic.Int64  // current index into selectable (used by urltest, random, fixed)
	rrIndex  atomic.Uint64 // round-robin counter

	mu      sync.Mutex
	started bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func NewBalancer(selectable []Outbound, cfg BalancerConfig) (*Balancer, error) {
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

	byAccount := make(map[string]Outbound, len(selectable))
	for _, out := range selectable {
		if id := out.AccountID(); id != "" {
			byAccount[id] = out
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &Balancer{
		cfg:        cfg,
		selectable: append([]Outbound(nil), selectable...),
		byAccount:  byAccount,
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started || b.ctx.Err() != nil || len(b.selectable) <= 1 {
		return
	}
	b.started = true
	switch b.cfg.Mode {
	case "random":
		b.wg.Go(b.runRandomLoop)
	case "urltest":
		b.wg.Go(b.runURLTestLoop)
	}
}

func (b *Balancer) Close() {
	b.mu.Lock()
	b.cancel()
	b.mu.Unlock()
	b.wg.Wait()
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

func (b *Balancer) runRandomLoop() {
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
	// Measure the interval from the end of each sweep. A ticker would
	// immediately start another if this pool took longer than one interval.
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-timer.C:
			b.probeAll()
			timer.Reset(b.cfg.URLTestInterval)
		}
	}
}

func (b *Balancer) probeAll() {
	type result struct {
		rtt time.Duration
		err error
	}
	results := make([]result, len(b.selectable))
	var wg sync.WaitGroup
	var next atomic.Uint64
	for range min(maxConcurrentProbes, len(b.selectable)) {
		wg.Go(func() {
			for b.ctx.Err() == nil {
				idx := int(next.Add(1) - 1)
				if idx >= len(b.selectable) {
					return
				}
				results[idx].rtt, results[idx].err = probeOutbound(b.ctx, b.selectable[idx], b.cfg.URLTestURL, 5*time.Second)
			}
		})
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

	for idx, res := range results {
		tag := b.selectable[idx].Tag()
		if res.err != nil {
			slog.Debug("urltest probe failed", "tag", tag, "err", res.err)
			continue
		}
		slog.Debug("urltest probe ok", "tag", tag, "rtt_ms", res.rtt.Milliseconds())
		if idx == curIdx {
			curOK = true
			curRTT = res.rtt
		}
		if bestIdx == -1 || res.rtt < bestRTT {
			bestIdx = idx
			bestRTT = res.rtt
		}
	}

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
		// A single-use probe has no reason to keep a speculative dial
		// alive after the probe times out or the balancer is stopped.
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return out.DialContext(ctx, network, addr)
		},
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
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}
