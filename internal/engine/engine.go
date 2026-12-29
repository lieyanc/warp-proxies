package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
)

// ErrNoAccounts is returned when there are no enabled MASQUE accounts.
var ErrNoAccounts = errors.New("no enabled MASQUE accounts")

// ParseLogLevel converts a configured log level string to a slog.Level.
func ParseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "trace", "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error", "fatal", "panic":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func nextTag(tagCount map[string]int, baseTag string) string {
	tagCount[baseTag]++
	if tagCount[baseTag] > 1 {
		return fmt.Sprintf("%s-%d", baseTag, tagCount[baseTag])
	}
	return baseTag
}

func parseAccountAddresses(acc store.Account) ([]netip.Prefix, error) {
	ipv4, err := netip.ParsePrefix(acc.IPv4)
	if err != nil {
		return nil, fmt.Errorf("parse IPv4 for %s: %w", acc.Name, err)
	}
	addresses := []netip.Prefix{ipv4}
	if acc.IPv6 != "" {
		if ipv6, err := netip.ParsePrefix(acc.IPv6); err == nil {
			addresses = append(addresses, ipv6)
		}
	}
	return addresses, nil
}

func makeMASQUETunnelConfig(acc store.Account, tag string, mtu uint32, outer *MASQUETunnel) (MASQUETunnelConfig, error) {
	addresses, err := parseAccountAddresses(acc)
	if err != nil {
		return MASQUETunnelConfig{}, err
	}

	endpoint := acc.Endpoint
	if endpoint == "" {
		endpoint = warp.DefaultMASQUEEndpoint
	}
	port := acc.EndpointPort
	if port == 0 {
		port = warp.DefaultMASQUEPort
	}
	sni := acc.SNI
	if sni == "" {
		sni = warp.DefaultMASQUESNI
	}

	return MASQUETunnelConfig{
		AccountID:     acc.ID,
		Tag:           tag,
		Server:        endpoint,
		ServerPort:    port,
		SNI:           sni,
		PrivateKey:    acc.PrivateKey,
		PeerPublicKey: acc.PeerPublicKey,
		LocalAddress:  addresses,
		MTU:           mtu,
		Keepalive:     30 * time.Second,
		FallbackH2:    true,
		Outer:         outer,
	}, nil
}

// Engine manages the lifecycle of standalone MASQUE tunnels, the node balancer,
// and the SOCKS5 / HTTP(Mixed) proxy listeners.
type Engine struct {
	mu         sync.Mutex
	running    bool
	buildCfg   func() ([]store.Account, store.Settings)
	logLevel   *slog.LevelVar
	tunnels    []*MASQUETunnel
	balancer   *Balancer
	socksProxy *ProxyServer
	httpProxy  *ProxyServer
}

func New(buildCfg func() ([]store.Account, store.Settings), logLevel *slog.LevelVar) *Engine {
	return &Engine{
		buildCfg: buildCfg,
		logLevel: logLevel,
	}
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked()
}

func (e *Engine) startLocked() error {
	accounts, settings := e.buildCfg()
	if e.logLevel != nil {
		e.logLevel.Set(ParseLogLevel(settings.LogLevel))
	}

	tunnels, selectable, err := buildAndStartTunnels(accounts)
	if err != nil {
		if errors.Is(err, ErrNoAccounts) {
			slog.Info("no enabled MASQUE accounts, engine idle")
			return nil
		}
		return err
	}

	cleanup := func(bal *Balancer, proxies ...*ProxyServer) {
		for _, p := range proxies {
			if p != nil {
				_ = p.Close()
			}
		}
		if bal != nil {
			bal.Close()
		}
		closeTunnelsReverse(tunnels)
	}

	allOutbounds := make([]Outbound, len(tunnels))
	for i, t := range tunnels {
		allOutbounds[i] = t
	}
	bal, err := NewBalancer(selectable, allOutbounds, BalancerConfig{
		Mode:             settings.RotationMode,
		FixedAccountID:   settings.FixedAccountID,
		URLTestURL:       settings.URLTestURL,
		URLTestInterval:  time.Duration(settings.URLTestInterval) * time.Second,
		URLTestTolerance: time.Duration(settings.URLTestTolerance) * time.Millisecond,
		RandomInterval:   time.Duration(settings.RandomInterval) * time.Second,
	})
	if err != nil {
		cleanup(nil)
		return fmt.Errorf("create balancer: %w", err)
	}
	bal.Start()

	proxyHost := settings.ProxyHost
	if proxyHost == "" {
		proxyHost = "127.0.0.1"
	}

	var socksProxy, httpProxy *ProxyServer
	if settings.SocksPort > 0 {
		addr := net.JoinHostPort(proxyHost, strconv.Itoa(int(settings.SocksPort)))
		socksProxy, err = startProxyServer("socks5", addr, proxyProtocolSOCKS5, settings.ProxyUser, settings.ProxyPass, bal)
		if err != nil {
			cleanup(bal)
			return err
		}
	}
	if settings.HTTPPort > 0 {
		addr := net.JoinHostPort(proxyHost, strconv.Itoa(int(settings.HTTPPort)))
		httpProxy, err = startProxyServer("http-mixed", addr, proxyProtocolMixed, settings.ProxyUser, settings.ProxyPass, bal)
		if err != nil {
			cleanup(bal, socksProxy)
			return err
		}
	}

	e.tunnels = tunnels
	e.balancer = bal
	e.socksProxy = socksProxy
	e.httpProxy = httpProxy
	e.running = true

	slog.Info("MASQUE engine started",
		"tunnels", len(selectable),
		"mode", bal.Mode(),
		"current", bal.CurrentTag(),
	)
	return nil
}

func buildAndStartTunnels(accounts []store.Account) ([]*MASQUETunnel, []Outbound, error) {
	if len(accounts) == 0 {
		return nil, nil, ErrNoAccounts
	}

	accountByID := make(map[string]store.Account, len(accounts))
	outerIDSet := make(map[string]bool)
	for _, acc := range accounts {
		accountByID[acc.ID] = acc
		if acc.GoolOuterID != "" {
			outerIDSet[acc.GoolOuterID] = true
		}
	}

	var (
		tunnels    []*MASQUETunnel
		selectable []Outbound
		tagCount   = make(map[string]int)
	)

	startOne := func(acc store.Account, tag string, mtu uint32, outer *MASQUETunnel) (*MASQUETunnel, error) {
		cfg, err := makeMASQUETunnelConfig(acc, tag, mtu, outer)
		if err != nil {
			return nil, err
		}
		t, err := NewMASQUETunnel(cfg)
		if err != nil {
			return nil, err
		}
		if err := t.Start(); err != nil {
			return nil, err
		}
		tunnels = append(tunnels, t)
		return t, nil
	}

	for _, acc := range accounts {
		if !acc.Enabled || outerIDSet[acc.ID] {
			continue
		}
		if acc.EffectiveProtocol() != store.ProtocolMASQUE {
			slog.Warn("skipping legacy WireGuard account; enroll it to MASQUE to use",
				"name", acc.Name,
				"id", acc.ID,
			)
			continue
		}

		if acc.GoolOuterID != "" {
			innerTag := nextTag(tagCount, fmt.Sprintf("masque-%s", acc.Name))
			outerAcc, outerFound := accountByID[acc.GoolOuterID]

			if !outerFound || !outerAcc.Enabled || outerAcc.EffectiveProtocol() != store.ProtocolMASQUE {
				slog.Warn("skipping Gool pair: MASQUE outer is unavailable", "inner", acc.Name, "outer_id", acc.GoolOuterID)
				continue
			}
			outerTag := nextTag(tagCount, fmt.Sprintf("masque-%s-outer", outerAcc.Name))
			outerTunnel, err := startOne(outerAcc, outerTag, 1280, nil)
			if err != nil {
				closeTunnelsReverse(tunnels)
				return nil, nil, fmt.Errorf("start outer tunnel %s: %w", outerTag, err)
			}
			innerTunnel, err := startOne(acc, innerTag, 1200, outerTunnel)
			if err != nil {
				closeTunnelsReverse(tunnels)
				return nil, nil, fmt.Errorf("start inner tunnel %s: %w", innerTag, err)
			}
			selectable = append(selectable, innerTunnel)
		} else {
			tag := nextTag(tagCount, fmt.Sprintf("masque-%s", acc.Name))
			t, err := startOne(acc, tag, 1280, nil)
			if err != nil {
				closeTunnelsReverse(tunnels)
				return nil, nil, fmt.Errorf("start tunnel %s: %w", tag, err)
			}
			selectable = append(selectable, t)
		}
	}

	if len(selectable) == 0 {
		closeTunnelsReverse(tunnels)
		return nil, nil, ErrNoAccounts
	}

	return tunnels, selectable, nil
}

func closeTunnelsReverse(tunnels []*MASQUETunnel) {
	for i := len(tunnels) - 1; i >= 0; i-- {
		_ = tunnels[i].Close()
	}
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stopLocked()
}

func (e *Engine) stopLocked() error {
	if !e.running && e.balancer == nil && len(e.tunnels) == 0 {
		return nil
	}
	if e.socksProxy != nil {
		_ = e.socksProxy.Close()
		e.socksProxy = nil
	}
	if e.httpProxy != nil {
		_ = e.httpProxy.Close()
		e.httpProxy = nil
	}
	if e.balancer != nil {
		e.balancer.Close()
		e.balancer = nil
	}
	if len(e.tunnels) > 0 {
		closeTunnelsReverse(e.tunnels)
		e.tunnels = nil
	}
	e.running = false
	slog.Info("MASQUE engine stopped")
	return nil
}

func (e *Engine) Restart() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.stopLocked(); err != nil {
		slog.Warn("error stopping engine", "err", err)
	}
	if err := e.startLocked(); err != nil {
		slog.Error("error starting engine", "err", err)
	}
}

func (e *Engine) IsRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

func (e *Engine) CurrentOutbound() string {
	e.mu.Lock()
	bal := e.balancer
	e.mu.Unlock()
	if bal == nil {
		return ""
	}
	return bal.CurrentTag()
}

func (e *Engine) OutboundByAccountID(accountID string) (Outbound, bool) {
	e.mu.Lock()
	bal := e.balancer
	e.mu.Unlock()
	if bal == nil {
		return nil, false
	}
	return bal.OutboundByAccountID(accountID)
}

func (e *Engine) OutboundByTag(tag string) (Outbound, bool) {
	e.mu.Lock()
	bal := e.balancer
	e.mu.Unlock()
	if bal == nil {
		return nil, false
	}
	return bal.OutboundByTag(tag)
}
