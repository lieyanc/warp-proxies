package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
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

func makeMASQUETunnelConfig(acc store.Account, tag string) (MASQUETunnelConfig, error) {
	addresses, err := parseAccountAddresses(acc)
	if err != nil {
		return MASQUETunnelConfig{}, err
	}

	return MASQUETunnelConfig{
		AccountID:     acc.ID,
		Tag:           tag,
		Server:        acc.Endpoint,
		ServerPort:    acc.EndpointPort,
		SNI:           acc.SNI,
		PrivateKey:    acc.PrivateKey,
		PeerPublicKey: acc.PeerPublicKey,
		LocalAddress:  addresses,
		FallbackH2:    true,
	}, nil
}

// Engine manages the lifecycle of standalone MASQUE tunnels, the node balancer,
// and the SOCKS5 / HTTP(Mixed) proxy listeners.
type Engine struct {
	mu         sync.Mutex
	running    bool
	buildCfg   func() store.EngineConfig
	logLevel   *slog.LevelVar
	tunnels    []*MASQUETunnel
	balancer   *Balancer
	socksProxy *ProxyServer
	httpProxy  *ProxyServer

	// Last successfully applied configuration, used if a restart fails.
	active store.EngineConfig
}

func New(buildCfg func() store.EngineConfig, logLevel *slog.LevelVar) *Engine {
	return &Engine{
		buildCfg: buildCfg,
		logLevel: logLevel,
	}
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return nil
	}
	return e.applyLocked(e.buildCfg())
}

func (e *Engine) applyLocked(cfg store.EngineConfig) error {
	accounts, settings := cfg.Accounts, cfg.Settings
	tunnels, err := buildAndStartTunnels(accounts)
	if errors.Is(err, ErrNoAccounts) {
		if err := e.stopLocked(); err != nil {
			return err
		}
		cfg.Accounts = nil
		e.active = cfg
		if e.logLevel != nil {
			e.logLevel.Set(ParseLogLevel(settings.LogLevel))
		}
		slog.Info("no enabled MASQUE accounts, engine idle")
		return nil
	}
	if err != nil {
		return err
	}

	selectable := make([]Outbound, len(tunnels))
	for i, t := range tunnels {
		selectable[i] = t
	}
	bal, err := NewBalancer(selectable, BalancerConfig{
		Mode:             settings.RotationMode,
		FixedAccountID:   settings.FixedAccountID,
		URLTestURL:       settings.URLTestURL,
		URLTestInterval:  time.Duration(settings.URLTestInterval) * time.Second,
		URLTestTolerance: time.Duration(settings.URLTestTolerance) * time.Millisecond,
		RandomInterval:   time.Duration(settings.RandomInterval) * time.Second,
	})
	if err != nil {
		closeTunnels(tunnels)
		return fmt.Errorf("create balancer: %w", err)
	}
	socks, mixed, err := e.replaceListenersLocked(settings)
	if err != nil {
		bal.Close()
		closeTunnels(tunnels)
		return err
	}

	if e.logLevel != nil {
		e.logLevel.Set(ParseLogLevel(settings.LogLevel))
	}
	if socks != nil {
		e.socksProxy = newProxyServer("socks5", socks, proxyProtocolSOCKS5, settings.ProxyUser, settings.ProxyPass, bal)
	}
	if mixed != nil {
		e.httpProxy = newProxyServer("http-mixed", mixed, proxyProtocolMixed, settings.ProxyUser, settings.ProxyPass, bal)
	}
	bal.Start()
	cfg.Accounts = slices.Clone(accounts)
	e.active = cfg
	e.tunnels = tunnels
	e.balancer = bal
	e.running = true

	slog.Info("MASQUE engine started",
		"tunnels", len(selectable),
		"mode", bal.Mode(),
		"current", bal.CurrentTag(),
	)
	return nil
}

// Reserve new ports before stopping a healthy engine. Only ports held by our
// own listeners have to wait until after shutdown (including a port swap).
func (e *Engine) replaceListenersLocked(settings store.Settings) (net.Listener, net.Listener, error) {
	if settings.SocksPort != 0 && settings.SocksPort == settings.HTTPPort {
		return nil, nil, errors.New("SOCKS5 and HTTP listeners require different ports")
	}
	host := settings.ProxyHost
	if host == "" {
		host = "127.0.0.1"
	}
	var socks, mixed net.Listener
	bind := func(ln *net.Listener, name string, port uint16) error {
		if port == 0 || *ln != nil {
			return nil
		}
		if e.running && (port == e.active.Settings.SocksPort || port == e.active.Settings.HTTPPort) {
			return nil
		}
		addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("listen %s on %s: %w", name, addr, err)
		}
		*ln = l
		return nil
	}
	bindBoth := func() error {
		if err := bind(&socks, "socks5", settings.SocksPort); err != nil {
			return err
		}
		return bind(&mixed, "http-mixed", settings.HTTPPort)
	}
	err := bindBoth()
	if err == nil && e.running {
		if err = e.stopLocked(); err == nil {
			err = bindBoth()
		}
	}
	if err != nil {
		if socks != nil {
			_ = socks.Close()
		}
		if mixed != nil {
			_ = mixed.Close()
		}
		return nil, nil, err
	}
	return socks, mixed, nil
}

func buildAndStartTunnels(accounts []store.Account) ([]*MASQUETunnel, error) {
	tunnels := make([]*MASQUETunnel, 0, len(accounts))
	tagCount := make(map[string]int, len(accounts))
	for _, acc := range accounts {
		if !acc.Enabled {
			continue
		}
		if acc.EffectiveProtocol() != store.ProtocolMASQUE {
			slog.Warn("skipping legacy WireGuard account; enroll it to MASQUE to use",
				"name", acc.Name, "id", acc.ID)
			continue
		}
		tag := nextTag(tagCount, "masque-"+acc.Name)
		cfg, err := makeMASQUETunnelConfig(acc, tag)
		if err != nil {
			closeTunnels(tunnels)
			return nil, err
		}
		tunnel, err := NewMASQUETunnel(cfg)
		if err == nil {
			err = tunnel.Start()
		}
		if err != nil {
			closeTunnels(tunnels)
			return nil, fmt.Errorf("start tunnel %s: %w", tag, err)
		}
		tunnels = append(tunnels, tunnel)
	}
	if len(tunnels) == 0 {
		return nil, ErrNoAccounts
	}
	return tunnels, nil
}

func closeTunnels(tunnels []*MASQUETunnel) {
	for _, tunnel := range tunnels {
		_ = tunnel.Close()
	}
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stopLocked()
}

func (e *Engine) stopLocked() error {
	e.active = store.EngineConfig{}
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
		closeTunnels(e.tunnels)
		e.tunnels = nil
	}
	e.running = false
	slog.Info("MASQUE engine stopped")
	return nil
}

func (e *Engine) Restart() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg, previous := e.buildCfg(), e.active
	if err := e.applyLocked(cfg); err != nil {
		if e.running {
			return fmt.Errorf("previous configuration still running: %w", err)
		}
		if len(previous.Accounts) == 0 {
			return err
		}
		if restoreErr := e.applyLocked(previous); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore previous configuration: %w", restoreErr))
		}
		return fmt.Errorf("restored previous engine configuration after restart failed: %w", err)
	}
	return nil
}

// Status describes the applied configuration, even if a later restart failed.
type Status struct {
	Running, PendingRestart bool
	Current, Mode           string
	Selectable              int
	SocksAddr, HTTPAddr     string
}

// Status takes one snapshot so that a restart cannot mix old listeners with
// the new balancer. Comparing revisions keeps polling independent of pool size.
func (e *Engine) Status(revision string, settings store.Settings) Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	status := Status{
		Running:        e.running,
		PendingRestart: e.active.AccountsRevision != revision || e.active.Settings != settings.EngineSettings(),
	}
	if e.balancer != nil {
		status.Current = e.balancer.CurrentTag()
		status.Mode = e.balancer.Mode()
		status.Selectable = len(e.balancer.selectable)
	}
	if e.socksProxy != nil {
		status.SocksAddr = e.socksProxy.Addr().String()
	}
	if e.httpProxy != nil {
		status.HTTPAddr = e.httpProxy.Addr().String()
	}
	return status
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
