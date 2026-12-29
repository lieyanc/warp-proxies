package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/lieyan/warp-proxies/internal/engine"
	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/updater"
	"github.com/lieyan/warp-proxies/internal/version"
	"github.com/lieyan/warp-proxies/internal/warp"
	"github.com/lieyan/warp-proxies/internal/web"
)

// environmentError marks startup failures caused by host conditions (e.g. port
// already bound) rather than a defective binary, preventing false OTA rollbacks.
type environmentError struct{ err error }

func (e environmentError) Error() string { return e.err.Error() }
func (e environmentError) Unwrap() error { return e.err }

type application struct {
	engine *engine.Engine
	server *web.Server
	cancel context.CancelFunc

	shutdownOnce sync.Once
	shutdownErr  error

	restarting   atomic.Bool
	restartErrCh chan error
}

func newApplication(eng *engine.Engine, srv *web.Server, cancel context.CancelFunc) *application {
	return &application{
		engine:       eng,
		server:       srv,
		cancel:       cancel,
		restartErrCh: make(chan error, 1),
	}
}

func (a *application) shutdown(reason string) error {
	a.shutdownOnce.Do(func() {
		slog.Info("shutdown requested", "reason", reason)

		httpCtx, cancelHTTP := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancelHTTP()

		var errs []error
		if err := a.server.Shutdown(httpCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, fmt.Errorf("shutdown http server: %w", err))
		}
		if err := a.engine.Stop(); err != nil {
			errs = append(errs, fmt.Errorf("stop engine: %w", err))
		}
		a.cancel()

		a.shutdownErr = errors.Join(errs...)
	})

	return a.shutdownErr
}

func (a *application) prepareForRestart(tag string) error {
	a.restarting.Store(true)
	return a.shutdown("apply update " + tag)
}

func (a *application) notifyRestartFailure(err error) {
	if a.restarting.Load() {
		a.restartErrCh <- err
	}
}

func main() {
	err := run()
	if err == nil {
		return
	}

	var envErr environmentError
	if errors.As(err, &envErr) {
		slog.Error("startup failed (environment)", "err", err)
		os.Exit(1)
	}
	if attempted, rollbackErr := updater.TryRollbackFailedStartup(); attempted {
		slog.Error("startup failed after update and rollback also failed", "startup_err", err, "rollback_err", rollbackErr)
		os.Exit(1)
	} else if rollbackErr != nil {
		slog.Warn("failed to inspect update rollback state", "err", rollbackErr)
	}
	slog.Error("startup failed", "err", err)
	os.Exit(1)
}

func run() error {
	var (
		dataDir        string
		showVer        bool
		checkUpgrade   bool
		initialChannel string
	)

	flag.StringVar(&dataDir, "data", "data", "data directory path")
	flag.BoolVar(&showVer, "version", false, "show version")
	flag.BoolVar(&checkUpgrade, "check-upgrade", false, "check migration requirements without changing data")
	flag.StringVar(&initialChannel, "init-channel", "", "initial update channel for a new installation (stable or dev)")
	flag.Parse()

	if showVer {
		fmt.Printf("warp-proxies %s (commit=%s, built=%s)\n", version.Version, version.Commit, version.BuildTime)
		return nil
	}

	if initialChannel != "" && initialChannel != "dev" && initialChannel != "stable" {
		return errors.New("-init-channel must be stable or dev")
	}
	if checkUpgrade || updater.IsUpdateStartup() {
		if err := store.CheckUpgrade(dataDir); err != nil {
			return fmt.Errorf("upgrade blocked: %w", err)
		}
		if checkUpgrade {
			return nil
		}
	}

	logBuf := web.NewLogBuffer(1000)
	logLevel := new(slog.LevelVar)
	slog.SetDefault(slog.New(slog.NewTextHandler(io.MultiWriter(os.Stderr, logBuf), &slog.HandlerOptions{
		Level: logLevel,
	})))

	slog.Info("starting warp-proxies",
		"version", version.Version,
		"commit", version.Commit,
		"built", version.BuildTime,
	)

	if !web.BundleAvailable() {
		return errors.New("no web UI bundle is embedded in this binary; build the frontend first (`make web` or `pnpm -C web build`)")
	}

	// Initialize store (auto-creates settings.json with random initial WebUI password on first run)
	s, err := store.NewWithChannel(dataDir, initialChannel)
	if err != nil {
		return fmt.Errorf("init store: %w", err)
	}
	if created, _, pass := s.InitialCredentials(); created || pass != "" {
		absPath, _ := filepath.Abs(s.SettingsPath())
		slog.Info("WebUI credentials saved in settings.json", "path", absPath)
	}
	if err := s.CheckUpgrade(); err != nil {
		slog.Warn("migration required before OTA", "reason", err)
	}

	for {
		err := serve(s, logBuf, logLevel)
		var failed restartFailure
		if !errors.As(err, &failed) {
			return err
		}
		// BeforeExec stopped the listeners. Keep the store and logs when resuming.
		slog.Error("could not install update, resuming current version", "err", failed.error)
	}
}

type restartFailure struct{ error }

func serve(s *store.Store, logBuf *web.LogBuffer, logLevel *slog.LevelVar) error {
	settings := s.GetSettings()

	// Initialize WARP client & pure-Go MASQUE engine
	warpClient := warp.NewClient()
	eng := engine.New(func() ([]store.Account, store.Settings) {
		return s.GetEnabledAccounts(), s.GetSettings()
	}, logLevel)

	if err := eng.Start(); err != nil {
		if isAddressInUseError(err) {
			return environmentError{fmt.Errorf("start engine: %w", err)}
		}
		return fmt.Errorf("start engine: %w", err)
	}

	bgCtx, cancel := context.WithCancel(context.Background())

	var app *application
	var handler *web.Handler
	upd := updater.New(
		func() updater.Config { return s.GetSettings().Update },
		s.Dir,
		slog.Default().With("component", "updater"),
		updater.RestartHooks{
			CheckUpgrade: s.CheckUpgrade,
			BeforeExec: func(tag string) error {
				if err := s.CheckUpgrade(); err != nil {
					return err
				}
				return app.prepareForRestart(tag)
			},
			OnExecFailure: func(err error) { app.notifyRestartFailure(err) },
			IsBusy:        func() bool { return handler.IsBusy() },
		},
	)

	handler = web.NewHandler(s, eng, warpClient, upd, logBuf)
	srv := web.NewServer(settings.WebAddr, func() (string, string) {
		cur := s.GetSettings()
		return cur.WebUser, cur.WebPass
	}, handler)
	app = newApplication(eng, srv, cancel)

	listener, err := net.Listen("tcp", settings.WebAddr)
	if err != nil {
		cancel()
		_ = eng.Stop()
		return environmentError{fmt.Errorf("listen webui on %s: %w", settings.WebAddr, err)}
	}

	upd.StartBackground(bgCtx)

	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- srv.Serve(listener)
	}()

	healthCtx, healthCancel := context.WithTimeout(bgCtx, 3*time.Second)
	healthErr := waitForHTTPReady(healthCtx, listener.Addr())
	healthCancel()
	if healthErr != nil {
		_ = app.shutdown("startup health check failed")
		return fmt.Errorf("startup health check failed: %w", healthErr)
	}

	// Confirm healthy update after 3s of stable operation, cleaning up rollback backup.
	go func() {
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
			upd.ConfirmHealthy()
		case <-bgCtx.Done():
		}
	}()

	slog.Info("proxy endpoints ready",
		"socks", fmt.Sprintf("%s:%d", settings.ProxyHost, settings.SocksPort),
		"http", fmt.Sprintf("%s:%d", settings.ProxyHost, settings.HTTPPort),
		"webui", listener.Addr().String(),
	)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		if app.restarting.Load() {
			slog.Info("ignoring signal during OTA restart", "signal", sig)
			return restartFailure{<-app.restartErrCh}
		}
		if err := app.shutdown("signal " + sig.String()); err != nil {
			return err
		}
		if err := <-serverErrCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("webui server crashed during shutdown: %w", err)
		}
		return nil
	case err := <-serverErrCh:
		switch {
		case err == nil:
			return nil
		case errors.Is(err, http.ErrServerClosed):
			if app.restarting.Load() {
				return restartFailure{<-app.restartErrCh}
			}
			return app.shutdownErr
		default:
			_ = app.shutdown("webui server error")
			return fmt.Errorf("webui server crashed: %w", err)
		}
	case err := <-app.restartErrCh:
		return restartFailure{err}
	}
}

func isAddressInUseError(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}

func waitForHTTPReady(ctx context.Context, addr net.Addr) error {
	host := addr.String()
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr.IP.IsUnspecified() {
		loopback := "127.0.0.1"
		if tcpAddr.IP.To4() == nil {
			loopback = "::1"
		}
		host = net.JoinHostPort(loopback, fmt.Sprintf("%d", tcpAddr.Port))
	}
	baseURL := "http://" + host

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		if err := probeEndpoint(ctx, client, baseURL+"/healthz"); err == nil {
			if err := probeEndpoint(ctx, client, baseURL+"/"); err == nil {
				return nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func probeEndpoint(ctx context.Context, client *http.Client, targetURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return nil
}
