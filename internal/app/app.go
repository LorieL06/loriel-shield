package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/LorieL06/loriel-shield/internal/clientip"
	"github.com/LorieL06/loriel-shield/internal/config"
	"github.com/LorieL06/loriel-shield/internal/iplist"
	"github.com/LorieL06/loriel-shield/internal/metrics"
	"github.com/LorieL06/loriel-shield/internal/ratelimit"
	"github.com/LorieL06/loriel-shield/internal/rules"
	"github.com/LorieL06/loriel-shield/internal/upstream"
	"github.com/LorieL06/loriel-shield/internal/waf"
)

type App struct {
	cfg      *config.Config
	logger   *slog.Logger
	registry *metrics.Registry
	pool     *upstream.Pool
	checker  *upstream.Checker
	limiter  *ratelimit.Limiter
	engine   *rules.Engine
	handler  http.Handler
	admin    http.Handler
}

func New(cfg *config.Config, logger *slog.Logger, version string) (*App, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	pool, err := upstream.NewPool(cfg.Upstreams)
	if err != nil {
		return nil, err
	}
	trusted, err := iplist.Parse(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}
	allow, err := iplist.Parse(cfg.IPAllow)
	if err != nil {
		return nil, fmt.Errorf("ip_allow: %w", err)
	}
	block, err := iplist.Parse(cfg.IPBlock)
	if err != nil {
		return nil, fmt.Errorf("ip_block: %w", err)
	}
	engine, err := rules.New(ruleOptions(cfg.Rules))
	if err != nil {
		return nil, err
	}
	pathRules, err := pathRules(cfg.PathRules)
	if err != nil {
		return nil, err
	}

	a := &App{cfg: cfg, logger: logger, registry: metrics.NewRegistry(), pool: pool, engine: engine}
	if cfg.RateLimit.Enabled {
		a.limiter = ratelimit.New(cfg.RateLimit.RequestsPerSecond, cfg.RateLimit.Burst, cfg.RateLimit.MaxClients, cfg.RateLimit.IdleTTL.Duration, time.Now)
	}

	transport := waf.NewTransport(cfg.Timeouts.Dial.Duration, cfg.Timeouts.Upstream.Duration)
	upGauge := a.registerMetrics(version)
	a.checker = upstream.NewChecker(pool, upstream.CheckerOptions{
		Path:      cfg.HealthCheck.Path,
		Interval:  cfg.HealthCheck.Interval.Duration,
		Timeout:   cfg.HealthCheck.Timeout.Duration,
		Fall:      cfg.HealthCheck.FallThreshold,
		Rise:      cfg.HealthCheck.RiseThreshold,
		Transport: transport,
		Logger:    logger,
		OnChange: func(u *upstream.Upstream, healthy bool) {
			upGauge.Set(boolFloat(healthy), u.Name())
		},
	})

	shield, err := waf.New(waf.Options{
		Mode:     waf.Mode(cfg.Mode),
		Pool:     pool,
		Engine:   engine,
		Limiter:  a.limiter,
		Resolver: clientip.New(trusted),
		Allow:    allow,
		Block:    block,
		Methods:  cfg.AllowedMethods,
		Limits: waf.Limits{
			MaxBodyBytes:   cfg.Limits.MaxBodyBytes,
			MaxHeaderBytes: cfg.Limits.MaxHeaderBytes,
			MaxHeaders:     cfg.Limits.MaxHeaders,
			MaxURLLength:   cfg.Limits.MaxURLLength,
		},
		PathRules: pathRules,
		Headers: waf.HeaderPolicy{
			HSTS:                  cfg.Headers.HSTS,
			HSTSMaxAge:            cfg.Headers.HSTSMaxAge,
			HSTSIncludeSubdomains: cfg.Headers.HSTSIncludeSubdomains,
			FrameOptions:          cfg.Headers.FrameOptions,
			ReferrerPolicy:        cfg.Headers.ReferrerPolicy,
			ContentSecurityPolicy: cfg.Headers.ContentSecurityPolicy,
			RemoveServer:          cfg.Headers.RemoveServer,
		},
		PreserveHost: cfg.PreserveHost,
		Transport:    transport,
		Logger:       logger,
		Metrics:      waf.NewMetrics(a.registry),
	})
	if err != nil {
		return nil, err
	}
	a.handler = shield
	a.admin = a.adminMux()
	return a, nil
}

func ruleOptions(r config.Rules) rules.Options {
	opts := rules.Options{Disabled: r.Disabled, LogOnly: r.LogOnly, WordPress: r.WordPress}
	for _, c := range r.Custom {
		opts.Custom = append(opts.Custom, rules.Custom{
			ID:          c.ID,
			Description: c.Description,
			Targets:     c.Targets,
			Pattern:     c.Pattern,
			Action:      c.Action,
		})
	}
	return opts
}

func pathRules(in []config.PathRule) ([]waf.PathRule, error) {
	out := make([]waf.PathRule, 0, len(in))
	for _, pr := range in {
		allowFrom, err := iplist.Parse(pr.AllowFrom)
		if err != nil {
			return nil, fmt.Errorf("path rule %s: %w", pr.ID, err)
		}
		out = append(out, waf.PathRule{
			ID:        pr.ID,
			Prefix:    pr.Prefix,
			Methods:   pr.Methods,
			Action:    waf.PathAction(pr.Action),
			AllowFrom: allowFrom,
		})
	}
	return out, nil
}

func (a *App) registerMetrics(version string) *metrics.GaugeVec {
	upGauge := a.registry.NewGaugeVec("shield_upstream_up", "Whether the upstream passes health checks.", "upstream")
	for _, u := range a.pool.Upstreams() {
		upGauge.Set(1, u.Name())
	}
	a.registry.NewGaugeVec("shield_build_info", "Build information.", "version", "goversion").Set(1, version, runtime.Version())
	a.registry.NewGaugeFunc("shield_rules_loaded", "Number of active rules.", func() float64 {
		return float64(a.engine.Len())
	})
	if a.limiter != nil {
		a.registry.NewGaugeFunc("shield_ratelimit_tracked_clients", "Clients currently tracked by the rate limiter.", func() float64 {
			return float64(a.limiter.Len())
		})
		a.registry.NewCounterFunc("shield_ratelimit_evictions_total", "Buckets evicted because max_clients was reached.", func() float64 {
			return float64(a.limiter.Evictions())
		})
	}
	return upGauge
}

func (a *App) adminMux() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", a.registry.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		healthy := a.pool.HealthyCount()
		w.Header().Set("Content-Type", "application/json")
		if healthy == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(map[string]int{"healthy_upstreams": healthy, "total_upstreams": len(a.pool.Upstreams())})
	})
	mux.HandleFunc("GET /rules", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(a.engine.Rules())
	})
	return mux
}

func (a *App) Handler() http.Handler { return a.handler }

func (a *App) AdminHandler() http.Handler { return a.admin }

func (a *App) Checker() *upstream.Checker { return a.checker }

func (a *App) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	var adminLn net.Listener
	if a.cfg.AdminListen != "" {
		adminLn, err = net.Listen("tcp", a.cfg.AdminListen)
		if err != nil {
			ln.Close()
			return err
		}
	}
	return a.Serve(ctx, ln, adminLn)
}

func (a *App) Serve(ctx context.Context, ln, adminLn net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	servers := []*http.Server{a.newServer(a.handler)}
	listeners := []net.Listener{ln}
	if adminLn != nil {
		servers = append(servers, a.newServer(a.admin))
		listeners = append(listeners, adminLn)
	}

	var background sync.WaitGroup
	background.Go(func() { a.checker.Run(ctx) })
	if a.limiter != nil {
		background.Go(func() { a.sweepLoop(ctx) })
	}

	errc := make(chan error, len(servers))
	for i, srv := range servers {
		go func() {
			errc <- a.serve(srv, listeners[i], i == 0)
		}()
	}
	attrs := []any{"listen", ln.Addr().String(), "mode", a.cfg.Mode, "upstreams", len(a.cfg.Upstreams), "rules", a.engine.Len()}
	if adminLn != nil {
		attrs = append(attrs, "admin", adminLn.Addr().String())
	}
	a.logger.Info("shield started", attrs...)

	var runErr error
	select {
	case <-ctx.Done():
		a.logger.Info("shutting down")
	case runErr = <-errc:
		a.logger.Error("server failed", "error", runErr)
	}

	shutdownCtx, stop := context.WithTimeout(context.Background(), a.cfg.Timeouts.Shutdown.Duration)
	defer stop()
	var errs []error
	if runErr != nil {
		errs = append(errs, runErr)
	}
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	cancel()
	background.Wait()
	return errors.Join(errs...)
}

func (a *App) serve(srv *http.Server, ln net.Listener, public bool) error {
	var err error
	if public && a.cfg.TLS.Enabled() {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		err = srv.ServeTLS(ln, a.cfg.TLS.CertFile, a.cfg.TLS.KeyFile)
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (a *App) newServer(h http.Handler) *http.Server {
	t := a.cfg.Timeouts
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: t.ReadHeader.Duration,
		ReadTimeout:       t.Read.Duration,
		WriteTimeout:      t.Write.Duration,
		IdleTimeout:       t.Idle.Duration,
		MaxHeaderBytes:    a.cfg.Limits.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(a.logger.Handler(), slog.LevelWarn),
	}
}

func (a *App) sweepLoop(ctx context.Context) {
	interval := min(max(a.cfg.RateLimit.IdleTTL.Duration/2, time.Second), time.Minute)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n := a.limiter.Sweep(); n > 0 {
				a.logger.Debug("rate limiter sweep", "removed", n)
			}
		}
	}
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
