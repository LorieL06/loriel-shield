package upstream

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

type Upstream struct {
	URL     *url.URL
	healthy atomic.Bool
	mu      sync.Mutex
	fails   int
	passes  int
}

func (u *Upstream) Name() string {
	return u.URL.Host
}

func (u *Upstream) Healthy() bool {
	return u.healthy.Load()
}

func (u *Upstream) SetHealthy(v bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.healthy.Store(v)
	u.fails, u.passes = 0, 0
}

func (u *Upstream) record(ok bool, fall, rise int) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ok {
		u.fails = 0
		u.passes++
		if !u.healthy.Load() && u.passes >= rise {
			u.healthy.Store(true)
			return true
		}
		return false
	}
	u.passes = 0
	u.fails++
	if u.healthy.Load() && u.fails >= fall {
		u.healthy.Store(false)
		return true
	}
	return false
}

type Pool struct {
	upstreams []*Upstream
	next      atomic.Uint64
}

func NewPool(rawURLs []string) (*Pool, error) {
	if len(rawURLs) == 0 {
		return nil, fmt.Errorf("no upstreams configured")
	}
	p := &Pool{}
	for _, raw := range rawURLs {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("upstream %q: %w", raw, err)
		}
		if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("upstream %q: need http(s)://host[:port]", raw)
		}
		up := &Upstream{URL: u}
		up.healthy.Store(true)
		p.upstreams = append(p.upstreams, up)
	}
	return p, nil
}

func (p *Pool) Next() *Upstream {
	n := uint64(len(p.upstreams))
	start := p.next.Add(1) - 1
	for i := range n {
		u := p.upstreams[(start+i)%n]
		if u.Healthy() {
			return u
		}
	}
	return nil
}

func (p *Pool) Upstreams() []*Upstream {
	out := make([]*Upstream, len(p.upstreams))
	copy(out, p.upstreams)
	return out
}

func (p *Pool) HealthyCount() int {
	n := 0
	for _, u := range p.upstreams {
		if u.Healthy() {
			n++
		}
	}
	return n
}

type CheckerOptions struct {
	Path      string
	Interval  time.Duration
	Timeout   time.Duration
	Fall      int
	Rise      int
	Transport http.RoundTripper
	Logger    *slog.Logger
	OnChange  func(u *Upstream, healthy bool)
}

type Checker struct {
	pool   *Pool
	opts   CheckerOptions
	client *http.Client
}

func NewChecker(pool *Pool, opts CheckerOptions) *Checker {
	if opts.Path == "" {
		opts.Path = "/healthz"
	}
	if opts.Interval <= 0 {
		opts.Interval = 5 * time.Second
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	opts.Fall = max(opts.Fall, 1)
	opts.Rise = max(opts.Rise, 1)
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Checker{
		pool: pool,
		opts: opts,
		client: &http.Client{
			Transport: opts.Transport,
			Timeout:   opts.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Checker) Run(ctx context.Context) {
	c.CheckAll(ctx)
	ticker := time.NewTicker(c.opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.CheckAll(ctx)
		}
	}
}

func (c *Checker) CheckAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, u := range c.pool.upstreams {
		wg.Go(func() {
			c.check(ctx, u)
		})
	}
	wg.Wait()
}

func (c *Checker) check(ctx context.Context, u *Upstream) {
	err := c.probe(ctx, u)
	if ctx.Err() != nil {
		return
	}
	if !u.record(err == nil, c.opts.Fall, c.opts.Rise) {
		return
	}
	healthy := err == nil
	if healthy {
		c.opts.Logger.Info("upstream is healthy again", "upstream", u.Name())
	} else {
		c.opts.Logger.Warn("upstream marked unhealthy", "upstream", u.Name(), "error", err.Error())
	}
	if c.opts.OnChange != nil {
		c.opts.OnChange(u, healthy)
	}
}

func (c *Checker) probe(ctx context.Context, u *Upstream) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.URL.JoinPath(c.opts.Path).String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "loriel-shield-healthcheck")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("health check returned %d", resp.StatusCode)
	}
	return nil
}
