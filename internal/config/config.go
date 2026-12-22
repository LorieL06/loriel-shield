package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/LorieL06/loriel-shield/internal/iplist"
)

const (
	ModeBlock  = "block"
	ModeDetect = "detect"
)

type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var raw string
	if err := node.Decode(&raw); err != nil {
		return fmt.Errorf("line %d: duration must be a string like 5s", node.Line)
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", node.Line, raw)
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return d.String(), nil
}

type Config struct {
	Listen         string      `yaml:"listen"`
	AdminListen    string      `yaml:"admin_listen"`
	Mode           string      `yaml:"mode"`
	PreserveHost   bool        `yaml:"preserve_host"`
	TLS            TLS         `yaml:"tls"`
	Upstreams      []string    `yaml:"upstreams"`
	HealthCheck    HealthCheck `yaml:"health_check"`
	TrustedProxies []string    `yaml:"trusted_proxies"`
	IPAllow        []string    `yaml:"ip_allow"`
	IPBlock        []string    `yaml:"ip_block"`
	AllowedMethods []string    `yaml:"allowed_methods"`
	Limits         Limits      `yaml:"limits"`
	RateLimit      RateLimit   `yaml:"rate_limit"`
	Timeouts       Timeouts    `yaml:"timeouts"`
	Headers        Headers     `yaml:"headers"`
	Rules          Rules       `yaml:"rules"`
	PathRules      []PathRule  `yaml:"path_rules"`
	Log            Log         `yaml:"log"`
}

type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

func (t TLS) Enabled() bool {
	return t.CertFile != "" && t.KeyFile != ""
}

type HealthCheck struct {
	Path          string   `yaml:"path"`
	Interval      Duration `yaml:"interval"`
	Timeout       Duration `yaml:"timeout"`
	FallThreshold int      `yaml:"fall_threshold"`
	RiseThreshold int      `yaml:"rise_threshold"`
}

type Limits struct {
	MaxBodyBytes   int64 `yaml:"max_body_bytes"`
	MaxHeaderBytes int   `yaml:"max_header_bytes"`
	MaxHeaders     int   `yaml:"max_headers"`
	MaxURLLength   int   `yaml:"max_url_length"`
}

type RateLimit struct {
	Enabled           bool     `yaml:"enabled"`
	RequestsPerSecond float64  `yaml:"requests_per_second"`
	Burst             int      `yaml:"burst"`
	MaxClients        int      `yaml:"max_clients"`
	IdleTTL           Duration `yaml:"idle_ttl"`
}

type Timeouts struct {
	ReadHeader Duration `yaml:"read_header"`
	Read       Duration `yaml:"read"`
	Write      Duration `yaml:"write"`
	Idle       Duration `yaml:"idle"`
	Dial       Duration `yaml:"dial"`
	Upstream   Duration `yaml:"upstream"`
	Shutdown   Duration `yaml:"shutdown"`
}

type Headers struct {
	HSTS                  bool   `yaml:"hsts"`
	HSTSMaxAge            int    `yaml:"hsts_max_age"`
	HSTSIncludeSubdomains bool   `yaml:"hsts_include_subdomains"`
	FrameOptions          string `yaml:"frame_options"`
	ReferrerPolicy        string `yaml:"referrer_policy"`
	ContentSecurityPolicy string `yaml:"content_security_policy"`
	RemoveServer          bool   `yaml:"remove_server"`
}

type Rules struct {
	Disabled  []string     `yaml:"disabled"`
	LogOnly   []string     `yaml:"log_only"`
	WordPress bool         `yaml:"wordpress"`
	Custom    []CustomRule `yaml:"custom"`
}

type CustomRule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Targets     []string `yaml:"targets"`
	Pattern     string   `yaml:"pattern"`
	Action      string   `yaml:"action"`
}

type PathRule struct {
	ID        string   `yaml:"id"`
	Prefix    string   `yaml:"prefix"`
	Methods   []string `yaml:"methods"`
	Action    string   `yaml:"action"`
	AllowFrom []string `yaml:"allow_from"`
}

type Log struct {
	Level string `yaml:"level"`
}

func (l Log) SlogLevel() slog.Level {
	switch strings.ToLower(l.Level) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func Default() Config {
	return Config{
		Listen:       ":8080",
		AdminListen:  "127.0.0.1:9090",
		Mode:         ModeBlock,
		PreserveHost: true,
		HealthCheck: HealthCheck{
			Path:          "/healthz",
			Interval:      Duration{5 * time.Second},
			Timeout:       Duration{2 * time.Second},
			FallThreshold: 2,
			RiseThreshold: 1,
		},
		AllowedMethods: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		Limits: Limits{
			MaxBodyBytes:   1 << 20,
			MaxHeaderBytes: 16 << 10,
			MaxHeaders:     100,
			MaxURLLength:   4096,
		},
		RateLimit: RateLimit{
			Enabled:           true,
			RequestsPerSecond: 10,
			Burst:             20,
			MaxClients:        100000,
			IdleTTL:           Duration{10 * time.Minute},
		},
		Timeouts: Timeouts{
			ReadHeader: Duration{5 * time.Second},
			Read:       Duration{30 * time.Second},
			Write:      Duration{60 * time.Second},
			Idle:       Duration{120 * time.Second},
			Dial:       Duration{5 * time.Second},
			Upstream:   Duration{30 * time.Second},
			Shutdown:   Duration{15 * time.Second},
		},
		Headers: Headers{
			HSTSMaxAge:     31536000,
			FrameOptions:   "DENY",
			ReferrerPolicy: "strict-origin-when-cross-origin",
			RemoveServer:   true,
		},
		Log: Log{Level: "info"},
	}
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

func Parse(r io.Reader) (*Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config:\n%w", err)
	}
	return &cfg, nil
}

var (
	methodToken = regexp.MustCompile(`^[A-Z]+$`)
	ruleID      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

var validTargets = map[string]bool{
	"path":       true,
	"query":      true,
	"body":       true,
	"user_agent": true,
	"headers":    true,
}

func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		bad("listen: %q is not host:port", c.Listen)
	}
	if c.AdminListen != "" {
		if _, _, err := net.SplitHostPort(c.AdminListen); err != nil {
			bad("admin_listen: %q is not host:port", c.AdminListen)
		}
		if c.AdminListen == c.Listen {
			bad("admin_listen must differ from listen")
		}
	}
	if c.Mode != ModeBlock && c.Mode != ModeDetect {
		bad("mode: must be %q or %q, got %q", ModeBlock, ModeDetect, c.Mode)
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		bad("tls: cert_file and key_file must be set together")
	}

	if len(c.Upstreams) == 0 {
		bad("upstreams: at least one upstream is required")
	}
	seen := map[string]bool{}
	for i, raw := range c.Upstreams {
		u, err := url.Parse(raw)
		switch {
		case err != nil:
			bad("upstreams[%d]: %v", i, err)
		case u.Scheme != "http" && u.Scheme != "https":
			bad("upstreams[%d]: scheme must be http or https", i)
		case u.Host == "":
			bad("upstreams[%d]: host is missing", i)
		case seen[u.String()]:
			bad("upstreams[%d]: duplicate upstream %s", i, u)
		}
		if err == nil {
			seen[u.String()] = true
		}
	}

	hc := c.HealthCheck
	if !strings.HasPrefix(hc.Path, "/") {
		bad("health_check.path must start with /")
	}
	if hc.Interval.Duration <= 0 || hc.Timeout.Duration <= 0 {
		bad("health_check.interval and health_check.timeout must be positive")
	} else if hc.Timeout.Duration >= hc.Interval.Duration {
		bad("health_check.timeout must be shorter than the interval")
	}
	if hc.FallThreshold < 1 || hc.RiseThreshold < 1 {
		bad("health_check thresholds must be at least 1")
	}

	for name, list := range map[string][]string{
		"trusted_proxies": c.TrustedProxies,
		"ip_allow":        c.IPAllow,
		"ip_block":        c.IPBlock,
	} {
		if _, err := iplist.Parse(list); err != nil {
			bad("%s: %v", name, err)
		}
	}

	if len(c.AllowedMethods) == 0 {
		bad("allowed_methods: at least one method is required")
	}
	for _, m := range c.AllowedMethods {
		if !methodToken.MatchString(m) {
			bad("allowed_methods: %q must be an uppercase method name", m)
		}
	}

	if c.Limits.MaxBodyBytes <= 0 {
		bad("limits.max_body_bytes must be positive")
	}
	if c.Limits.MaxHeaderBytes < 1024 {
		bad("limits.max_header_bytes must be at least 1024")
	}
	if c.Limits.MaxHeaders <= 0 {
		bad("limits.max_headers must be positive")
	}
	if c.Limits.MaxURLLength < 16 {
		bad("limits.max_url_length must be at least 16")
	}

	if rl := c.RateLimit; rl.Enabled {
		if rl.RequestsPerSecond <= 0 {
			bad("rate_limit.requests_per_second must be positive")
		}
		if rl.Burst < 1 {
			bad("rate_limit.burst must be at least 1")
		}
		if rl.MaxClients < 1 {
			bad("rate_limit.max_clients must be at least 1")
		}
		if rl.IdleTTL.Duration <= 0 {
			bad("rate_limit.idle_ttl must be positive")
		}
	}

	t := c.Timeouts
	for name, d := range map[string]Duration{
		"read_header": t.ReadHeader,
		"read":        t.Read,
		"write":       t.Write,
		"idle":        t.Idle,
		"dial":        t.Dial,
		"upstream":    t.Upstream,
		"shutdown":    t.Shutdown,
	} {
		if d.Duration <= 0 {
			bad("timeouts.%s must be positive", name)
		}
	}

	switch c.Headers.FrameOptions {
	case "", "DENY", "SAMEORIGIN":
	default:
		bad("headers.frame_options must be DENY, SAMEORIGIN or empty")
	}
	if c.Headers.HSTSMaxAge < 0 {
		bad("headers.hsts_max_age must not be negative")
	}

	switch strings.ToLower(c.Log.Level) {
	case "debug", "info", "warn", "error":
	default:
		bad("log.level must be debug, info, warn or error")
	}

	errs = append(errs, c.validatePathRules()...)
	errs = append(errs, c.validateCustomRules()...)
	return errors.Join(errs...)
}

func (c *Config) validatePathRules() []error {
	var errs []error
	ids := map[string]bool{}
	for i, pr := range c.PathRules {
		where := fmt.Sprintf("path_rules[%d]", i)
		if !ruleID.MatchString(pr.ID) {
			errs = append(errs, fmt.Errorf("%s: id is missing or has invalid characters", where))
		} else if ids[pr.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id %q", where, pr.ID))
		}
		ids[pr.ID] = true
		if !strings.HasPrefix(pr.Prefix, "/") {
			errs = append(errs, fmt.Errorf("%s: prefix must start with /", where))
		}
		switch pr.Action {
		case "deny", "skip_inspection":
		default:
			errs = append(errs, fmt.Errorf("%s: action must be deny or skip_inspection", where))
		}
		if len(pr.AllowFrom) > 0 && pr.Action != "deny" {
			errs = append(errs, fmt.Errorf("%s: allow_from only works with action deny", where))
		}
		for _, m := range pr.Methods {
			if !methodToken.MatchString(m) {
				errs = append(errs, fmt.Errorf("%s: %q must be an uppercase method name", where, m))
			}
		}
		if _, err := iplist.Parse(pr.AllowFrom); err != nil {
			errs = append(errs, fmt.Errorf("%s: allow_from: %v", where, err))
		}
	}
	return errs
}

func (c *Config) validateCustomRules() []error {
	var errs []error
	ids := map[string]bool{}
	for i, cr := range c.Rules.Custom {
		where := fmt.Sprintf("rules.custom[%d]", i)
		if !ruleID.MatchString(cr.ID) {
			errs = append(errs, fmt.Errorf("%s: id is missing or has invalid characters", where))
		} else if ids[cr.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id %q", where, cr.ID))
		}
		ids[cr.ID] = true
		if cr.Pattern == "" {
			errs = append(errs, fmt.Errorf("%s: pattern is required", where))
		} else if _, err := regexp.Compile(cr.Pattern); err != nil {
			errs = append(errs, fmt.Errorf("%s: pattern does not compile: %v", where, err))
		}
		if len(cr.Targets) == 0 {
			errs = append(errs, fmt.Errorf("%s: at least one target is required", where))
		}
		for _, target := range cr.Targets {
			if !validTargets[target] {
				errs = append(errs, fmt.Errorf("%s: unknown target %q", where, target))
			}
		}
		switch cr.Action {
		case "", "block", "log":
		default:
			errs = append(errs, fmt.Errorf("%s: action must be block or log", where))
		}
	}
	return errs
}
