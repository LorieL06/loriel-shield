package waf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LorieL06/loriel-shield/internal/clientip"
	"github.com/LorieL06/loriel-shield/internal/iplist"
	"github.com/LorieL06/loriel-shield/internal/normalize"
	"github.com/LorieL06/loriel-shield/internal/ratelimit"
	"github.com/LorieL06/loriel-shield/internal/rules"
	"github.com/LorieL06/loriel-shield/internal/upstream"
)

type Mode string

const (
	ModeBlock  Mode = "block"
	ModeDetect Mode = "detect"
)

const (
	DecisionAllow         = "allow"
	DecisionAllowListed   = "allow_listed"
	DecisionDetect        = "detect"
	DecisionBlock         = "block"
	DecisionRateLimited   = "rate_limited"
	DecisionIPBlocked     = "ip_blocked"
	DecisionPathDenied    = "path_denied"
	DecisionMethod        = "method_not_allowed"
	DecisionBodyTooLarge  = "body_too_large"
	DecisionHeaderLimit   = "header_limit"
	DecisionURITooLong    = "uri_too_long"
	DecisionBadRequest    = "bad_request"
	DecisionNoUpstream    = "no_upstream"
	DecisionUpstreamError = "upstream_error"
)

type Limits struct {
	MaxBodyBytes   int64
	MaxHeaderBytes int
	MaxHeaders     int
	MaxURLLength   int
}

type PathAction string

const (
	PathDeny           PathAction = "deny"
	PathSkipInspection PathAction = "skip_inspection"
)

type PathRule struct {
	ID        string
	Prefix    string
	Methods   []string
	Action    PathAction
	AllowFrom *iplist.List
}

func (p PathRule) matches(cleanPath, method string) bool {
	if len(p.Methods) > 0 && !slices.Contains(p.Methods, method) {
		return false
	}
	if p.Prefix == "/" || cleanPath == p.Prefix {
		return true
	}
	return strings.HasPrefix(cleanPath, p.Prefix+"/")
}

type Options struct {
	Mode         Mode
	Pool         *upstream.Pool
	Engine       *rules.Engine
	Limiter      *ratelimit.Limiter
	Resolver     *clientip.Resolver
	Allow        *iplist.List
	Block        *iplist.List
	Methods      []string
	Limits       Limits
	PathRules    []PathRule
	Headers      HeaderPolicy
	PreserveHost bool
	Transport    http.RoundTripper
	Logger       *slog.Logger
	Metrics      *Metrics
}

type Shield struct {
	mode        Mode
	pool        *upstream.Pool
	engine      *rules.Engine
	limiter     *ratelimit.Limiter
	resolver    *clientip.Resolver
	allow       *iplist.List
	block       *iplist.List
	methods     map[string]bool
	allowHeader string
	limits      Limits
	pathRules   []PathRule
	headers     HeaderPolicy
	proxy       *httputil.ReverseProxy
	logger      *slog.Logger
	metrics     *Metrics
}

func New(opts Options) (*Shield, error) {
	switch {
	case opts.Pool == nil:
		return nil, errors.New("waf: pool is required")
	case opts.Engine == nil:
		return nil, errors.New("waf: rule engine is required")
	case opts.Resolver == nil:
		return nil, errors.New("waf: client ip resolver is required")
	case len(opts.Methods) == 0:
		return nil, errors.New("waf: at least one allowed method is required")
	case opts.Limits.MaxBodyBytes <= 0 || opts.Limits.MaxHeaders <= 0 || opts.Limits.MaxHeaderBytes <= 0 || opts.Limits.MaxURLLength <= 0:
		return nil, errors.New("waf: all limits must be positive")
	}
	if opts.Mode == "" {
		opts.Mode = ModeBlock
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Metrics == nil {
		opts.Metrics = NewMetrics(nil)
	}
	if opts.Transport == nil {
		opts.Transport = NewTransport(5*time.Second, 30*time.Second)
	}

	s := &Shield{
		mode:        opts.Mode,
		pool:        opts.Pool,
		engine:      opts.Engine,
		limiter:     opts.Limiter,
		resolver:    opts.Resolver,
		allow:       opts.Allow,
		block:       opts.Block,
		methods:     make(map[string]bool, len(opts.Methods)),
		allowHeader: strings.Join(opts.Methods, ", "),
		limits:      opts.Limits,
		headers:     opts.Headers,
		logger:      opts.Logger,
		metrics:     opts.Metrics,
	}
	for _, m := range opts.Methods {
		s.methods[m] = true
	}
	for _, pr := range opts.PathRules {
		pr.Prefix = normalize.CleanPath(strings.ToLower(pr.Prefix))
		s.pathRules = append(s.pathRules, pr)
	}
	s.proxy = s.newReverseProxy(opts.Transport, opts.PreserveHost)
	return s, nil
}

type transaction struct {
	id          string
	client      netip.Addr
	peer        netip.Addr
	peerTrusted bool
	decision    string
	ruleIDs     []string
	retryAfter  time.Duration
	upstream    *upstream.Upstream
	err         error
}

type txKey struct{}

func txFrom(ctx context.Context) *transaction {
	tx, _ := ctx.Value(txKey{}).(*transaction)
	return tx
}

func (s *Shield) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	tx := &transaction{
		decision:    DecisionAllow,
		peer:        clientip.PeerAddr(r.RemoteAddr),
		peerTrusted: s.resolver.PeerTrusted(r),
		client:      s.resolver.ClientIP(r),
	}
	tx.id = requestID(r, tx.peerTrusted)
	rec.Header().Set("X-Request-Id", tx.id)
	defer s.finish(rec, r, tx, start)

	if status, decision := s.inspect(rec, r, tx); status != 0 {
		s.deny(rec, tx, status, decision)
		return
	}

	u := s.pool.Next()
	if u == nil {
		s.deny(rec, tx, http.StatusServiceUnavailable, DecisionNoUpstream)
		return
	}
	tx.upstream = u
	s.proxy.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), txKey{}, tx)))
}

func (s *Shield) inspect(w http.ResponseWriter, r *http.Request, tx *transaction) (int, string) {
	if s.block.Contains(tx.client) {
		return http.StatusForbidden, DecisionIPBlocked
	}
	allowListed := s.allow.Contains(tx.client)
	if allowListed {
		tx.decision = DecisionAllowListed
	}

	if !allowListed && s.limiter != nil {
		if ok, wait := s.limiter.Allow(rateKey(tx.client)); !ok {
			tx.retryAfter = wait
			return http.StatusTooManyRequests, DecisionRateLimited
		}
	}

	if !s.methods[r.Method] {
		return http.StatusMethodNotAllowed, DecisionMethod
	}
	if len(r.RequestURI) > s.limits.MaxURLLength {
		return http.StatusRequestURITooLong, DecisionURITooLong
	}
	if !s.headersWithinLimits(r.Header) {
		return http.StatusRequestHeaderFieldsTooLarge, DecisionHeaderLimit
	}
	if r.ContentLength > s.limits.MaxBodyBytes {
		return http.StatusRequestEntityTooLarge, DecisionBodyTooLarge
	}

	skipInspection := allowListed
	cleanPath := normalize.CleanPath(normalize.Text(r.URL.EscapedPath()))
	for _, pr := range s.pathRules {
		if !pr.matches(cleanPath, r.Method) {
			continue
		}
		if pr.Action == PathDeny && !pr.AllowFrom.Contains(tx.client) {
			tx.ruleIDs = []string{pr.ID}
			return http.StatusForbidden, DecisionPathDenied
		}
		if pr.Action == PathSkipInspection {
			skipInspection = true
		}
		break
	}

	if skipInspection {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, s.limits.MaxBodyBytes)
		}
		return 0, ""
	}

	body, status := s.bufferBody(r)
	if status != 0 {
		if status == http.StatusRequestEntityTooLarge {
			return status, DecisionBodyTooLarge
		}
		return status, DecisionBadRequest
	}

	matches := s.engine.Evaluate(buildInput(r, body))
	if len(matches) == 0 {
		return 0, ""
	}
	blocking := -1
	for i, m := range matches {
		s.metrics.ruleMatch(m)
		tx.ruleIDs = append(tx.ruleIDs, m.RuleID)
		if blocking < 0 && m.Action == rules.ActionBlock {
			blocking = i
		}
	}
	if blocking >= 0 && s.mode == ModeBlock {
		tx.ruleIDs[0], tx.ruleIDs[blocking] = tx.ruleIDs[blocking], tx.ruleIDs[0]
		return http.StatusForbidden, DecisionBlock
	}
	tx.decision = DecisionDetect
	return 0, ""
}

func (s *Shield) headersWithinLimits(h http.Header) bool {
	count, size := 0, 0
	for name, values := range h {
		for _, v := range values {
			count++
			size += len(name) + len(v) + 4
		}
	}
	return count <= s.limits.MaxHeaders && size <= s.limits.MaxHeaderBytes
}

func (s *Shield) bufferBody(r *http.Request) ([]byte, int) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, 0
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, s.limits.MaxBodyBytes+1))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	if int64(len(data)) > s.limits.MaxBodyBytes {
		return nil, http.StatusRequestEntityTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.TransferEncoding = nil
	return data, 0
}

type denyBody struct {
	Status    int    `json:"status"`
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

func (s *Shield) deny(w http.ResponseWriter, tx *transaction, status int, decision string) {
	tx.decision = decision
	h := w.Header()
	s.headers.Apply(h)
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Del("Content-Length")
	switch status {
	case http.StatusMethodNotAllowed:
		h.Set("Allow", s.allowHeader)
	case http.StatusTooManyRequests:
		h.Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(tx.retryAfter.Seconds())))))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(denyBody{Status: status, Error: http.StatusText(status), RequestID: tx.id})
}

func (s *Shield) finish(rec *recorder, r *http.Request, tx *transaction, start time.Time) {
	elapsed := time.Since(start)
	s.metrics.request(tx.decision, elapsed)

	attrs := []slog.Attr{
		slog.String("request_id", tx.id),
		slog.String("client_ip", addrString(tx.client)),
		slog.String("method", r.Method),
		slog.String("host", truncate(r.Host, 128)),
		slog.String("path", truncate(r.URL.EscapedPath(), 256)),
		slog.Int("status", rec.status),
		slog.String("decision", tx.decision),
		slog.Float64("duration_ms", math.Round(float64(elapsed.Microseconds()))/1000),
		slog.Int64("bytes", rec.bytes),
	}
	if len(tx.ruleIDs) > 0 {
		attrs = append(attrs, slog.String("rule_id", tx.ruleIDs[0]))
		if len(tx.ruleIDs) > 1 {
			attrs = append(attrs, slog.Any("rules", tx.ruleIDs))
		}
	}
	level := slog.LevelInfo
	switch tx.decision {
	case DecisionAllow, DecisionAllowListed:
	case DecisionUpstreamError, DecisionNoUpstream:
		level = slog.LevelError
	default:
		level = slog.LevelWarn
		if r.URL.RawQuery != "" {
			attrs = append(attrs, slog.String("query", truncate(r.URL.RawQuery, 256)))
		}
		attrs = append(attrs, slog.String("user_agent", truncate(r.UserAgent(), 128)))
	}
	if tx.upstream != nil {
		attrs = append(attrs, slog.String("upstream", tx.upstream.Name()))
	}
	if tx.err != nil {
		attrs = append(attrs, slog.String("error", tx.err.Error()))
	}
	s.logger.LogAttrs(r.Context(), level, "request", attrs...)
}

func rateKey(a netip.Addr) string {
	if a.Is6() {
		p, err := a.Prefix(64)
		if err == nil {
			return p.String()
		}
	}
	return a.String()
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
