package waf

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LorieL06/loriel-shield/internal/clientip"
	"github.com/LorieL06/loriel-shield/internal/iplist"
	"github.com/LorieL06/loriel-shield/internal/ratelimit"
	"github.com/LorieL06/loriel-shield/internal/rules"
	"github.com/LorieL06/loriel-shield/internal/upstream"
)

type seen struct {
	Method string      `json:"method"`
	URI    string      `json:"uri"`
	Host   string      `json:"host"`
	Header http.Header `json:"header"`
	Body   string      `json:"body"`
}

func echoUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "Express")
		if r.URL.Query().Get("csp") == "own" {
			w.Header().Set("Content-Security-Policy", "default-src 'none'")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(seen{Method: r.Method, URI: r.RequestURI, Host: r.Host, Header: r.Header, Body: string(body)})
	}))
	t.Cleanup(srv.Close)
	return srv
}

type fixture struct {
	shield *Shield
	logs   *bytes.Buffer
}

func newFixture(t *testing.T, upstreamURL string, mutate func(*Options)) *fixture {
	t.Helper()
	pool, err := upstream.NewPool([]string{upstreamURL})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.New(rules.Options{})
	if err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	opts := Options{
		Mode:     ModeBlock,
		Pool:     pool,
		Engine:   engine,
		Resolver: clientip.New(nil),
		Methods:  []string{"GET", "HEAD", "POST"},
		Limits:   Limits{MaxBodyBytes: 1024, MaxHeaderBytes: 4096, MaxHeaders: 30, MaxURLLength: 512},
		Headers: HeaderPolicy{
			FrameOptions:          "DENY",
			ReferrerPolicy:        "no-referrer",
			ContentSecurityPolicy: "default-src 'self'",
			RemoveServer:          true,
		},
		PreserveHost: true,
		Logger:       slog.New(slog.NewJSONHandler(logs, nil)),
	}
	if mutate != nil {
		mutate(&opts)
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{shield: s, logs: logs}
}

func (f *fixture) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.shield.ServeHTTP(rec, req)
	return rec
}

func (f *fixture) lastLog(t *testing.T) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(f.logs.String()), "\n")
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &entry); err != nil {
		t.Fatalf("log line is not json: %v", err)
	}
	return entry
}

func TestNewValidatesOptions(t *testing.T) {
	pool, _ := upstream.NewPool([]string{"http://a:1"})
	engine, _ := rules.New(rules.Options{})
	limits := Limits{MaxBodyBytes: 1, MaxHeaderBytes: 1, MaxHeaders: 1, MaxURLLength: 1}
	resolver := clientip.New(nil)
	tests := []Options{
		{Engine: engine, Resolver: resolver, Methods: []string{"GET"}, Limits: limits},
		{Pool: pool, Resolver: resolver, Methods: []string{"GET"}, Limits: limits},
		{Pool: pool, Engine: engine, Methods: []string{"GET"}, Limits: limits},
		{Pool: pool, Engine: engine, Resolver: resolver, Limits: limits},
		{Pool: pool, Engine: engine, Resolver: resolver, Methods: []string{"GET"}},
	}
	for i, opts := range tests {
		if _, err := New(opts); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestCleanRequestIsProxied(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)
	req := httptest.NewRequest("GET", "http://shop.example/products?id=42", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	rec := f.do(req)

	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	var got seen
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.URI != "/products?id=42" || got.Host != "shop.example" {
		t.Fatalf("upstream saw %+v", got)
	}
	if got.Header.Get("X-Forwarded-For") != "203.0.113.9" || got.Header.Get("X-Real-Ip") != "203.0.113.9" {
		t.Fatalf("forwarded headers %v", got.Header)
	}
	if got.Header.Get("X-Forwarded-Proto") != "http" || got.Header.Get("X-Forwarded-Host") != "shop.example" {
		t.Fatalf("proto/host headers %v", got.Header)
	}
	if id := rec.Header().Get("X-Request-Id"); len(id) != 24 || got.Header.Get("X-Request-Id") != id {
		t.Fatalf("request id %q vs upstream %q", id, got.Header.Get("X-Request-Id"))
	}
	h := rec.Header()
	if h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
		t.Fatalf("leaky headers not removed: %v", h)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("security headers missing: %v", h)
	}
	if h.Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("default csp missing: %v", h)
	}
	if entry := f.lastLog(t); entry["decision"] != "allow" || entry["upstream"] == nil {
		t.Fatalf("log entry %v", entry)
	}
}

func TestUpstreamCSPPassesThrough(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)
	rec := f.do(httptest.NewRequest("GET", "/?csp=own", nil))
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'none'" {
		t.Fatalf("upstream csp overwritten: %q", got)
	}
}

func TestBlockedRequestShape(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)
	rec := f.do(httptest.NewRequest("GET", "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d", rec.Code)
	}
	var body denyBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != 403 || body.RequestID != rec.Header().Get("X-Request-Id") {
		t.Fatalf("deny body %+v", body)
	}
	if strings.Contains(rec.Body.String(), "SQLI") {
		t.Fatal("rule id must not leak to the client")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("deny headers %v", rec.Header())
	}
	entry := f.lastLog(t)
	if entry["decision"] != "block" || entry["rule_id"] != "SQLI-001" || entry["level"] != "WARN" {
		t.Fatalf("log entry %v", entry)
	}
	if entry["query"] == nil {
		t.Fatal("blocked request log must include the query")
	}
}

func TestDetectModeForwardsAndLogs(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, func(o *Options) { o.Mode = ModeDetect })
	rec := f.do(httptest.NewRequest("GET", "/?q=<script>alert(1)</script>", nil))
	if rec.Code != 200 {
		t.Fatalf("detect mode must forward, got %d", rec.Code)
	}
	entry := f.lastLog(t)
	if entry["decision"] != "detect" || entry["rule_id"] != "XSS-001" {
		t.Fatalf("log entry %v", entry)
	}
	rules, ok := entry["rules"].([]any)
	if !ok || len(rules) < 2 {
		t.Fatalf("all matched rules should be logged, got %v", entry["rules"])
	}
}

func TestLogOnlyRuleDoesNotBlock(t *testing.T) {
	up := echoUpstream(t)
	engine, _ := rules.New(rules.Options{LogOnly: []string{"SCAN-001"}})
	f := newFixture(t, up.URL, func(o *Options) { o.Engine = engine })
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "Nikto/2.5")
	if rec := f.do(req); rec.Code != 200 {
		t.Fatalf("log only rule blocked: %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["decision"] != "detect" || entry["rule_id"] != "SCAN-001" {
		t.Fatalf("log entry %v", entry)
	}
}

func TestBlockingRuleIsReportedFirst(t *testing.T) {
	up := echoUpstream(t)
	engine, _ := rules.New(rules.Options{LogOnly: []string{"SQLI-001"}})
	f := newFixture(t, up.URL, func(o *Options) { o.Engine = engine })
	rec := f.do(httptest.NewRequest("GET", "/?q=1+union+select+1+into+outfile+'/x'", nil))
	if rec.Code != 403 {
		t.Fatalf("status %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["rule_id"] != "SQLI-005" {
		t.Fatalf("rule_id should be the blocking rule, got %v", entry["rule_id"])
	}
}

func TestRequestLimits(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)

	tests := []struct {
		name     string
		req      func() *http.Request
		status   int
		decision string
	}{
		{"method", func() *http.Request { return httptest.NewRequest("DELETE", "/", nil) }, 405, DecisionMethod},
		{"uri", func() *http.Request { return httptest.NewRequest("GET", "/?q="+strings.Repeat("a", 600), nil) }, 414, DecisionURITooLong},
		{"header count", func() *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			for i := range 40 {
				r.Header.Add("X-Pad", strings.Repeat("x", i))
			}
			return r
		}, 431, DecisionHeaderLimit},
		{"header bytes", func() *http.Request {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("X-Big", strings.Repeat("x", 5000))
			return r
		}, 431, DecisionHeaderLimit},
		{"declared body", func() *http.Request {
			return httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 2000)))
		}, 413, DecisionBodyTooLarge},
		{"chunked body", func() *http.Request {
			r := httptest.NewRequest("POST", "/", io.MultiReader(strings.NewReader(strings.Repeat("a", 2000))))
			r.ContentLength = -1
			return r
		}, 413, DecisionBodyTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := f.do(tt.req())
			if rec.Code != tt.status {
				t.Fatalf("status %d, want %d", rec.Code, tt.status)
			}
			if entry := f.lastLog(t); entry["decision"] != tt.decision {
				t.Fatalf("decision %v, want %s", entry["decision"], tt.decision)
			}
		})
	}
	rec := f.do(httptest.NewRequest("DELETE", "/", nil))
	if rec.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("Allow header %q", rec.Header().Get("Allow"))
	}
}

func TestChunkedBodyIsBufferedForUpstream(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)
	req := httptest.NewRequest("POST", "/form", io.MultiReader(strings.NewReader("name=bora")))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := f.do(req)
	var got seen
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != 200 || got.Body != "name=bora" {
		t.Fatalf("status %d upstream body %q", rec.Code, got.Body)
	}
}

func TestRateLimit(t *testing.T) {
	up := echoUpstream(t)
	now := time.Unix(1700000000, 0)
	limiter := ratelimit.New(1, 2, 100, time.Minute, func() time.Time { return now })
	f := newFixture(t, up.URL, func(o *Options) { o.Limiter = limiter })

	codes := []int{}
	var last *httptest.ResponseRecorder
	for range 3 {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "198.51.100.4:1000"
		last = f.do(req)
		codes = append(codes, last.Code)
	}
	if !slices.Equal(codes, []int{200, 200, 429}) {
		t.Fatalf("codes %v", codes)
	}
	if last.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After %q", last.Header().Get("Retry-After"))
	}
	other := httptest.NewRequest("GET", "/", nil)
	other.RemoteAddr = "198.51.100.5:1000"
	if rec := f.do(other); rec.Code != 200 {
		t.Fatalf("other client limited: %d", rec.Code)
	}
}

func TestIPv6ClientsShareASlash64Bucket(t *testing.T) {
	a := rateKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := rateKey(netip.MustParseAddr("2001:db8:1:2:bbbb::9"))
	c := rateKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c || a != "2001:db8:1:2::/64" {
		t.Fatalf("keys %s %s %s", a, b, c)
	}
	if rateKey(netip.MustParseAddr("192.0.2.1")) != "192.0.2.1" {
		t.Fatal("ipv4 key")
	}
}

func TestIPLists(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, func(o *Options) {
		o.Block = iplist.MustParse("198.51.100.0/24")
		o.Allow = iplist.MustParse("192.0.2.10")
	})
	blocked := httptest.NewRequest("GET", "/", nil)
	blocked.RemoteAddr = "198.51.100.77:1"
	if rec := f.do(blocked); rec.Code != 403 {
		t.Fatalf("blocked ip got %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["decision"] != DecisionIPBlocked {
		t.Fatalf("decision %v", entry["decision"])
	}

	trusted := httptest.NewRequest("GET", "/?q=<script>", nil)
	trusted.RemoteAddr = "192.0.2.10:1"
	if rec := f.do(trusted); rec.Code != 200 {
		t.Fatalf("allow listed ip got %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["decision"] != DecisionAllowListed {
		t.Fatalf("decision %v", entry["decision"])
	}
}

func TestSpoofedForwardedForFromUntrustedPeer(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, func(o *Options) {
		o.Block = iplist.MustParse("203.0.113.66")
		o.Resolver = clientip.New(iplist.MustParse("10.0.0.0/8"))
	})

	spoofed := httptest.NewRequest("GET", "/", nil)
	spoofed.RemoteAddr = "203.0.113.66:4000"
	spoofed.Header.Set("X-Forwarded-For", "192.0.2.1")
	spoofed.Header.Set("X-Request-Id", "attacker-chosen")
	rec := f.do(spoofed)
	if rec.Code != 403 {
		t.Fatalf("spoofing xff must not escape the block list, got %d", rec.Code)
	}
	if rec.Header().Get("X-Request-Id") == "attacker-chosen" {
		t.Fatal("request id from untrusted peer must be ignored")
	}

	viaProxy := httptest.NewRequest("GET", "/", nil)
	viaProxy.RemoteAddr = "10.0.0.5:4000"
	viaProxy.Header.Set("X-Forwarded-For", "192.0.2.1")
	viaProxy.Header.Set("X-Forwarded-Proto", "https")
	viaProxy.Header.Set("X-Request-Id", "lb-1234")
	rec = f.do(viaProxy)
	var got seen
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Header.Get("X-Forwarded-For") != "192.0.2.1, 10.0.0.5" || got.Header.Get("X-Real-Ip") != "192.0.2.1" {
		t.Fatalf("forwarded chain %v", got.Header)
	}
	if got.Header.Get("X-Forwarded-Proto") != "https" || rec.Header().Get("X-Request-Id") != "lb-1234" {
		t.Fatalf("trusted proxy headers not honoured: %v / %v", got.Header, rec.Header())
	}

	direct := httptest.NewRequest("GET", "/", nil)
	direct.RemoteAddr = "192.0.2.50:4000"
	direct.Header.Set("X-Forwarded-For", "1.1.1.1")
	direct.Header.Set("X-Forwarded-Proto", "https")
	rec = f.do(direct)
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Header.Get("X-Forwarded-For") != "192.0.2.50" || got.Header.Get("X-Forwarded-Proto") != "http" {
		t.Fatalf("untrusted forwarded headers leaked upstream: %v", got.Header)
	}
}

func TestPathRules(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, func(o *Options) {
		o.PathRules = []PathRule{
			{ID: "admin", Prefix: "/Admin/", Action: PathDeny, AllowFrom: iplist.MustParse("10.0.0.0/8")},
			{ID: "upload", Prefix: "/upload", Methods: []string{"POST"}, Action: PathSkipInspection},
		}
	})
	tests := []struct {
		method, target, remote string
		body                   string
		want                   int
	}{
		{"GET", "/admin", "203.0.113.1:1", "", 403},
		{"GET", "/ADMIN/users", "203.0.113.1:1", "", 403},
		{"GET", "/public/../admin/", "203.0.113.1:1", "", 403},
		{"GET", "//admin", "203.0.113.1:1", "", 403},
		{"GET", "/%61dmin", "203.0.113.1:1", "", 403},
		{"GET", "/administrator", "203.0.113.1:1", "", 200},
		{"GET", "/admin", "10.1.2.3:1", "", 200},
		{"POST", "/upload", "203.0.113.1:1", "<script>raw bytes</script>", 200},
		{"POST", "/upload", "203.0.113.1:1", strings.Repeat("a", 2000), 413},
		{"POST", "/uploads", "203.0.113.1:1", "<script>", 403},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(tt.method, "http://x"+tt.target, strings.NewReader(tt.body))
		if tt.body == "" {
			req.Body = http.NoBody
		}
		if tt.target == "/upload" && len(tt.body) > 1024 {
			req.ContentLength = -1
		}
		req.RemoteAddr = tt.remote
		if rec := f.do(req); rec.Code != tt.want {
			t.Errorf("%s %s from %s: got %d, want %d", tt.method, tt.target, tt.remote, rec.Code, tt.want)
		}
	}
}

func TestNoHealthyUpstream(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, nil)
	f.shield.pool.Upstreams()[0].SetHealthy(false)
	rec := f.do(httptest.NewRequest("GET", "/", nil))
	if rec.Code != 503 {
		t.Fatalf("status %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["decision"] != DecisionNoUpstream || entry["level"] != "ERROR" {
		t.Fatalf("log entry %v", entry)
	}
}

func TestUpstreamDown(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	f := newFixture(t, url, nil)
	rec := f.do(httptest.NewRequest("GET", "/", nil))
	if rec.Code != 502 {
		t.Fatalf("status %d", rec.Code)
	}
	entry := f.lastLog(t)
	if entry["decision"] != DecisionUpstreamError || entry["error"] == nil {
		t.Fatalf("log entry %v", entry)
	}
}

func TestUpstreamTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	f := newFixture(t, slow.URL, func(o *Options) {
		o.Transport = NewTransport(time.Second, 50*time.Millisecond)
	})
	if rec := f.do(httptest.NewRequest("GET", "/", nil)); rec.Code != 504 {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestBuildInput(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/%2e%2e/items?a=1&B=%3Cx%3E&&flag", strings.NewReader(`{"name":"\u003cscript\u003e","nested":{"list":["ok", {"deep":"UNION SELECT"}]},"n":5}`))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "Mozilla/5.0 TEST")
	req.Header.Set("X-Custom", "${JNDI:ldap://x}")
	body, _ := io.ReadAll(req.Body)
	in := buildInput(req, body)

	if in.Path != "/api/../items" {
		t.Errorf("path %q", in.Path)
	}
	if !slices.Equal(in.Query, []string{"a", "1", "b", "<x>", "flag"}) {
		t.Errorf("query %q", in.Query)
	}
	if in.UserAgent != "mozilla/5.0 test" {
		t.Errorf("ua %q", in.UserAgent)
	}
	if !slices.Contains(in.Headers, "${jndi:ldap://x}") || slices.Contains(in.Headers, in.UserAgent) {
		t.Errorf("headers %q", in.Headers)
	}
	for _, want := range []string{"<script>", "union select", "deep", "nested"} {
		if !slices.Contains(in.Body, want) {
			t.Errorf("json body values %q missing %q", in.Body, want)
		}
	}
}

func TestBodyValues(t *testing.T) {
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("comment", "<img src=x onerror=alert(1)>")
	fw, _ := mw.CreateFormFile("avatar", "../../etc/cron.d/evil")
	_, _ = fw.Write([]byte("\x89PNG binary that is never inspected <script>"))
	_ = mw.Close()

	tests := []struct {
		name        string
		contentType string
		body        string
		want        []string
		notWant     string
	}{
		{"form", "application/x-www-form-urlencoded", "user=bora&pass=%27+or+1%3D1", []string{"user", "bora", "pass", "' or 1=1"}, ""},
		{"broken json falls back", "application/json", `{"a": "<script>`, []string{`{"a": "<script>`}, ""},
		{"problem json", "application/problem+json", `{"detail":"X"}`, []string{"detail", "x"}, ""},
		{"text", "text/plain", "Hello", []string{"hello"}, ""},
		{"xml", "application/xml", "<A>1</A>", []string{"<a>1</a>"}, ""},
		{"missing type", "", "RAW", []string{"raw"}, ""},
		{"binary ignored", "application/octet-stream", "<script>", nil, ""},
		{"multipart", mw.FormDataContentType(), mp.String(), []string{"comment", "<img src=x onerror=alert(1)>", "avatar", "../../etc/cron.d/evil"}, "png"},
		{"multipart without boundary", "multipart/form-data", "--x", []string{"--x"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bodyValues(tt.contentType, []byte(tt.body))
			for _, w := range tt.want {
				if !slices.Contains(got, w) {
					t.Fatalf("values %q missing %q", got, w)
				}
			}
			if tt.want == nil && got != nil {
				t.Fatalf("expected nothing, got %q", got)
			}
			if tt.notWant != "" {
				for _, v := range got {
					if strings.Contains(v, tt.notWant) {
						t.Fatalf("file content was inspected: %q", got)
					}
				}
			}
		})
	}
}

func TestMultipartTraversalFilenameIsBlocked(t *testing.T) {
	up := echoUpstream(t)
	f := newFixture(t, up.URL, func(o *Options) { o.Limits.MaxBodyBytes = 1 << 16 })
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	fw, _ := mw.CreateFormFile("file", `..\..\..\inetpub\wwwroot\shell.aspx`)
	_, _ = fw.Write([]byte("data"))
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/profile", &mp)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if rec := f.do(req); rec.Code != 403 {
		t.Fatalf("status %d", rec.Code)
	}
	if entry := f.lastLog(t); entry["rule_id"] != "TRAV-001" {
		t.Fatalf("rule %v", entry["rule_id"])
	}
}

func TestHeaderPolicy(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Apache")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	HeaderPolicy{HSTS: true, HSTSMaxAge: 600, HSTSIncludeSubdomains: true, FrameOptions: "DENY", RemoveServer: true}.Apply(h)
	if h.Get("Server") != "" || h.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("headers %v", h)
	}
	if h.Get("Strict-Transport-Security") != "max-age=600; includeSubDomains" {
		t.Fatalf("hsts %q", h.Get("Strict-Transport-Security"))
	}
	keep := http.Header{}
	keep.Set("Server", "Apache")
	HeaderPolicy{}.Apply(keep)
	if keep.Get("Server") != "Apache" || keep.Get("Strict-Transport-Security") != "" || keep.Get("Referrer-Policy") != "" {
		t.Fatalf("disabled policy changed headers: %v", keep)
	}
}

func TestValidRequestID(t *testing.T) {
	tests := map[string]bool{
		"abc-123_X.y":           true,
		"":                      false,
		strings.Repeat("a", 65): false,
		"has space":             false,
		"inject\nnewline":       false,
	}
	for in, want := range tests {
		if got := validRequestID(in); got != want {
			t.Errorf("validRequestID(%q) = %v", in, got)
		}
	}
}

func TestRecorderFlushAndStatus(t *testing.T) {
	inner := httptest.NewRecorder()
	r := &recorder{ResponseWriter: inner, status: 200}
	r.Flush()
	r.WriteHeader(500)
	_, _ = r.Write([]byte("hi"))
	if r.status != 200 || r.bytes != 2 || !inner.Flushed || r.Unwrap() != inner {
		t.Fatalf("recorder state %+v", r)
	}
}

func TestTruncate(t *testing.T) {
	if truncate("abcdef", 3) != "abc..." || truncate("ab", 3) != "ab" {
		t.Fatal("truncate")
	}
}
