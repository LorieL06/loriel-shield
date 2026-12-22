package metrics

import (
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestTextExposition(t *testing.T) {
	r := NewRegistry()
	reqs := r.NewCounterVec("shield_requests_total", "Requests by decision.", "decision")
	reqs.Inc("allow")
	reqs.Inc("allow")
	reqs.Add(3, "block")
	up := r.NewGaugeVec("shield_upstream_up", "Upstream health.", "upstream")
	up.Set(1, "app:3000")
	r.NewGaugeFunc("shield_clients", "Tracked clients.", func() float64 { return 42 })
	r.NewCounterFunc("shield_evictions_total", "Evictions.", func() float64 { return 7 })
	h := r.NewHistogram("shield_duration_seconds", "Latency.", []float64{0.1, 0.01, 1})
	h.Observe(0.005)
	h.Observe(0.05)
	h.Observe(0.1)
	h.Observe(3)

	var b strings.Builder
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP shield_clients Tracked clients.
# TYPE shield_clients gauge
shield_clients 42
# HELP shield_duration_seconds Latency.
# TYPE shield_duration_seconds histogram
shield_duration_seconds_bucket{le="0.01"} 1
shield_duration_seconds_bucket{le="0.1"} 3
shield_duration_seconds_bucket{le="1"} 3
shield_duration_seconds_bucket{le="+Inf"} 4
shield_duration_seconds_sum 3.155
shield_duration_seconds_count 4
# HELP shield_evictions_total Evictions.
# TYPE shield_evictions_total counter
shield_evictions_total 7
# HELP shield_requests_total Requests by decision.
# TYPE shield_requests_total counter
shield_requests_total{decision="allow"} 2
shield_requests_total{decision="block"} 3
# HELP shield_upstream_up Upstream health.
# TYPE shield_upstream_up gauge
shield_upstream_up{upstream="app:3000"} 1
`
	if b.String() != want {
		t.Fatalf("exposition mismatch\ngot:\n%s\nwant:\n%s", b.String(), want)
	}
	if h.Count() != 4 || reqs.Value("block") != 3 || up.Value("app:3000") != 1 {
		t.Fatal("accessors return wrong values")
	}
}

func TestLabelEscaping(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("x_total", "Help with \\ and\nnewline.", "path")
	c.Inc("a\"b\\c\nd")
	var b strings.Builder
	_ = r.WriteText(&b)
	if !strings.Contains(b.String(), `x_total{path="a\"b\\c\nd"} 1`) {
		t.Fatalf("label not escaped: %s", b.String())
	}
	if !strings.Contains(b.String(), `# HELP x_total Help with \\ and\nnewline.`) {
		t.Fatalf("help not escaped: %s", b.String())
	}
}

func TestMultipleLabels(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("m_total", "m", "rule", "category")
	c.Inc("SQLI-001", "sqli")
	var b strings.Builder
	_ = r.WriteText(&b)
	if !strings.Contains(b.String(), `m_total{rule="SQLI-001",category="sqli"} 1`) {
		t.Fatal(b.String())
	}
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	r.NewGaugeFunc("g", "g", func() float64 { return 1 })
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "g 1\n") {
		t.Fatal(rec.Body.String())
	}
}

func TestPanics(t *testing.T) {
	expectPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: expected panic", name)
			}
		}()
		fn()
	}
	r := NewRegistry()
	c := r.NewCounterVec("dup_total", "d", "a")
	expectPanic("duplicate", func() { r.NewCounterVec("dup_total", "d") })
	expectPanic("bad name", func() { r.NewCounterVec("bad-name", "d") })
	expectPanic("label count", func() { c.Inc() })
	expectPanic("negative", func() { c.Add(-1, "x") })
}

func TestFormatFloat(t *testing.T) {
	tests := map[float64]string{1: "1", 0.25: "0.25", 1e21: "1e+21"}
	for in, want := range tests {
		if got := formatFloat(in); got != want {
			t.Errorf("formatFloat(%v) = %s", in, got)
		}
	}
	inf := 1.0
	for range 2000 {
		inf *= 10
	}
	if formatFloat(inf) != "+Inf" || formatFloat(-inf) != "-Inf" || formatFloat(inf-inf) != "NaN" {
		t.Fatal("special values")
	}
}

func TestConcurrentUpdates(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounterVec("c_total", "c", "k")
	h := r.NewHistogram("h", "h", nil)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 100 {
				c.Inc("x")
				h.Observe(0.01)
				_ = r.WriteText(&strings.Builder{})
			}
		})
	}
	wg.Wait()
	if c.Value("x") != 1000 || h.Count() != 1000 {
		t.Fatalf("lost updates: %v %v", c.Value("x"), h.Count())
	}
}
