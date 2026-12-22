package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewPoolValidation(t *testing.T) {
	for _, bad := range [][]string{nil, {"ftp://x"}, {"http://"}, {"://bad"}} {
		if _, err := NewPool(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
}

func TestRoundRobin(t *testing.T) {
	p, err := NewPool([]string{"http://a:1", "http://b:2", "http://c:3"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for range 6 {
		got = append(got, p.Next().Name())
	}
	want := []string{"a:1", "b:2", "c:3", "a:1", "b:2", "c:3"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

func TestRoundRobinSkipsUnhealthy(t *testing.T) {
	p, _ := NewPool([]string{"http://a:1", "http://b:2", "http://c:3"})
	p.Upstreams()[1].SetHealthy(false)
	for range 10 {
		if p.Next().Name() == "b:2" {
			t.Fatal("unhealthy upstream was selected")
		}
	}
	if p.HealthyCount() != 2 {
		t.Fatalf("healthy = %d", p.HealthyCount())
	}
	for _, u := range p.Upstreams() {
		u.SetHealthy(false)
	}
	if p.Next() != nil {
		t.Fatal("expected nil when nothing is healthy")
	}
}

func TestNextIsSafeForConcurrentUse(t *testing.T) {
	p, _ := NewPool([]string{"http://a:1", "http://b:2"})
	counts := map[string]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				name := p.Next().Name()
				mu.Lock()
				counts[name]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if counts["a:1"] != 4000 || counts["b:2"] != 4000 {
		t.Fatalf("uneven distribution %v", counts)
	}
}

func TestCheckerThresholds(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	p, _ := NewPool([]string{srv.URL})
	u := p.Upstreams()[0]
	var changes []bool
	c := NewChecker(p, CheckerOptions{
		Path:    "/ready",
		Timeout: time.Second,
		Fall:    2,
		Rise:    2,
		OnChange: func(_ *Upstream, healthy bool) {
			changes = append(changes, healthy)
		},
	})
	ctx := context.Background()

	c.CheckAll(ctx)
	if !u.Healthy() || len(changes) != 0 {
		t.Fatal("healthy upstream must stay healthy without events")
	}
	status.Store(http.StatusServiceUnavailable)
	c.CheckAll(ctx)
	if !u.Healthy() {
		t.Fatal("one failure is below the fall threshold")
	}
	c.CheckAll(ctx)
	if u.Healthy() {
		t.Fatal("two failures must mark the upstream down")
	}
	status.Store(http.StatusOK)
	c.CheckAll(ctx)
	if u.Healthy() {
		t.Fatal("one success is below the rise threshold")
	}
	c.CheckAll(ctx)
	if !u.Healthy() {
		t.Fatal("two successes must bring the upstream back")
	}
	if len(changes) != 2 || changes[0] || !changes[1] {
		t.Fatalf("changes = %v, want [false true]", changes)
	}
}

func TestCheckerUnreachableAndRedirect(t *testing.T) {
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer redirect.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	p, _ := NewPool([]string{redirect.URL, deadURL})
	c := NewChecker(p, CheckerOptions{Timeout: 500 * time.Millisecond, Fall: 1})
	c.CheckAll(context.Background())
	ups := p.Upstreams()
	if !ups[0].Healthy() {
		t.Fatal("a 302 counts as alive and must not be followed")
	}
	if ups[1].Healthy() {
		t.Fatal("unreachable upstream must be marked down")
	}
}

func TestCheckerRunStopsOnCancel(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	p, _ := NewPool([]string{srv.URL})
	c := NewChecker(p, CheckerOptions{Interval: 20 * time.Millisecond, Timeout: 10 * time.Millisecond})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if hits.Load() < 3 {
		t.Fatalf("expected periodic checks, got %d", hits.Load())
	}
}
