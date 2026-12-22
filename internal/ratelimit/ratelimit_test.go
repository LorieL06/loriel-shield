package ratelimit

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestBurstThenRefill(t *testing.T) {
	clock := newFakeClock()
	l := New(2, 3, 100, time.Minute, clock.Now)

	steps := []struct {
		advance  time.Duration
		want     bool
		wantWait time.Duration
	}{
		{0, true, 0},
		{0, true, 0},
		{0, true, 0},
		{0, false, 500 * time.Millisecond},
		{250 * time.Millisecond, false, 250 * time.Millisecond},
		{250 * time.Millisecond, true, 0},
		{0, false, 500 * time.Millisecond},
		{10 * time.Second, true, 0},
		{0, true, 0},
		{0, true, 0},
		{0, false, 500 * time.Millisecond},
	}
	for i, s := range steps {
		clock.Advance(s.advance)
		got, wait := l.Allow("1.2.3.4")
		if got != s.want || wait != s.wantWait {
			t.Fatalf("step %d: got (%v, %v), want (%v, %v)", i, got, wait, s.want, s.wantWait)
		}
	}
}

func TestKeysAreIndependent(t *testing.T) {
	clock := newFakeClock()
	l := New(1, 1, 100, time.Minute, clock.Now)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a first request must pass")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("a second request must be limited")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b must not be affected by a")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	clock := newFakeClock()
	l := New(1, 1, 3, time.Hour, clock.Now)
	for i := range 10 {
		l.Allow(fmt.Sprintf("10.0.0.%d", i))
	}
	if l.Len() != 3 {
		t.Fatalf("len = %d, want 3", l.Len())
	}
	if l.Evictions() != 7 {
		t.Fatalf("evictions = %d, want 7", l.Evictions())
	}
}

func TestEvictsLeastRecentlyUsed(t *testing.T) {
	clock := newFakeClock()
	l := New(0.001, 1, 2, time.Hour, clock.Now)
	l.Allow("old")
	l.Allow("hot")
	l.Allow("old")
	l.Allow("new")
	if ok, _ := l.Allow("old"); ok {
		t.Fatal("old was recently used and must still be limited")
	}
	if ok, _ := l.Allow("hot"); !ok {
		t.Fatal("hot was least recently used, so it was evicted and starts fresh")
	}
}

func TestSweepRemovesIdleClients(t *testing.T) {
	clock := newFakeClock()
	l := New(1, 1, 100, time.Minute, clock.Now)
	l.Allow("idle-1")
	l.Allow("idle-2")
	clock.Advance(30 * time.Second)
	l.Allow("active")
	clock.Advance(45 * time.Second)

	if removed := l.Sweep(); removed != 2 {
		t.Fatalf("removed %d, want 2", removed)
	}
	if l.Len() != 1 {
		t.Fatalf("len = %d, want 1", l.Len())
	}
	if removed := l.Sweep(); removed != 0 {
		t.Fatalf("second sweep removed %d", removed)
	}
}

func TestClockGoingBackwardsDoesNotMintTokens(t *testing.T) {
	clock := newFakeClock()
	l := New(1, 1, 10, time.Minute, clock.Now)
	l.Allow("k")
	clock.Advance(-time.Hour)
	if ok, _ := l.Allow("k"); ok {
		t.Fatal("negative elapsed time must not refill the bucket")
	}
}

func TestDefaultsForBadArguments(t *testing.T) {
	l := New(1, 0, 0, time.Minute, nil)
	if ok, _ := l.Allow("x"); !ok {
		t.Fatal("burst is raised to 1")
	}
	l.Allow("y")
	if l.Len() != 1 {
		t.Fatalf("max clients is raised to 1, len = %d", l.Len())
	}
}

func TestConcurrentAllowNeverOverspends(t *testing.T) {
	clock := newFakeClock()
	l := New(1, 50, 1000, time.Minute, clock.Now)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 25 {
				if ok, _ := l.Allow("shared"); ok {
					allowed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 50 {
		t.Fatalf("allowed %d requests, want exactly the burst of 50", allowed.Load())
	}
}

func BenchmarkAllowSingleKey(b *testing.B) {
	l := New(1e9, 1e9, 1000, time.Minute, nil)
	for b.Loop() {
		l.Allow("203.0.113.10")
	}
}

func BenchmarkAllowManyKeysParallel(b *testing.B) {
	l := New(100, 100, 10000, time.Minute, nil)
	keys := make([]string, 4096)
	for i := range keys {
		keys[i] = fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
	}
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			l.Allow(keys[i&4095])
			i++
		}
	})
}
