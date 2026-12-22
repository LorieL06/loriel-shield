package ratelimit

import (
	"container/list"
	"math"
	"sync"
	"time"
)

type Clock func() time.Time

type Limiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	maxClients int
	idleTTL    time.Duration
	now        Clock
	entries    map[string]*list.Element
	lru        *list.List
	evictions  uint64
}

type bucket struct {
	key    string
	tokens float64
	last   time.Time
}

func New(ratePerSecond float64, burst, maxClients int, idleTTL time.Duration, clock Clock) *Limiter {
	if clock == nil {
		clock = time.Now
	}
	if maxClients < 1 {
		maxClients = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		rate:       ratePerSecond,
		burst:      float64(burst),
		maxClients: maxClients,
		idleTTL:    idleTTL,
		now:        clock,
		entries:    make(map[string]*list.Element, min(maxClients, 1024)),
		lru:        list.New(),
	}
}

func (l *Limiter) Allow(key string) (bool, time.Duration) {
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	var b *bucket
	if el, ok := l.entries[key]; ok {
		b = el.Value.(*bucket)
		l.refill(b, now)
		l.lru.MoveToFront(el)
	} else {
		if l.lru.Len() >= l.maxClients {
			l.evictOldest()
		}
		b = &bucket{key: key, tokens: l.burst, last: now}
		l.entries[key] = l.lru.PushFront(b)
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	missing := 1 - b.tokens
	wait := time.Duration(math.Ceil(missing / l.rate * float64(time.Second)))
	return false, wait
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	elapsed := now.Sub(b.last).Seconds()
	if elapsed <= 0 {
		return
	}
	b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
	b.last = now
}

func (l *Limiter) evictOldest() {
	el := l.lru.Back()
	if el == nil {
		return
	}
	l.lru.Remove(el)
	delete(l.entries, el.Value.(*bucket).key)
	l.evictions++
}

func (l *Limiter) Sweep() int {
	cutoff := l.now().Add(-l.idleTTL)

	l.mu.Lock()
	defer l.mu.Unlock()

	removed := 0
	for el := l.lru.Back(); el != nil; {
		b := el.Value.(*bucket)
		if !b.last.Before(cutoff) {
			break
		}
		prev := el.Prev()
		l.lru.Remove(el)
		delete(l.entries, b.key)
		removed++
		el = prev
	}
	return removed
}

func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lru.Len()
}

func (l *Limiter) Evictions() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.evictions
}
