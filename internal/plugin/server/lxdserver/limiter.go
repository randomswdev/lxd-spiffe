package lxdserver

import (
	"sync"
	"time"
)

// Limiter enforces SEC-09: a cap on concurrent attestations and a global
// token bucket. Nothing is keyed on the claim, which is unauthenticated
// until the proof. It outlives a reconfiguration: update changes its
// limits, and the attestations running keep their slots.
type Limiter struct {
	now func() time.Time

	mu      sync.Mutex
	max     int // max_inflight
	running int
	rate    float64 // tokens per second, and the burst
	tokens  float64
	last    time.Time
}

func NewLimiter(l Limits, now func() time.Time) *Limiter {
	return &Limiter{
		now:    now,
		max:    l.MaxInflight,
		rate:   float64(l.RatePerSec),
		tokens: float64(l.RatePerSec),
		last:   now(),
	}
}

// Update applies new limits to the attestations that follow.
func (l *Limiter) Update(s Limits) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.max, l.rate = s.MaxInflight, float64(s.RatePerSec)
	l.tokens = min(l.tokens, l.rate)
}

// Acquire takes a slot and a token, or refuses at once; release frees the
// slot.
func (l *Limiter) Acquire() (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running >= l.max || !l.take() {
		return nil, false
	}
	l.running++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.running--
	}, true
}

// Inflight is the number of attestations running.
func (l *Limiter) Inflight() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running
}

// take takes a token from the bucket, refilled at rate per second; l.mu is
// held.
func (l *Limiter) take() bool {
	now := l.now()
	l.tokens = min(l.rate, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}
