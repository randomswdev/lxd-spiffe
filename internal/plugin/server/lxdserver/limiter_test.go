package lxdserver

import (
	"testing"
	"time"
)

// clock is a test clock.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestLimiter(inflight, rate int) (*Limiter, *clock) {
	c := &clock{t: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)}
	return NewLimiter(Limits{MaxInflight: inflight, RatePerSec: rate}, c.now), c
}

// TestSEC09Inflight: attestations beyond max_inflight are refused at once,
// not queued; a released slot is free again.
func TestSEC09Inflight(t *testing.T) {
	l, _ := newTestLimiter(2, 100)
	r1, ok1 := l.Acquire()
	_, ok2 := l.Acquire()
	if !ok1 || !ok2 || l.Inflight() != 2 {
		t.Fatalf("two slots: %v %v, inflight %d", ok1, ok2, l.Inflight())
	}
	if _, ok := l.Acquire(); ok {
		t.Fatal("a third attestation got a slot")
	}
	r1()
	if _, ok := l.Acquire(); !ok {
		t.Error("a released slot was not free again")
	}
}

// TestSEC09TokenBucket: rate_per_sec tokens per second, a burst of as
// many; a refused attestation does not hold a slot.
func TestSEC09TokenBucket(t *testing.T) {
	l, c := newTestLimiter(100, 2)
	for i := range 2 {
		release, ok := l.Acquire()
		if !ok {
			t.Fatalf("token %d refused", i)
		}
		release()
	}
	if _, ok := l.Acquire(); ok {
		t.Fatal("a third token in the same second")
	}
	if l.Inflight() != 0 {
		t.Errorf("a refused attestation holds a slot: inflight %d", l.Inflight())
	}
	c.advance(500 * time.Millisecond)
	if _, ok := l.Acquire(); !ok {
		t.Error("no token after half a second at 2/s")
	}
	c.advance(time.Hour)
	for i := range 3 {
		release, ok := l.Acquire()
		if ok {
			release()
		}
		if ok != (i < 2) {
			t.Errorf("after an hour, token %d: %v (the burst is the rate)", i, ok)
		}
	}
}

// TestSEC09LimiterUpdate: new limits apply to the next attestations; those
// running keep their slots.
func TestSEC09LimiterUpdate(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)}
	l := NewLimiter(Limits{MaxInflight: 2, RatePerSec: 100}, c.now)
	r1, _ := l.Acquire()
	r2, _ := l.Acquire()
	l.Update(Limits{MaxInflight: 1, RatePerSec: 100})
	r1()
	if _, ok := l.Acquire(); ok {
		t.Error("a slot over the new max_inflight")
	}
	r2()
	if _, ok := l.Acquire(); !ok {
		t.Error("no slot under the new max_inflight")
	}
	l.Update(Limits{MaxInflight: 3, RatePerSec: 1})
	if l.Inflight() != 1 {
		t.Errorf("%d running, want 1", l.Inflight())
	}
	if _, ok := l.Acquire(); !ok {
		t.Error("no token right after lowering the rate")
	}
	if _, ok := l.Acquire(); ok {
		t.Error("a token over the new rate")
	}
}
