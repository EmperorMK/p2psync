// Package throttle implements a token-bucket bandwidth limiter applied to
// both transfer directions so a sync cannot starve the host's uplink.
package throttle

import (
	"context"
	"sync"
	"time"
)

// Limiter is a shared token bucket of bytes per second.
type Limiter struct {
	mu       sync.Mutex
	rate     int64 // bytes per second
	tokens   float64
	last     time.Time
}

// New returns a limiter at rate bytes/sec; rate <= 0 means unlimited.
func New(rate int64) *Limiter {
	return &Limiter{rate: rate, tokens: float64(rate), last: time.Now()}
}

// SetRate adjusts the rate (0 disables limiting).
func (l *Limiter) SetRate(r int64) {
	l.mu.Lock()
	l.rate = r
	l.tokens = 0
	l.last = time.Now()
	l.mu.Unlock()
}

// Wait blocks until n tokens are available or ctx is done.
func (l *Limiter) Wait(ctx context.Context, n int) error {
	if l == nil {
		return nil
	}
	for {
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		l.last = now
		l.tokens += elapsed * float64(l.rate)
		if l.rate > 0 && l.tokens > float64(l.rate) {
			l.tokens = float64(l.rate)
		}
		if l.rate <= 0 || l.tokens >= float64(n) {
			if l.rate > 0 {
				l.tokens -= float64(n)
			}
			l.mu.Unlock()
			return nil
		}
		need := (float64(n) - l.tokens) / float64(l.rate)
		l.mu.Unlock()
		timer := time.NewTimer(time.Duration(need * float64(time.Second)))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}
