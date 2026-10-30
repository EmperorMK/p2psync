package throttle

import (
	"context"
	"testing"
	"time"
)

func TestUnlimited(t *testing.T) {
	l := New(0)
	start := time.Now()
	for i := 0; i < 1000; i++ {
		l.Wait(context.Background(), 1<<20)
	}
	if time.Since(start) > time.Second {
		t.Fatal("unlimited limiter throttled")
	}
}

func TestLimited(t *testing.T) {
	l := New(200_000)
	start := time.Now()
	for i := 0; i < 4; i++ {
		l.Wait(context.Background(), 100_000)
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("limiter too permissive: %v", d)
	}
}
