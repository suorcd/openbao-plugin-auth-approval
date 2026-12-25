package plugin

import (
	"fmt"
	"testing"
	"time"
)

// TestRateLimiterEvictsOldestWhenFull covers L12.
// A full table evicts the oldest bucket for a new caller.
func TestRateLimiterEvictsOldestWhenFull(t *testing.T) {
	r := newRateLimiter()
	base := time.Unix(1000, 0)
	for i := 0; i < rateMaxCallers; i++ {
		now := base.Add(time.Duration(i) * time.Millisecond)
		r.now = func() time.Time { return now }
		if !r.allow(fmt.Sprintf("caller-%d", i)) {
			t.Fatalf("caller-%d refused while filling", i)
		}
	}
	now := base.Add(time.Duration(rateMaxCallers) * time.Millisecond)
	r.now = func() time.Time { return now }
	if !r.allow("new-caller") {
		t.Fatal("rate limiter refused a new caller when full")
	}
	r.mu.Lock()
	_, oldestExists := r.buckets["caller-0"]
	_, newExists := r.buckets["new-caller"]
	count := len(r.buckets)
	r.mu.Unlock()
	if oldestExists {
		t.Fatal("oldest bucket was not evicted")
	}
	if !newExists {
		t.Fatal("new caller bucket was not stored")
	}
	if count != rateMaxCallers {
		t.Fatalf("bucket count = %d, want %d", count, rateMaxCallers)
	}
}
