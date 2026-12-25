package plugin

import (
	"sync"
	"time"
)

// Rate limits for the unauthenticated login path.
// One caller gets a small burst, then a slow refill.
// State is bounded. Old caller entries get pruned.
// The oldest entry leaves when the table is full.
const (
	rateBurst        = 4.0
	rateRefillPerSec = 0.1 // one token each 10 seconds
	rateMaxCallers   = 4096
	ratePruneAfter   = 10 * time.Minute
)

type rateBucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a per-caller token bucket.
// The caller key is the normalized source address.
// An empty address shares one bucket.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
	now     func() time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		buckets: map[string]*rateBucket{},
		now:     time.Now,
	}
}

// allow reports if one login may proceed for this caller.
// It consumes one token on success.
func (r *rateLimiter) allow(caller string) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	bucket, ok := r.buckets[caller]
	if !ok {
		if len(r.buckets) >= rateMaxCallers {
			oldestCaller := ""
			var oldestLast time.Time
			first := true
			for key, old := range r.buckets {
				if first || old.last.Before(oldestLast) {
					oldestCaller = key
					oldestLast = old.last
					first = false
				}
			}
			delete(r.buckets, oldestCaller)
		}
		bucket = &rateBucket{tokens: rateBurst, last: now}
		r.buckets[caller] = bucket
	}
	elapsed := now.Sub(bucket.last).Seconds()
	if elapsed > 0 {
		bucket.tokens += elapsed * rateRefillPerSec
		if bucket.tokens > rateBurst {
			bucket.tokens = rateBurst
		}
		bucket.last = now
	}
	if bucket.tokens < 1 {
		return false
	}
	bucket.tokens--
	return true
}

// refund returns one token to a caller bucket.
// It is used when a valid enrolled token replaces a source bucket entry.
func (r *rateLimiter) refund(caller string) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	bucket, ok := r.buckets[caller]
	if !ok {
		return
	}
	elapsed := now.Sub(bucket.last).Seconds()
	if elapsed > 0 {
		bucket.tokens += elapsed * rateRefillPerSec
		if bucket.tokens > rateBurst {
			bucket.tokens = rateBurst
		}
		bucket.last = now
	}
	bucket.tokens++
	if bucket.tokens > rateBurst {
		bucket.tokens = rateBurst
	}
}

func (r *rateLimiter) pruneLocked(now time.Time) {
	if len(r.buckets) < rateMaxCallers {
		return
	}
	for caller, bucket := range r.buckets {
		if now.Sub(bucket.last) > ratePruneAfter {
			delete(r.buckets, caller)
		}
	}
}
