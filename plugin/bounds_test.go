package plugin

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestPendingCapRefusesWithoutNotify(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	handle(t, b, s, logical.UpdateOperation, "config",
		map[string]interface{}{"max_pending": 1})
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)

	// Store is full. The next login is refused.
	// The notifier must not run for the refused login.
	resp := handle(t, b, s, logical.UpdateOperation, "login",
		map[string]interface{}{"agent_id": "agent-2", "reason": "second"})
	if !resp.IsError() {
		t.Fatalf("full store login resp = %#v, want error", resp)
	}
	if fake.count() != 1 {
		t.Fatalf("notifier calls = %d, want 1", fake.count())
	}

	// A decision frees the slot. The next login succeeds.
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID,
			"action":       "approve",
			"action_token": req.ApproveBody["action_token"]})
	if got := <-out; got.err != nil || got.resp.Auth == nil {
		t.Fatalf("first login = %#v err %v", got.resp, got.err)
	}
	out2 := startLogin(b, s, context.Background())
	req2 := waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req2.RequestID,
			"action":       "deny",
			"action_token": req2.DenyBody["action_token"]})
	<-out2
}

func TestLoginRateLimitRefusesWithoutNotify(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	// Drain the caller burst with direct limiter calls.
	// The login path uses the same source address key.
	for i := 0; i < int(rateBurst); i++ {
		if !b.limiter.allow("10.0.0.9") {
			t.Fatalf("burst call %d refused", i)
		}
	}
	// handle() sends no connection, so the key is empty.
	// Drain that bucket too.
	for b.limiter.allow("") {
	}
	resp := handle(t, b, s, logical.UpdateOperation, "login",
		map[string]interface{}{"agent_id": "agent-1", "reason": "spam"})
	if !resp.IsError() {
		t.Fatalf("rate limited login resp = %#v, want error", resp)
	}
	if fake.count() != 0 {
		t.Fatalf("notifier calls = %d, want 0", fake.count())
	}
}

func TestRateLimiterRefill(t *testing.T) {
	limiter := newRateLimiter()
	now := time.Now()
	limiter.now = func() time.Time { return now }
	for i := 0; i < int(rateBurst); i++ {
		if !limiter.allow("caller") {
			t.Fatalf("burst call %d refused", i)
		}
	}
	if limiter.allow("caller") {
		t.Fatal("call past burst allowed")
	}
	if !limiter.allow("other") {
		t.Fatal("other caller refused")
	}
	now = now.Add(10 * time.Second)
	if !limiter.allow("caller") {
		t.Fatal("refilled call refused")
	}
}

func TestPendingCapUnderRace(t *testing.T) {
	store := newPendingStore()
	var wg sync.WaitGroup
	added := make(chan bool, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			entry := &pendingEntry{
				id:       string(rune('a'+n%26)) + string(rune('0'+n/26)),
				decision: make(chan decision, 1),
			}
			added <- store.addBounded(entry, 16)
		}(i)
	}
	wg.Wait()
	close(added)
	count := 0
	for ok := range added {
		if ok {
			count++
		}
	}
	if count != 16 || store.len() != 16 {
		t.Fatalf("added = %d len = %d, want 16 and 16", count, store.len())
	}
}
