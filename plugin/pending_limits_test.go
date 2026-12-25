package plugin

import (
	"fmt"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func finishLogin(t *testing.T, out chan loginResult) *logical.Response {
	t.Helper()
	select {
	case got := <-out:
		if got.err != nil {
			t.Fatalf("login err: %v", got.err)
		}
		return got.resp
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
		return nil
	}
}

// TestPendingLimitPerSource covers M4.
// One source address cannot fill the shared pending cap.
func TestPendingLimitPerSource(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	fake := registerRecording(t, "fake-pending-source")
	configureFake(t, b, s, "fake-pending-source", 30)
	const perSource = 4
	now := time.Now()
	b.limiter.now = func() time.Time { return now }
	for i := 0; i < perSource; i++ {
		now = now.Add(15 * time.Second)
		resp := finishLogin(t, startLoginDataWithAddr(b, s, "10.0.0.9:1234",
			map[string]interface{}{"agent_id": "agent-1", "reason": "x", "async": true}))
		if resp == nil || resp.IsError() {
			t.Fatalf("source request %d = %#v, want pending", i, resp)
		}
	}
	now = now.Add(15 * time.Second)
	resp := finishLogin(t, startLoginDataWithAddr(b, s, "10.0.0.9:1234",
		map[string]interface{}{"agent_id": "agent-1", "reason": "x", "async": true}))
	if resp == nil || !resp.IsError() {
		t.Fatalf("source request over cap = %#v, want error", resp)
	}
	if fake.count() != perSource {
		t.Fatalf("notifier called %d times, want %d", fake.count(), perSource)
	}
	if b.pending.len() != perSource {
		t.Fatalf("pending = %d, want %d", b.pending.len(), perSource)
	}
	resp = finishLogin(t, startLoginDataWithAddr(b, s, "10.0.0.10:1234",
		map[string]interface{}{"agent_id": "agent-1", "reason": "x", "async": true}))
	if resp == nil || resp.IsError() {
		t.Fatalf("other source refused: %#v", resp)
	}
	if fake.count() != perSource+1 {
		t.Fatalf("notifier count = %d, want %d", fake.count(), perSource+1)
	}
}

// TestPendingLimitPerAgent covers M4.
// One enrolled agent cannot fill the shared pending cap.
func TestPendingLimitPerAgent(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	fake := registerRecording(t, "fake-pending-agent")
	configureFake(t, b, s, "fake-pending-agent", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	handle(t, b, s, logical.UpdateOperation, "agents/bot-2", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "other-enrollment-value",
	})
	const perAgent = 8
	now := time.Now()
	b.limiter.now = func() time.Time { return now }
	for i := 0; i < perAgent; i++ {
		now = now.Add(15 * time.Second)
		resp := finishLogin(t, startLoginDataWithAddr(b, s,
			fmt.Sprintf("10.1.0.%d:1234", i+1), map[string]interface{}{
				"agent_id": "bot-1", "reason": "x", "async": true,
				"agent_token": "s3cret-enrollment-value",
			}))
		if resp == nil || resp.IsError() {
			t.Fatalf("agent request %d = %#v, want pending", i, resp)
		}
	}
	now = now.Add(15 * time.Second)
	resp := finishLogin(t, startLoginDataWithAddr(b, s, "10.1.0.20:1234",
		map[string]interface{}{
			"agent_id": "bot-1", "reason": "x", "async": true,
			"agent_token": "s3cret-enrollment-value",
		}))
	if resp == nil || !resp.IsError() {
		t.Fatalf("agent request over cap = %#v, want error", resp)
	}
	if fake.count() != perAgent {
		t.Fatalf("notifier called %d times, want %d", fake.count(), perAgent)
	}
	if b.pending.len() != perAgent {
		t.Fatalf("pending = %d, want %d", b.pending.len(), perAgent)
	}
	// A different enrolled agent is not blocked.
	resp = finishLogin(t, startLoginDataWithAddr(b, s, "10.1.0.21:1234",
		map[string]interface{}{
			"agent_id": "bot-2", "reason": "x", "async": true,
			"agent_token": "other-enrollment-value",
		}))
	if resp == nil || resp.IsError() {
		t.Fatalf("second agent refused: %#v", resp)
	}
}

// TestRateLimitPerEnrolledAgent covers M4.
// A valid enrolled token uses the agent rate bucket.
func TestRateLimitPerEnrolledAgent(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	registerRecording(t, "fake-agent-rate")
	configureFake(t, b, s, "fake-agent-rate", 30)
	for i, token := range []string{"enroll-bot-1-token", "enroll-bot-2-token"} {
		handle(t, b, s, logical.UpdateOperation, fmt.Sprintf("agents/bot-%d", i+1),
			map[string]interface{}{
				"allowed_policies": []string{"agent-readonly"},
				"enrollment_token": token,
			})
	}
	now := time.Now()
	b.limiter.now = func() time.Time { return now }
	login := func(agentID, token string) *logical.Response {
		resp := finishLogin(t, startLoginDataWithAddr(b, s, "10.2.0.1:1234",
			map[string]interface{}{
				"agent_id": agentID, "reason": "x", "async": true,
				"agent_token": token,
			}))
		if resp != nil && !resp.IsError() {
			if id, _ := resp.Data["request_id"].(string); id != "" {
				b.pending.remove(id)
			}
		}
		return resp
	}
	for i := 0; i < 4; i++ {
		resp := login("bot-1", "enroll-bot-1-token")
		if resp == nil || resp.IsError() {
			t.Fatalf("bot-1 request %d refused early: %#v", i, resp)
		}
	}
	resp := login("bot-1", "enroll-bot-1-token")
	if resp == nil || !resp.IsError() {
		t.Fatalf("bot-1 fifth request = %#v, want rate limit", resp)
	}
	// bot-2 shares the source address, but has its own bucket.
	resp = login("bot-2", "enroll-bot-2-token")
	if resp == nil || resp.IsError() {
		t.Fatalf("bot-2 refused on bot-1 rate limit: %#v", resp)
	}
}
