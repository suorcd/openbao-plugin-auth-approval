package plugin

import (
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func enrollBot(t *testing.T, b *backend, s logical.Storage) {
	t.Helper()
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
}

func mutateBot(t *testing.T, b *backend, s logical.Storage, how string) {
	t.Helper()
	switch how {
	case "disabled":
		handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
			map[string]interface{}{"disabled": true})
	case "deleted":
		handle(t, b, s, logical.DeleteOperation, "agents/bot-1", nil)
	case "rotated":
		handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
			map[string]interface{}{"rotate_token": true})
	}
}

// F-3 sync: disable, delete, or rotate while the login
// waits. Approval must not mint a token after that.
func TestSyncLoginRechecksAgentBeforeMint(t *testing.T) {
	for _, how := range []string{"disabled", "deleted", "rotated"} {
		t.Run(how, func(t *testing.T) {
			b, s := testBackend(t)
			fake := registerRecording(t, "fake-recheck-sync")
			configureFake(t, b, s, "fake-recheck-sync", 30)
			enrollBot(t, b, s)
			out := startLoginData(b, s, map[string]interface{}{
				"agent_id": "bot-1", "reason": "x",
				"agent_token": "s3cret-enrollment-value",
			})
			req := waitCalled(t, fake)
			mutateBot(t, b, s, how)
			handle(t, b, s, logical.UpdateOperation, "callback",
				map[string]interface{}{
					"request_id": req.RequestID, "action": "approve",
					"action_token": req.ApproveBody["action_token"]})
			select {
			case got := <-out:
				if got.resp != nil && got.resp.Auth != nil {
					t.Fatalf("token minted after agent %s", how)
				}
				if got.err == nil && (got.resp == nil || !got.resp.IsError()) {
					t.Fatalf("login = %#v err %v, want refusal", got.resp, got.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("login did not return")
			}
		})
	}
}

// F-3 async: approval lands, then the agent changes.
// Poll collection must not mint the queued token.
func TestAsyncPollRechecksAgentBeforeMint(t *testing.T) {
	for _, how := range []string{"disabled", "deleted", "rotated"} {
		t.Run(how, func(t *testing.T) {
			b, s := testBackend(t)
			fake := registerRecording(t, "fake-recheck-async")
			configureFake(t, b, s, "fake-recheck-async", 30)
			enrollBot(t, b, s)
			resp := handle(t, b, s, logical.UpdateOperation, "login",
				map[string]interface{}{
					"agent_id": "bot-1", "reason": "x", "async": true,
					"agent_token": "s3cret-enrollment-value",
				})
			requestID := resp.Data["request_id"].(string)
			pollToken := resp.Data["poll_token"].(string)
			req := waitCalled(t, fake)
			handle(t, b, s, logical.UpdateOperation, "callback",
				map[string]interface{}{
					"request_id": requestID, "action": "approve",
					"action_token": req.ApproveBody["action_token"]})
			// Wait for the watcher to record approval.
			deadline := time.Now().Add(5 * time.Second)
			for {
				b.pending.mu.Lock()
				state := ""
				if e := b.pending.entries[requestID]; e != nil {
					state = e.state
				}
				b.pending.mu.Unlock()
				if state == "approved" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("state = %q, want approved", state)
				}
				time.Sleep(10 * time.Millisecond)
			}
			mutateBot(t, b, s, how)
			resp = pollOnce(t, b, s, requestID, pollToken)
			if resp != nil && resp.Auth != nil {
				t.Fatalf("poll minted token after agent %s", how)
			}
			if resp == nil || !resp.IsError() {
				t.Fatalf("poll = %#v, want refusal error", resp)
			}
		})
	}
}
