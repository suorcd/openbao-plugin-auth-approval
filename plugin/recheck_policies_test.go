package plugin

import (
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestSyncLoginRefusesPolicyRemovedDuringWait covers M7.
// A policy removed from the permit list must not reach
// the issued token.
func TestSyncLoginRefusesPolicyRemovedDuringWait(t *testing.T) {
	cases := []struct {
		name     string
		notifier string
		setup    func(t *testing.T, b *backend, s logical.Storage)
		mutate   func(t *testing.T, b *backend, s logical.Storage)
		login    map[string]interface{}
	}{
		{
			name:     "mount",
			notifier: "fake-recheck-mount",
			setup: func(t *testing.T, b *backend, s logical.Storage) {},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "config",
					map[string]interface{}{"token_policies": []string{"other"}})
			},
			login: map[string]interface{}{
				"agent_id": "agent-1", "reason": "x",
			},
		},
		{
			name:     "agent",
			notifier: "fake-recheck-agent",
			setup: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
					map[string]interface{}{
						"allowed_policies": []string{"agent-readonly"},
						"enrollment_token": "s3cret-enrollment-value",
					})
			},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
					map[string]interface{}{"allowed_policies": []string{"other"}})
			},
			login: map[string]interface{}{
				"agent_id": "bot-1", "reason": "x",
				"agent_token": "s3cret-enrollment-value",
			},
		},
		{
			name:     "scope",
			notifier: "fake-recheck-scope",
			setup: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
					map[string]interface{}{
						"allowed_scopes":   []string{"deploy"},
						"enrollment_token": "s3cret-enrollment-value",
					})
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{
						"title":    "Deploy",
						"policies": []string{"deploy-a"},
					})
			},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{"policies": []string{"deploy-b"}})
			},
			login: map[string]interface{}{
				"agent_id": "bot-1", "reason": "x", "scope": "deploy",
				"agent_token": "s3cret-enrollment-value",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s := testBackend(t)
			defer b.clean(t.Context())
			fake := registerRecording(t, tc.notifier)
			configureFake(t, b, s, tc.notifier, 30)
			tc.setup(t, b, s)
			out := startLoginData(b, s, tc.login)
			req := waitCalled(t, fake)
			tc.mutate(t, b, s)
			handle(t, b, s, logical.UpdateOperation, "callback",
				map[string]interface{}{
					"request_id": req.RequestID, "action": "approve",
					"action_token": req.ApproveBody["action_token"],
				})
			select {
			case got := <-out:
				if got.resp != nil && got.resp.Auth != nil {
					t.Fatalf("token minted after policy removal: %#v", got.resp)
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

// TestAsyncPollRefusesPolicyRemovedDuringWait covers M7
// on the async poll collection path.
func TestAsyncPollRefusesPolicyRemovedDuringWait(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	fake := registerRecording(t, "fake-recheck-async-policy")
	configureFake(t, b, s, "fake-recheck-async-policy", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
		map[string]interface{}{
			"allowed_policies": []string{"agent-readonly"},
			"enrollment_token": "s3cret-enrollment-value",
		})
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
			"action_token": req.ApproveBody["action_token"],
		})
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
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
		map[string]interface{}{"allowed_policies": []string{"other"}})
	resp = pollOnce(t, b, s, requestID, pollToken)
	if resp != nil && resp.Auth != nil {
		t.Fatalf("poll minted token after policy removal: %#v", resp)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("poll = %#v, want refusal error", resp)
	}
}
