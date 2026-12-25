package plugin

import (
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestIssuanceRefusesControlChanges covers #149.
func TestIssuanceRefusesControlChanges(t *testing.T) {
	cases := []struct {
		name     string
		notifier string
		setup    func(t *testing.T, b *backend, s logical.Storage)
		mutate   func(t *testing.T, b *backend, s logical.Storage)
		login    map[string]interface{}
	}{
		{
			name:     "bind to source enabled",
			notifier: "fake-recheck-bind",
			setup:    func(t *testing.T, b *backend, s logical.Storage) {},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "config",
					map[string]interface{}{"bind_to_source": true})
			},
			login: map[string]interface{}{"agent_id": "agent-1", "reason": "x"},
		},
		{
			name:     "require enrollment enabled",
			notifier: "fake-recheck-enrollment",
			setup:    func(t *testing.T, b *backend, s logical.Storage) {},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "config",
					map[string]interface{}{"require_enrollment": true})
			},
			login: map[string]interface{}{"agent_id": "agent-1", "reason": "x"},
		},
		{
			name:     "agent name enrolled during wait",
			notifier: "fake-recheck-enroll-later",
			setup:    func(t *testing.T, b *backend, s logical.Storage) {},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/agent-1",
					map[string]interface{}{
						"allowed_policies": []string{"agent-readonly"},
						"enrollment_token": "s3cret-enrollment-value",
					})
			},
			login: map[string]interface{}{"agent_id": "agent-1", "reason": "x"},
		},
		{
			name:     "scope default policy enabled",
			notifier: "fake-recheck-scope-default",
			setup: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
					map[string]interface{}{
						"allowed_scopes":   []string{"deploy"},
						"enrollment_token": "s3cret-enrollment-value",
					})
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{
						"title": "Deploy", "policies": []string{"deploy-a"},
					})
			},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{"no_default_policy": true})
			},
			login: map[string]interface{}{
				"agent_id": "bot-1", "reason": "x", "scope": "deploy",
				"agent_token": "s3cret-enrollment-value",
			},
		},
		{
			name:     "scope use limit changed",
			notifier: "fake-recheck-scope-uses",
			setup: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
					map[string]interface{}{
						"allowed_scopes":   []string{"deploy"},
						"enrollment_token": "s3cret-enrollment-value",
					})
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{
						"title": "Deploy", "policies": []string{"deploy-a"},
						"token_num_uses": 2,
					})
			},
			mutate: func(t *testing.T, b *backend, s logical.Storage) {
				handle(t, b, s, logical.UpdateOperation, "scopes/deploy",
					map[string]interface{}{"token_num_uses": 1})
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
					t.Fatalf("token minted after control change: %#v", got.resp)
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

// TestAsyncPollRefusesControlChange covers #149 on async poll.
func TestAsyncPollRefusesControlChange(t *testing.T) {
	b, s := testBackend(t)
	defer b.clean(t.Context())
	fake := registerRecording(t, "fake-recheck-async-control")
	configureFake(t, b, s, "fake-recheck-async-control", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "login",
		map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "async": true,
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
	handle(t, b, s, logical.UpdateOperation, "config",
		map[string]interface{}{"bind_to_source": true})
	resp = pollOnce(t, b, s, requestID, pollToken)
	if resp != nil && resp.Auth != nil {
		t.Fatalf("poll minted token after control change: %#v", resp)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("poll = %#v, want refusal error", resp)
	}
}
