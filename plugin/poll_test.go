package plugin

import (
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func pollOnce(t *testing.T, b *backend, s logical.Storage, id, token string) *logical.Response {
	t.Helper()
	return handle(t, b, s, logical.UpdateOperation, "poll", map[string]interface{}{
		"request_id": id, "poll_token": token})
}

func TestAsyncPollDeliversTokenAfterApproval(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-poll")
	configureFake(t, b, s, "fake-poll", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true})
	if resp == nil || resp.IsError() || resp.Auth != nil {
		t.Fatalf("async login = %#v, want pending data and no auth", resp)
	}
	requestID, _ := resp.Data["request_id"].(string)
	pollToken, _ := resp.Data["poll_token"].(string)
	if requestID == "" || pollToken == "" || resp.Data["status"] != "pending" {
		t.Fatalf("async login data = %v", resp.Data)
	}
	req := waitCalled(t, fake)
	if req.RequestID != requestID {
		t.Fatalf("notified request %q, want %q", req.RequestID, requestID)
	}
	if pollToken == req.ApproveBody["action_token"] {
		t.Fatal("poll token equals action token")
	}
	// Wrong and missing poll tokens are refused.
	for _, token := range []string{"wrong", ""} {
		resp = pollOnce(t, b, s, requestID, token)
		if resp == nil || !resp.IsError() {
			t.Fatalf("poll with token %q = %#v, want error", token, resp)
		}
	}
	// Poll before decision: pending, no auth.
	resp = pollOnce(t, b, s, requestID, pollToken)
	if resp.Data["status"] != "pending" || resp.Auth != nil {
		t.Fatalf("early poll = %#v", resp)
	}
	// Approve, then poll collects the token one time.
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": requestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp = pollOnce(t, b, s, requestID, pollToken)
		if resp.Auth != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll never delivered auth, last = %#v", resp)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp.Auth.Policies[0] != "readonly" || resp.Data["status"] != "approved" {
		t.Fatalf("poll auth = %#v data %v", resp.Auth, resp.Data)
	}
	// Second collect finds nothing. Token delivery is one time.
	resp = pollOnce(t, b, s, requestID, pollToken)
	if resp.Auth != nil || resp.Data["status"] == "approved" {
		t.Fatalf("second poll delivered again: %#v", resp)
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d after collect", b.pending.len())
	}
}

func TestAsyncPollDeniedAndExpiredAreTerminal(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-poll")
	configureFake(t, b, s, "fake-poll", 1)
	// Denied.
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true})
	requestID := resp.Data["request_id"].(string)
	pollToken := resp.Data["poll_token"].(string)
	req := waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": requestID, "action": "deny",
		"action_token": req.DenyBody["action_token"]})
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp = pollOnce(t, b, s, requestID, pollToken)
		if resp.Data["status"] == "denied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll never denied, last = %#v", resp)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp.Auth != nil {
		t.Fatalf("denied poll has auth")
	}
	// Expired: no decision inside the approval timeout.
	resp = handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true})
	requestID = resp.Data["request_id"].(string)
	pollToken = resp.Data["poll_token"].(string)
	waitCalled(t, fake)
	deadline = time.Now().Add(6 * time.Second)
	for {
		resp = pollOnce(t, b, s, requestID, pollToken)
		if resp.Data["status"] == "expired" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll never expired, last = %#v", resp)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if resp.Auth != nil {
		t.Fatalf("expired poll has auth")
	}
	// Unknown request polls as expired, no internals leaked.
	resp = pollOnce(t, b, s, "unknown-id", "whatever")
	if resp.Data["status"] != "expired" || resp.Auth != nil {
		t.Fatalf("unknown poll = %#v", resp)
	}
}
