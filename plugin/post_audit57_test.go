package plugin

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestReviewDecidedAsyncShowsExpired covers #57.
// A decided async entry stays for poll collection.
// The review page must not show a live form for it.
func TestReviewDecidedAsyncShowsExpired(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-review57")
	configureFake(t, b, s, "fake-review57", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "login",
		map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "async": true})
	requestID := resp.Data["request_id"].(string)
	req := waitCalled(t, fake)
	parsed, err := url.Parse(req.ReviewURL)
	if err != nil {
		t.Fatalf("parse review URL: %v", err)
	}
	viewToken := parsed.Query().Get("view_token")
	// Live entry still renders the form.
	resp = reviewGET(t, b, s, requestID, viewToken)
	if resp.Data[logical.HTTPStatusCode] != 200 {
		t.Fatalf("live review status = %v", resp.Data[logical.HTTPStatusCode])
	}
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{
			"request_id": requestID, "action": "deny",
			"action_token": req.DenyBody["action_token"]})
	// Read state through the store. Do not poll, so the
	// entry stays uncollected for this test.
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.pending.mu.Lock()
		entry := b.pending.entries[requestID]
		state := ""
		if entry != nil {
			state = entry.state
		}
		b.pending.mu.Unlock()
		if state == "denied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("async state = %q, want denied", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp = reviewGET(t, b, s, requestID, viewToken)
	if resp.Data[logical.HTTPStatusCode] != 410 {
		t.Fatalf("decided review status = %v, want 410",
			resp.Data[logical.HTTPStatusCode])
	}
	body := string(resp.Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, "Expired") {
		t.Fatalf("decided review body lacks Expired:\n%s", body)
	}
	if strings.Contains(body, "<form") {
		t.Fatalf("decided review still shows a form:\n%s", body)
	}
}

// TestPendingListTerminalKeys covers #57.
// The admin list names terminal async entries.
// It shows id, state, and age. It shows no token.
func TestPendingListTerminalKeys(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-term57")
	configureFake(t, b, s, "fake-term57", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "login",
		map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "async": true})
	requestID := resp.Data["request_id"].(string)
	pollToken := resp.Data["poll_token"].(string)
	req := waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{
			"request_id": requestID, "action": "deny",
			"action_token": req.DenyBody["action_token"]})
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.pending.mu.Lock()
		entry := b.pending.entries[requestID]
		state := ""
		if entry != nil {
			state = entry.state
		}
		b.pending.mu.Unlock()
		if state == "denied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("async state = %q, want denied", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
	resp = handle(t, b, s, logical.ReadOperation, "pending", nil)
	if resp == nil || resp.IsError() {
		t.Fatalf("read pending: %#v", resp)
	}
	terminal, _ := resp.Data["terminal_keys"].([]map[string]interface{})
	if len(terminal) != 1 {
		t.Fatalf("terminal_keys = %#v, want one entry",
			resp.Data["terminal_keys"])
	}
	one := terminal[0]
	if one["id"] != requestID || one["state"] != "denied" {
		t.Fatalf("terminal entry = %v", one)
	}
	if _, ok := one["age_seconds"]; !ok {
		t.Fatalf("terminal entry lacks age: %v", one)
	}
	blob := fmt.Sprintf("%#v", resp.Data)
	for _, secret := range []string{
		pollToken, fmt.Sprint(req.DenyBody["action_token"]),
	} {
		if secret != "" && strings.Contains(blob, secret) {
			t.Fatalf("pending list leaks a capability token")
		}
	}
	// The live keys list stays empty for a terminal entry.
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 0 {
		t.Fatalf("live keys = %v, want empty", keys)
	}
}
