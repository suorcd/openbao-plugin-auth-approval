package plugin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func startLoginData(b *backend, s logical.Storage, data map[string]interface{}) chan loginResult {
	out := make(chan loginResult, 1)
	go func() {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation:  logical.UpdateOperation,
			Path:       "login",
			MountPoint: "auth/approval/",
			Data:       data,
			Storage:    s,
			Connection: &logical.Connection{RemoteAddr: "10.0.0.9:1234"},
		})
		out <- loginResult{resp: resp, err: err}
	}()
	return out
}

func TestEnrolledAgentLoginUsesAgentPolicies(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-enroll")
	configureFake(t, b, s, "fake-enroll", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"allowed_scopes":   []string{"deploy"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("enroll error: %#v", resp)
	}
	// Read must never return the token or its hash.
	resp = handle(t, b, s, logical.ReadOperation, "agents/bot-1", nil)
	if resp == nil || resp.IsError() {
		t.Fatalf("read agent: %#v", resp)
	}
	for k, v := range resp.Data {
		if strings.Contains(k, "hash") {
			t.Fatalf("read leaks %q", k)
		}
		if str, ok := v.(string); ok && strings.Contains(str, "s3cret") {
			t.Fatalf("read leaks token in %q", k)
		}
	}
	if resp.Data["enrollment_token_set"] != true {
		t.Fatalf("enrollment_token_set = %v", resp.Data["enrollment_token_set"])
	}
	// Require enrollment on this mount.
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"require_enrollment": true,
	})
	// No token: refused before any notification.
	out := startLoginData(b, s, map[string]interface{}{"agent_id": "bot-1", "reason": "x"})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("no-token login = %#v err %v, want error", got.resp, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no-token login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times for refused login", fake.count())
	}
	// Wrong token: refused, no notification.
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "bot-1", "reason": "x", "agent_token": "wrong"})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("wrong-token login = %#v, want error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wrong-token login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called for wrong token")
	}
	// Unknown agent with a token: same refusal.
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "ghost", "reason": "x", "agent_token": "s3cret-enrollment-value"})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("ghost login = %#v, want error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ghost login did not return")
	}
	// Correct token: prompt shows enrolled identity and agent
	// policies, not mount policies. Approval issues agent policies.
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "bot-1", "reason": "deploy", "agent_token": "s3cret-enrollment-value"})
	req := waitCalled(t, fake)
	if len(req.Verified.GrantedPolicies) != 1 || req.Verified.GrantedPolicies[0] != "agent-readonly" {
		t.Fatalf("verified policies = %v, want agent policies", req.Verified.GrantedPolicies)
	}
	prompt := FormatPrompt(req)
	if !strings.Contains(prompt, "Enrolled agent: bot-1") {
		t.Fatalf("prompt lacks enrolled identity:\n%s", prompt)
	}
	if strings.Contains(prompt, "self-reported") && strings.Contains(prompt, "Agent (self-reported): bot-1") {
		t.Fatalf("prompt still calls enrolled agent self-reported:\n%s", prompt)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		if got.err != nil || got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login = %#v err %v", got.resp, got.err)
		}
		auth := got.resp.Auth
		if len(auth.Policies) != 1 || auth.Policies[0] != "agent-readonly" {
			t.Fatalf("auth policies = %v", auth.Policies)
		}
		if auth.Alias == nil || auth.Alias.Name != "bot-1" {
			t.Fatalf("auth alias = %#v", auth.Alias)
		}
		if auth.Metadata["enrolled"] != "true" || auth.Metadata["agent_id"] != "bot-1" ||
			auth.Metadata["granted_policies"] != "agent-readonly" {
			t.Fatalf("auth metadata = %v", auth.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestEnrollmentGeneratedTokenAndLegacyFlow(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-enroll")
	configureFake(t, b, s, "fake-enroll", 30)
	// No token supplied: one is generated and returned one time.
	resp := handle(t, b, s, logical.UpdateOperation, "agents/bot-2", map[string]interface{}{
		"allowed_policies": []string{"readonly"},
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("enroll: %#v", resp)
	}
	token, _ := resp.Data["enrollment_token"].(string)
	if len(token) < 32 {
		t.Fatalf("generated token = %q", token)
	}
	// Update without a token keeps the old one working.
	handle(t, b, s, logical.UpdateOperation, "agents/bot-2", map[string]interface{}{
		"allowed_policies": []string{"readonly", "extra"},
	})
	// Legacy flow still works when enrollment is not required
	// and no token is presented.
	out := startLoginData(b, s, map[string]interface{}{"agent_id": "free-agent", "reason": "x"})
	req := waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		if got.resp == nil || got.resp.Auth == nil || got.resp.Auth.Policies[0] != "readonly" {
			t.Fatalf("legacy login = %#v err %v", got.resp, got.err)
		}
		if got.resp.Auth.Metadata["enrolled"] == "true" {
			t.Fatalf("legacy login marked enrolled")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("legacy login did not return")
	}
	// Generated token still authenticates after the update.
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "bot-2", "reason": "x", "agent_token": token})
	req = waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "deny",
		"action_token": req.DenyBody["action_token"]})
	select {
	case <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("enrolled login did not return")
	}
}

func TestAgentAdminPathsAreRootOnly(t *testing.T) {
	b := newBackend()
	for _, p := range b.PathsSpecial.Unauthenticated {
		if strings.HasPrefix(p, "agents") {
			t.Fatalf("agents path is unauthenticated: %v", b.PathsSpecial.Unauthenticated)
		}
	}
	found := false
	for _, p := range b.PathsSpecial.Root {
		if strings.HasPrefix(p, "agents") {
			found = true
		}
	}
	if !found {
		t.Fatalf("agents paths not in Root list: %v", b.PathsSpecial.Root)
	}
	// LIST and DELETE work through storage.
	bb, s := testBackend(t)
	handle(t, bb, s, logical.UpdateOperation, "agents/bot-3", map[string]interface{}{
		"allowed_policies": []string{"readonly"}})
	resp := handle(t, bb, s, logical.ListOperation, "agents", nil)
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 1 || keys[0] != "bot-3" {
		t.Fatalf("list keys = %v", resp.Data)
	}
	handle(t, bb, s, logical.DeleteOperation, "agents/bot-3", nil)
	resp = handle(t, bb, s, logical.ReadOperation, "agents/bot-3", nil)
	if resp != nil && !resp.IsError() && len(resp.Data) > 0 {
		t.Fatalf("deleted agent still readable: %#v", resp)
	}
	// Bad names and empty allowlists are rejected.
	badResp, badErr := bb.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "agents/bad..name/x",
		Data:    map[string]interface{}{"allowed_policies": []string{"readonly"}},
		Storage: s})
	if badErr == nil && (badResp == nil || !badResp.IsError()) {
		t.Fatalf("bad name accepted: %#v", badResp)
	}
	resp = handle(t, bb, s, logical.UpdateOperation, "agents/empty", map[string]interface{}{})
	if resp == nil || !resp.IsError() {
		t.Fatalf("empty allowlist accepted: %#v", resp)
	}
}
