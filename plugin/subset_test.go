package plugin

import (
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// setupSubset enrolls one agent with two allowed policies.
func setupSubset(t *testing.T) (*backend, logical.Storage, *recordingNotifier) {
	t.Helper()
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-subset")
	configureFake(t, b, s, "fake-subset", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly", "agent-deploy"},
		"allowed_scopes":   []string{"deploy"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"require_enrollment": true,
	})
	return b, s, fake
}

func subsetLogin(extra map[string]interface{}) map[string]interface{} {
	data := map[string]interface{}{
		"agent_id": "bot-1", "reason": "read only",
		"agent_token": "s3cret-enrollment-value",
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

func TestRequestedPoliciesSubsetApproved(t *testing.T) {
	b, s, fake := setupSubset(t)
	out := startLoginData(b, s, subsetLogin(map[string]interface{}{
		"requested_policies": []string{"agent-readonly"},
	}))
	req := waitCalled(t, fake)
	if len(req.Verified.GrantedPolicies) != 1 ||
		req.Verified.GrantedPolicies[0] != "agent-readonly" {
		t.Fatalf("prompt policies = %v, want subset only", req.Verified.GrantedPolicies)
	}
	if strings.Contains(FormatPrompt(req), "agent-deploy") {
		t.Fatalf("prompt shows full allowlist:\n%s", FormatPrompt(req))
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		if got.err != nil || got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login = %#v err %v", got.resp, got.err)
		}
		if len(got.resp.Auth.Policies) != 1 ||
			got.resp.Auth.Policies[0] != "agent-readonly" {
			t.Fatalf("token policies = %v, want subset only", got.resp.Auth.Policies)
		}
		if got.resp.Auth.Metadata["granted_policies"] != "agent-readonly" {
			t.Fatalf("metadata = %v", got.resp.Auth.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestRequestedPoliciesOutsideAllowlistRefused(t *testing.T) {
	b, s, fake := setupSubset(t)
	for _, want := range [][]string{
		{"root-policy"},
		{"agent-readonly", "root-policy"},
		{""},
		{"agent-readonly", "agent-readonly", "agent-deploy", "x"},
	} {
		out := startLoginData(b, s, subsetLogin(map[string]interface{}{
			"requested_policies": want,
		}))
		select {
		case got := <-out:
			if got.resp == nil || !got.resp.IsError() {
				t.Fatalf("requested %v = %#v, want refusal", want, got.resp)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("requested %v login did not return", want)
		}
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times for refused logins", fake.count())
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

func TestRequestedPoliciesScopeSubset(t *testing.T) {
	b, s, fake := setupSubset(t)
	handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title": "Deploy", "description": "Deploy.",
		"policies":    []string{"deploy-prod", "deploy-read"},
		"default_ttl": 300, "max_ttl": 900,
	})
	// A policy in the agent allowlist but outside the scope
	// ceiling is refused. One model, not two.
	out := startLoginData(b, s, subsetLogin(map[string]interface{}{
		"scope":              "deploy",
		"requested_policies": []string{"agent-readonly"},
	}))
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("cross-ceiling login = %#v, want refusal", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cross-ceiling login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called for refused scope subset")
	}
	// A subset of the scope policies is granted.
	out = startLoginData(b, s, subsetLogin(map[string]interface{}{
		"scope":              "deploy",
		"requested_policies": "deploy-read",
	}))
	req := waitCalled(t, fake)
	if len(req.Verified.GrantedPolicies) != 1 ||
		req.Verified.GrantedPolicies[0] != "deploy-read" {
		t.Fatalf("scope prompt policies = %v", req.Verified.GrantedPolicies)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		if got.resp == nil || got.resp.Auth == nil ||
			len(got.resp.Auth.Policies) != 1 ||
			got.resp.Auth.Policies[0] != "deploy-read" {
			t.Fatalf("scope subset token = %#v", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scope subset login did not return")
	}
}
