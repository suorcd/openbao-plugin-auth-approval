package plugin

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestEnrolledPromptAndReviewShowIdentityPolicies covers M3.
// Enrolled tokens also carry identity and group policies.
func TestEnrolledPromptAndReviewShowIdentityPolicies(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-identity-note")
	configureFake(t, b, s, "fake-identity-note", 30)
	enrollScopeAgent(t, b, s)
	handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title": "Deploy", "policies": []string{"deploy-prod"},
	})
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "bot-1", "reason": "deploy",
		"agent_token": "s3cret-enrollment-value", "scope": "deploy",
	})
	req := waitCalled(t, fake)
	const note = "Identity and group policies also apply to this token."
	if !strings.Contains(FormatPrompt(req), note) {
		t.Fatalf("enrolled prompt lacks identity policy note:\n%s", FormatPrompt(req))
	}
	parsed, err := url.Parse(req.ReviewURL)
	if err != nil {
		t.Fatalf("parse review URL: %v", err)
	}
	resp := reviewGET(t, b, s, req.RequestID, parsed.Query().Get("view_token"))
	body := string(resp.Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, note) {
		t.Fatalf("enrolled review page lacks identity policy note:\n%s", body)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "deny",
		"action_token": req.DenyBody["action_token"],
	})
	<-out
}

// TestScopeNoDefaultPolicyOption covers M3.
// The scope option must set logical.Auth.NoDefaultPolicy.
func TestScopeNoDefaultPolicyOption(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-no-default-policy")
	configureFake(t, b, s, "fake-no-default-policy", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_scopes":   []string{"deploy", "read"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	resp := handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title": "Deploy", "policies": []string{"deploy-prod"},
		"no_default_policy": true,
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("create scope: %#v", resp)
	}
	resp = handle(t, b, s, logical.ReadOperation, "scopes/deploy", nil)
	if resp == nil || resp.Data["no_default_policy"] != true {
		t.Fatalf("read scope no_default_policy = %#v, want true", resp)
	}
	handle(t, b, s, logical.UpdateOperation, "scopes/read", map[string]interface{}{
		"title": "Read", "policies": []string{"readonly"},
	})
	for scope, want := range map[string]bool{"deploy": true, "read": false} {
		out := startLoginData(b, s, map[string]interface{}{
			"agent_id": "bot-1", "reason": "x", "scope": scope,
			"agent_token": "s3cret-enrollment-value",
		})
		req := waitCalled(t, fake)
		handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
			"request_id": req.RequestID, "action": "approve",
			"action_token": req.ApproveBody["action_token"],
		})
		select {
		case got := <-out:
			if got.resp == nil || got.resp.Auth == nil {
				t.Fatalf("scope %s login = %#v, want auth", scope, got.resp)
			}
			if got.resp.Auth.NoDefaultPolicy != want {
				t.Fatalf("scope %s NoDefaultPolicy = %v, want %v",
					scope, got.resp.Auth.NoDefaultPolicy, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("scope %s login did not return", scope)
		}
	}
}

// TestSelfAssertedPromptOmitsIdentityPolicyNote covers M3.
func TestSelfAssertedPromptOmitsIdentityPolicyNote(t *testing.T) {
	req := ApprovalRequest{
		Verified: VerifiedScope{GrantedPolicies: []string{"readonly"}},
		Caller:   CallerAssertion{AgentID: "agent-1"},
	}
	if strings.Contains(FormatPrompt(req), "Identity and group policies") {
		t.Fatalf("self-asserted prompt has identity policy note:\n%s", FormatPrompt(req))
	}
}
