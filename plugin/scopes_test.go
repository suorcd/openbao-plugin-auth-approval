package plugin

import (
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func enrollScopeAgent(t *testing.T, b *backend, s logical.Storage) {
	t.Helper()
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"allowed_scopes":   []string{"deploy"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"require_enrollment": true,
	})
}

func TestScopeCRUDAndRootOnly(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title":           "Production deploy",
		"description":     "Deploy to production hosts.",
		"policies":        []string{"deploy-prod"},
		"default_ttl":     300,
		"max_ttl":         900,
		"token_num_uses":  2,
		"required_claims": []string{"target"},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("create scope: %#v", resp)
	}
	resp = handle(t, b, s, logical.ReadOperation, "scopes/deploy", nil)
	if resp == nil || resp.Data["title"] != "Production deploy" ||
		resp.Data["token_num_uses"] != 2 {
		t.Fatalf("read scope: %#v", resp)
	}
	resp = handle(t, b, s, logical.ListOperation, "scopes", nil)
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 1 || keys[0] != "deploy" {
		t.Fatalf("list scopes: %v", resp.Data)
	}
	// Bad scope definitions are rejected.
	for name, data := range map[string]map[string]interface{}{
		"notitle":    {"policies": []string{"x"}},
		"nopolicies": {"title": "T"},
		"badttl":     {"title": "T", "policies": []string{"x"}, "default_ttl": 900, "max_ttl": 300},
		"baduses":    {"title": "T", "policies": []string{"x"}, "token_num_uses": -1},
		"badclaim":   {"title": "T", "policies": []string{"x"}, "required_claims": []string{"Bad Key"}},
	} {
		resp = handle(t, b, s, logical.UpdateOperation, "scopes/"+name, data)
		if resp == nil || !resp.IsError() {
			t.Fatalf("scope %s accepted: %#v", name, resp)
		}
	}
	handle(t, b, s, logical.DeleteOperation, "scopes/deploy", nil)
	resp = handle(t, b, s, logical.ReadOperation, "scopes/deploy", nil)
	if resp != nil && !resp.IsError() && len(resp.Data) > 0 {
		t.Fatalf("deleted scope readable: %#v", resp)
	}
	// Admin paths are root-only, never unauthenticated.
	for _, p := range b.PathsSpecial.Unauthenticated {
		if strings.HasPrefix(p, "scopes") {
			t.Fatalf("scopes unauthenticated: %v", b.PathsSpecial.Unauthenticated)
		}
	}
	found := false
	for _, p := range b.PathsSpecial.Root {
		if strings.HasPrefix(p, "scopes") {
			found = true
		}
	}
	if !found {
		t.Fatalf("scopes not in Root list: %v", b.PathsSpecial.Root)
	}
}

func TestScopeLoginEnforcesAllowlistTTLAndUses(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-scope")
	configureFake(t, b, s, "fake-scope", 30)
	enrollScopeAgent(t, b, s)
	handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title": "Production deploy", "description": "Deploy.",
		"policies": []string{"deploy-prod"}, "default_ttl": 300,
		"max_ttl": 900, "token_num_uses": 2,
		"required_claims": []string{"target"},
	})
	handle(t, b, s, logical.UpdateOperation, "scopes/admin", map[string]interface{}{
		"title": "Admin", "policies": []string{"root-ish"},
	})
	base := map[string]interface{}{
		"agent_id": "bot-1", "reason": "deploy",
		"agent_token": "s3cret-enrollment-value",
	}
	// Scope outside the allowlist: refused, no notification.
	data := map[string]interface{}{"scope": "admin"}
	for k, v := range base {
		data[k] = v
	}
	out := startLoginData(b, s, data)
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("escalation login = %#v, want error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("escalation login did not return")
	}
	// Missing required claim: refused before notification.
	data = map[string]interface{}{"scope": "deploy"}
	for k, v := range base {
		data[k] = v
	}
	out = startLoginData(b, s, data)
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("missing-claim login = %#v, want error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing-claim login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times for refused logins", fake.count())
	}
	// Allowed scope, requested TTL above max: clamped to max.
	data = map[string]interface{}{
		"scope": "deploy", "requested_ttl": 7200,
		"claims": map[string]interface{}{"target": "web01"},
	}
	for k, v := range base {
		data[k] = v
	}
	out = startLoginData(b, s, data)
	req := waitCalled(t, fake)
	if len(req.Verified.GrantedPolicies) != 1 || req.Verified.GrantedPolicies[0] != "deploy-prod" {
		t.Fatalf("verified policies = %v", req.Verified.GrantedPolicies)
	}
	prompt := FormatPrompt(req)
	if !strings.Contains(prompt, "Production deploy") {
		t.Fatalf("prompt lacks scope title:\n%s", prompt)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		auth := got.resp.Auth
		if auth == nil || auth.Policies[0] != "deploy-prod" {
			t.Fatalf("auth = %#v", auth)
		}
		if auth.TTL != 900*time.Second || auth.MaxTTL != 900*time.Second {
			t.Fatalf("TTL=%v MaxTTL=%v, want clamped 900s", auth.TTL, auth.MaxTTL)
		}
		if auth.NumUses != 2 {
			t.Fatalf("NumUses = %d, want 2", auth.NumUses)
		}
		if auth.Metadata["scope"] != "deploy" {
			t.Fatalf("metadata = %v", auth.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scope login did not return")
	}
	// Self-asserted login cannot use a scope.
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"require_enrollment": false})
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "free", "reason": "x", "scope": "deploy",
		"claims": map[string]interface{}{"target": "web01"}})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("self-asserted scope login = %#v, want error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("self-asserted scope login did not return")
	}
}
