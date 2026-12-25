package main

import (
	"path/filepath"
	"testing"
)

// TestReadSecretRefusesPathOutsideAllowlist covers H1.
// read_secret reads only paths under the allowed
// prefixes of the approved scope.
func TestReadSecretRefusesPathOutsideAllowlist(t *testing.T) {
	srv, _ := testServer(t)
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "read app secret",
	})
	handle := structured(t, res)["handle"].(string)
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	// The allowed prefix works.
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app",
	})
	if res["isError"] == true {
		t.Fatalf("allowed path refused: %v", res)
	}
	// Every other path is refused.
	// auth/token/lookup-self returns the token id when
	// the proxy sends the approved token.
	for _, path := range []string{
		"auth/token/lookup-self",
		"sys/mounts",
		"identity/entity/id/1",
		"cubbyhole/app",
		"secret/data/other",
		"secret/data/application",
	} {
		res := toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
			"handle": handle, "path": path,
		})
		if res["isError"] != true {
			t.Fatalf("path %q was allowed: %v", path, res)
		}
	}
}

// TestReadSecretRefusesScopeWithoutAllowedPaths covers H1.
// A scope with no allowed paths refuses every read.
func TestReadSecretRefusesScopeWithoutAllowedPaths(t *testing.T) {
	srv, _ := testServer(t)
	srv.agents["bot-b"].cfg.AllowedPaths = nil
	res := toolCall(t, srv, "cred-b", "request_approval", map[string]interface{}{
		"scope": "deploy", "reason": "x",
	})
	handle := structured(t, res)["handle"].(string)
	res = toolCall(t, srv, "cred-b", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	res = toolCall(t, srv, "cred-b", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/deploy",
	})
	if res["isError"] != true {
		t.Fatalf("read without allowed paths was allowed: %v", res)
	}
}

// TestNewServerRejectsBadAllowedPaths covers H1.
// The proxy refuses a bad allowed path list at start.
func TestNewServerRejectsBadAllowedPaths(t *testing.T) {
	cfg := func(paths map[string][]string) *config {
		return &config{
			BaoAddr: "http://127.0.0.1:1", Mount: "auth/approval",
			Agents: []agentConfig{{
				Name:                "bot-a",
				CredentialSHA256:    hashHex("cred-a"),
				EnrollmentTokenFile: filepath.Join(t.TempDir(), "a.token"),
				AllowedScopes:       []string{"read"},
				AllowedPaths:        paths,
			}},
		}
	}
	bad := []map[string][]string{
		{"read": {"auth/token"}},
		{"read": {"sys/mounts"}},
		{"read": {"identity/entity/id/1"}},
		{"read": {"cubbyhole/app"}},
		{"read": {"/secret/data/app"}},
		{"read": {"secret/data/../x"}},
		{"read": {"secret/data/app", "auth/token/lookup-self"}},
		{"other": {"secret/data/app"}},
	}
	for _, paths := range bad {
		if _, err := newServer(cfg(paths), nil); err == nil {
			t.Fatalf("allowed paths %v accepted", paths)
		}
	}
	if _, err := newServer(cfg(map[string][]string{"read": {"secret/data/app"}}), nil); err != nil {
		t.Fatalf("valid allowed paths refused: %v", err)
	}
}
