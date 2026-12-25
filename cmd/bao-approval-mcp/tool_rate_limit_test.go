package main

import (
	"testing"
)

// TestPollApprovalUsesAgentRateLimit covers #154.
func TestPollApprovalUsesAgentRateLimit(t *testing.T) {
	srv, _ := testServer(t)
	srv.agents["bot-a"].cfg.RatePerMinute = 1
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	if res["isError"] == true {
		t.Fatalf("request refused: %v", res)
	}
	handle := structured(t, res)["handle"].(string)
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if res["isError"] != true {
		t.Fatalf("poll over rate limit allowed: %v", res)
	}
}

// TestReadSecretUsesAgentRateLimit covers #154.
func TestReadSecretUsesAgentRateLimit(t *testing.T) {
	srv, _ := testServer(t)
	srv.agents["bot-a"].cfg.RatePerMinute = 2
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	if res["isError"] == true {
		t.Fatalf("request refused: %v", res)
	}
	handle := structured(t, res)["handle"].(string)
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app",
	})
	if res["isError"] != true {
		t.Fatalf("read over rate limit allowed: %v", res)
	}
}
