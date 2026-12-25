package main

import (
	"testing"
	"time"
)

// TestReadSecretRefusesExpiredApprovedHandle covers #147.
func TestReadSecretRefusesExpiredApprovedHandle(t *testing.T) {
	srv, _ := testServer(t)
	base := time.Now()
	srv.now = func() time.Time { return base }
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "read app secret",
		"path": "secret/data/app",
	})
	handle := structured(t, res)["handle"].(string)
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	base = base.Add(48*time.Second + handleCollectGrace)
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app",
	})
	if res["isError"] != true {
		t.Fatalf("expired approved handle read succeeded: %v", res)
	}
	srv.mu.Lock()
	e := srv.handles[handle]
	status, token := e.status, e.token
	srv.mu.Unlock()
	if status != "expired" || token != "" {
		t.Fatalf("handle status=%q token=%q, want expired with no token", status, token)
	}
}
