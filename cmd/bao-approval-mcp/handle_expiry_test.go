package main

import (
	"testing"
	"time"
)

// TestExpiredHandleReleasesConcurrencySlot covers the pass 1 finding.
// A handle is pending until the approval timeout plus the collection grace.
// After that the proxy must close it and free its concurrency slot.
func TestExpiredHandleReleasesConcurrencySlot(t *testing.T) {
	srv, _ := testServer(t)
	srv.agents["bot-a"].cfg.MaxConcurrent = 1
	base := time.Now()
	srv.now = func() time.Time { return base }
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "first", "path": "secret/data/app",
	})
	if res["isError"] == true {
		t.Fatalf("first request refused: %v", res)
	}
	handle := structured(t, res)["handle"].(string)
	// The cap of 1 refuses a second request while the first is live.
	res = toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "second", "path": "secret/data/app",
	})
	if res["isError"] != true {
		t.Fatalf("second request accepted over cap: %v", res)
	}
	// Past the approval timeout (45s) plus the 5 minute grace the slot is free.
	base = base.Add(45*time.Second + 6*time.Minute)
	res = toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "third", "path": "secret/data/app",
	})
	if res["isError"] == true {
		t.Fatalf("request after handle expiry refused: %v", res)
	}
	// The old handle reports expired and does not reach OpenBao again.
	pres := toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, pres)["status"] != "expired" {
		t.Fatalf("old handle status = %v, want expired", structured(t, pres)["status"])
	}
}
