package plugin

import (
	"runtime"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestCollectedAsyncLoginReleasesWatcher covers the pass 1 low finding.
// A collected async entry must stop its watcher goroutine. The
// watcher must not wait the full 5 minute grace with the entry.
func TestCollectedAsyncLoginReleasesWatcher(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-watcher-done")
	configureFake(t, b, s, "fake-watcher-done", 200)
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 4; i++ {
		resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "async": true,
		})
		req := waitCalled(t, fake)
		rid, _ := resp.Data["request_id"].(string)
		ptok, _ := resp.Data["poll_token"].(string)
		handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
			"request_id": rid, "action": "approve",
			"action_token": req.ApproveBody["action_token"],
		})
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := pollOnce(t, b, s, rid, ptok)
			if got.Auth != nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("poll never delivered auth, last = %#v", got)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 {
		if time.Now().After(deadline) {
			t.Fatalf("watchers still alive: goroutines %d, before %d",
				runtime.NumGoroutine(), before)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
