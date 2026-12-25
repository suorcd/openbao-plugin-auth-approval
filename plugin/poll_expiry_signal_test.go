package plugin

import (
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestCollectPollExpiredSignalsDone covers #152.
func TestCollectPollExpiredSignalsDone(t *testing.T) {
	store := newPendingStore()
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{
		id: "old", async: true, state: "pending", secret: secret,
		expiresAt: time.Now().Add(-time.Second),
		decision:  make(chan decision, 1),
		done:      make(chan struct{}),
	}
	store.entries["old"] = entry
	res := store.collectPoll("old", entry.pollToken())
	if res.state != "expired" {
		t.Fatalf("state = %q, want expired", res.state)
	}
	select {
	case <-entry.done:
	default:
		t.Fatal("expired poll did not signal the async watcher")
	}
}

// TestPollExpiredLogsOnce covers the audit line for poll expiry.
func TestPollExpiredLogsOnce(t *testing.T) {
	b, s, logBuf := testBackendWithSafeLog(t)
	defer b.clean(t.Context())
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{
		id: "expired-poll", async: true, state: "pending", secret: secret,
		expiresAt: time.Now().Add(-time.Second),
		decision:  make(chan decision, 1),
		done:      make(chan struct{}),
		request: ApprovalRequest{Verified: VerifiedScope{RemoteAddr: "10.0.0.9"}},
	}
	b.pending.entries[entry.id] = entry
	resp := handle(t, b, s, logical.UpdateOperation, "poll", map[string]interface{}{
		"request_id": entry.id, "poll_token": entry.pollToken(),
	})
	if resp.Data["status"] != "expired" {
		t.Fatalf("poll = %#v, want expired", resp)
	}
	logText := logBuf.String()
	if strings.Count(logText, "event=expiry") != 1 ||
		!strings.Contains(logText, "source_addr=10.0.0.9") {
		t.Fatalf("poll expiry log:\n%s", logText)
	}
}
