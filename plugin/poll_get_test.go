package plugin

import (
	"context"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestPollRefusesReadOperation covers the pass 1 finding.
// A GET poll can put the poll token in a URL and a GET must
// not consume the one-time result.
func TestPollRefusesReadOperation(t *testing.T) {
	b, s := testBackend(t)
	handle(t, b, s, logical.UpdateOperation, "config",
		map[string]interface{}{"token_policies": []string{"readonly"}})
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{
		id: "req-1", async: true, state: "approved", decided: true,
		secret: secret, decision: make(chan decision, 1),
		outcome:      decision{approved: true},
		authTemplate: &logical.Auth{
			Policies: []string{"readonly"},
			TTL:      5 * time.Minute, MaxTTL: 5 * time.Minute,
		},
		expiresAt:    time.Now().Add(time.Minute),
	}
	b.pending.entries[entry.id] = entry
	got, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation, Path: "poll", Storage: s,
		Data: map[string]interface{}{
			"request_id": entry.id, "poll_token": entry.pollToken(),
		},
	})
	if err == nil && got != nil && got.Auth != nil {
		t.Fatal("a GET poll returned the issued token")
	}
	// The refused GET did not consume the result.
	ok := handle(t, b, s, logical.UpdateOperation, "poll", map[string]interface{}{
		"request_id": entry.id, "poll_token": entry.pollToken(),
	})
	if ok == nil || ok.Data["status"] != "approved" || ok.Auth == nil {
		t.Fatalf("poll after refused GET = %#v", ok)
	}
}
