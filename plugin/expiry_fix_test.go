package plugin

import (
	"context"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestDecideAfterExpiryRefused(t *testing.T) {
	store := newPendingStore()
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{
		id: "old", async: true, state: "pending", secret: secret,
		expiresAt: time.Now().Add(-time.Second),
		decision:  make(chan decision, 1),
	}
	store.entries["old"] = entry
	if store.decideVerifiedDecision("old", entry.actionToken(),
		decision{approved: true}) {
		t.Fatal("expired pending request accepted an approval")
	}
	if store.decide("old", true) {
		t.Fatal("decide accepted an expired request")
	}
	res := store.collectPoll("old", entry.pollToken())
	if res.state != "expired" {
		t.Fatalf("collectPoll state = %q, want expired", res.state)
	}
}

func TestDecideBeforeExpiryRecordsAsyncState(t *testing.T) {
	store := newPendingStore()
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{
		id: "live", async: true, state: "pending", secret: secret,
		expiresAt: time.Now().Add(time.Minute),
		decision:  make(chan decision, 1),
	}
	store.entries["live"] = entry
	if !store.decideVerifiedDecision("live", entry.actionToken(),
		decision{approved: true}) {
		t.Fatal("live request refused")
	}
	if entry.state != "approved" {
		t.Fatalf("state = %q, want approved", entry.state)
	}
	got := store.collectPoll("live", entry.pollToken())
	if got.state != "approved" {
		t.Fatalf("collectPoll state = %q, want approved", got.state)
	}
}

type slowNotifier struct {
	delay time.Duration
}

func (s *slowNotifier) Send(ctx context.Context, req ApprovalRequest) error {
	time.Sleep(s.delay)
	return nil
}

func TestSlowNotifierReportsRemainingTimeout(t *testing.T) {
	name := "fake-slow-expiry"
	_ = RegisterNotifier(name, func(deps NotifierDeps) (Notifier, error) {
		return &slowNotifier{delay: 300 * time.Millisecond}, nil
	})
	b, s := testBackend(t)
	defer b.clean(context.Background())
	configureFake(t, b, s, name, 2)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true,
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("login = %#v", resp)
	}
	left, _ := resp.Data["expires_in_seconds"].(int64)
	if left < 0 || left > 1 {
		t.Fatalf("expires_in_seconds = %d, want at most 1 after a 300ms send", left)
	}
}
