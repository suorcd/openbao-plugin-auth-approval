package plugin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestCallbackWrongTokenLeavesEntryAlive(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)
	good := req.ApproveBody["action_token"].(string)
	if good == "" || req.DenyBody["action_token"] != good {
		t.Fatalf("action tokens missing or differ: %v %v",
			req.ApproveBody, req.DenyBody)
	}
	for _, bad := range []string{"", "wrong-token", good + "x"} {
		resp := handle(t, b, s, logical.UpdateOperation, "callback",
			map[string]interface{}{"request_id": req.RequestID,
				"action": "approve", "action_token": bad})
		if !resp.IsError() {
			t.Fatalf("bad token %q resp = %#v, want error", bad, resp)
		}
		if strings.Contains(resp.Error().Error(), good) {
			t.Fatal("error response contains the token")
		}
	}
	if b.pending.len() != 1 {
		t.Fatalf("pending = %d, want 1 after bad tokens", b.pending.len())
	}
	// The real approver can still act.
	resp := handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID,
			"action": "approve", "action_token": good})
	if resp.IsError() {
		t.Fatalf("valid callback error: %#v", resp)
	}
	select {
	case got := <-out:
		if got.err != nil || got.resp.Auth == nil {
			t.Fatalf("login result = %#v err %v", got.resp, got.err)
		}
		for k, v := range got.resp.Auth.Metadata {
			if strings.Contains(v, good) {
				t.Fatalf("metadata %s contains the token", k)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	// Replay of the same body finds no entry.
	resp = handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID,
			"action": "approve", "action_token": good})
	if !resp.IsError() {
		t.Fatalf("replay resp = %#v, want error", resp)
	}
}

func TestViewTokenDiffersFromActionToken(t *testing.T) {
	store := newPendingStore()
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{id: "x", secret: secret,
		decision: make(chan decision, 1)}
	store.add(entry)
	if entry.viewToken() == entry.actionToken() {
		t.Fatal("view and action tokens are equal")
	}
	if store.lookupView("x", entry.actionToken()) != nil {
		t.Fatal("action token passed view lookup")
	}
	if store.lookupView("x", entry.viewToken()) == nil {
		t.Fatal("view token failed view lookup")
	}
	if store.len() != 1 {
		t.Fatal("view lookup consumed the entry")
	}
	if store.decideVerified("x", entry.viewToken(), true) {
		t.Fatal("view token approved a request")
	}
	if !store.decideVerified("x", entry.actionToken(), true) {
		t.Fatal("action token failed to approve")
	}
}
