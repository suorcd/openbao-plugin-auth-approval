package plugin

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestAdminPendingListAndCancel(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-admin")
	configureFake(t, b, s, "fake-admin", 30)
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)

	resp := handle(t, b, s, logical.ListOperation, "pending", nil)
	if resp == nil || resp.IsError() {
		t.Fatalf("list pending: %#v", resp)
	}
	keys, _ := resp.Data["keys"].([]string)
	if len(keys) != 1 || keys[0] != req.RequestID {
		t.Fatalf("pending keys = %v", resp.Data)
	}
	details, _ := resp.Data["requests"].(map[string]interface{})
	one, _ := details[req.RequestID].(map[string]interface{})
	if one["agent_id"] != "agent-1" || one["notifier_type"] != "fake-admin" {
		t.Fatalf("pending detail = %v", one)
	}
	if _, ok := one["age_seconds"]; !ok {
		t.Fatalf("pending detail lacks age: %v", one)
	}
	// No capability token or secret in the listing.
	blob := fmt.Sprintf("%#v", resp.Data)
	for _, secret := range []string{
		fmt.Sprint(req.ApproveBody["action_token"]),
	} {
		if secret != "" && strings.Contains(blob, secret) {
			t.Fatalf("listing leaks a capability token")
		}
	}
	for _, word := range []string{"action_token", "view_token", "poll_token", "secret"} {
		if strings.Contains(blob, word) {
			t.Fatalf("listing mentions %q: %s", word, blob)
		}
	}

	// Cancel unblocks the login with a denial.
	resp = handle(t, b, s, logical.DeleteOperation, "pending/"+req.RequestID, nil)
	if resp != nil && resp.IsError() {
		t.Fatalf("cancel pending: %#v", resp)
	}
	select {
	case got := <-out:
		if got.err != logical.ErrPermissionDenied {
			t.Fatalf("canceled login err = %v, want permission denied", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled login did not return")
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d after cancel, want slot freed", b.pending.len())
	}
	// A second cancel finds nothing.
	resp = handle(t, b, s, logical.DeleteOperation, "pending/"+req.RequestID, nil)
	if resp == nil || !resp.IsError() {
		t.Fatalf("second cancel = %#v, want error", resp)
	}
	// Empty list is a clean empty result.
	resp = handle(t, b, s, logical.ListOperation, "pending", nil)
	keys, _ = resp.Data["keys"].([]string)
	if len(keys) != 0 {
		t.Fatalf("empty pending keys = %v", keys)
	}
}

func TestAdminPendingRootOnly(t *testing.T) {
	b, _ := testBackend(t)
	for _, p := range b.PathsSpecial.Unauthenticated {
		if strings.HasPrefix(p, "pending") {
			t.Fatalf("pending is unauthenticated: %v", b.PathsSpecial.Unauthenticated)
		}
	}
	found := false
	for _, p := range b.PathsSpecial.Root {
		if strings.HasPrefix(p, "pending") {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending not in Root list: %v", b.PathsSpecial.Root)
	}
}

func TestAdminCancelAsyncPollSeesDenied(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-admin")
	configureFake(t, b, s, "fake-admin", 30)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "async", "async": true,
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("async login: %#v", resp)
	}
	req := waitCalled(t, fake)
	pollToken, _ := resp.Data["poll_token"].(string)
	handle(t, b, s, logical.DeleteOperation, "pending/"+req.RequestID, nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		poll := handle(t, b, s, logical.UpdateOperation, "poll", map[string]interface{}{
			"request_id": req.RequestID, "poll_token": pollToken,
		})
		if poll != nil && poll.Data["status"] == "denied" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll after cancel = %#v, want denied", poll)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
