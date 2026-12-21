package plugin

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// recordingNotifier records requests. It sends no network traffic.
type recordingNotifier struct {
	mu       sync.Mutex
	requests []ApprovalRequest
	called   chan ApprovalRequest
	err      error
}

func (f *recordingNotifier) Send(ctx context.Context, req ApprovalRequest) error {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	if f.called != nil {
		f.called <- req
	}
	return f.err
}

func (f *recordingNotifier) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

var (
	recordingMu      sync.Mutex
	recordingCurrent *recordingNotifier
)

func registerRecording(t *testing.T, name string) *recordingNotifier {
	t.Helper()
	fake := &recordingNotifier{called: make(chan ApprovalRequest, 64)}
	recordingMu.Lock()
	recordingCurrent = fake
	recordingMu.Unlock()
	// Registration is global and one time per name.
	// The factory reads the current fake at build time.
	_ = RegisterNotifier(name, func(deps NotifierDeps) (Notifier, error) {
		recordingMu.Lock()
		defer recordingMu.Unlock()
		return recordingCurrent, nil
	})
	return fake
}

func configureFake(t *testing.T, b *backend, s logical.Storage, name string, timeoutSeconds int) {
	t.Helper()
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"token_policies":    []string{"readonly"},
		"token_ttl":         600,
		"notifier_type":     name,
		"callback_base_url": "https://bao.mesh.example:8200",
		"timeout_seconds":   timeoutSeconds,
	})
}

type loginResult struct {
	resp *logical.Response
	err  error
}

func startLogin(b *backend, s logical.Storage, ctx context.Context) chan loginResult {
	out := make(chan loginResult, 1)
	go func() {
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation:  logical.UpdateOperation,
			Path:       "login",
			MountPoint: "auth/approval/",
			Data: map[string]interface{}{
				"agent_id": "agent-1",
				"reason":   "read config",
			},
			Storage:    s,
			Connection: &logical.Connection{RemoteAddr: "10.0.0.9:1234"},
		})
		out <- loginResult{resp: resp, err: err}
	}()
	return out
}

func waitCalled(t *testing.T, fake *recordingNotifier) ApprovalRequest {
	t.Helper()
	select {
	case req := <-fake.called:
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("notifier was not called")
		return ApprovalRequest{}
	}
}

func TestLoginApproveIssuesToken(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)
	if req.CallbackURL != "https://bao.mesh.example:8200/v1/auth/approval/callback" {
		t.Fatalf("CallbackURL = %q", req.CallbackURL)
	}
	if req.Verified.RemoteAddr != "10.0.0.9" {
		t.Fatalf("RemoteAddr = %q", req.Verified.RemoteAddr)
	}
	resp := handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID, "action": "approve",
			"action_token": req.ApproveBody["action_token"]})
	if resp.IsError() {
		t.Fatalf("callback error: %#v", resp)
	}
	select {
	case got := <-out:
		if got.err != nil {
			t.Fatalf("login err: %v", got.err)
		}
		if got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login resp = %#v, want auth", got.resp)
		}
		auth := got.resp.Auth
		if len(auth.Policies) != 1 || auth.Policies[0] != "readonly" {
			t.Fatalf("policies = %v", auth.Policies)
		}
		if auth.TTL != 600*time.Second || auth.Renewable {
			t.Fatalf("TTL = %v Renewable = %v", auth.TTL, auth.Renewable)
		}
		if auth.Metadata["agent_id"] != "agent-1" ||
			auth.Metadata["request_id"] != req.RequestID ||
			auth.Metadata["notifier_type"] != "fake-login" {
			t.Fatalf("metadata = %v", auth.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
	// Replay finds no entry.
	resp = handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID, "action": "approve",
			"action_token": req.ApproveBody["action_token"]})
	if !resp.IsError() {
		t.Fatalf("replay resp = %#v, want error", resp)
	}
}

func TestLoginDenyAndUnknownCallback(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)
	resp := handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": "unknown-id", "action": "approve"})
	if !resp.IsError() {
		t.Fatalf("unknown callback resp = %#v, want error", resp)
	}
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID, "action": "deny",
			"action_token": req.DenyBody["action_token"]})
	select {
	case got := <-out:
		if !errors.Is(got.err, logical.ErrPermissionDenied) {
			t.Fatalf("deny err = %v, want permission denied", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestLoginTimeout(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 1)
	out := startLogin(b, s, context.Background())
	waitCalled(t, fake)
	select {
	case got := <-out:
		if got.err != nil || got.resp == nil || !got.resp.IsError() {
			t.Fatalf("timeout result = %#v err %v, want error response", got.resp, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not time out")
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

func TestLoginContextCancelLeavesNoEntry(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	ctx, cancel := context.WithCancel(context.Background())
	out := startLogin(b, s, ctx)
	waitCalled(t, fake)
	cancel()
	select {
	case got := <-out:
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("cancel err = %v, want context canceled", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return after cancel")
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

func TestLoginCleanCancelsWait(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out := startLogin(b, s, context.Background())
	waitCalled(t, fake)
	b.clean(context.Background())
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() {
			t.Fatalf("clean result = %#v err %v, want error response", got.resp, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return after Clean")
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

func TestPendingStoreDecideOnce(t *testing.T) {
	store := newPendingStore()
	entry := &pendingEntry{id: "x", decision: make(chan decision, 1)}
	if !store.add(entry) {
		t.Fatal("first add failed")
	}
	if store.add(entry) {
		t.Fatal("duplicate add succeeded")
	}
	if !store.decide("x", true) {
		t.Fatal("first decide failed")
	}
	if store.decide("x", true) {
		t.Fatal("second decide succeeded")
	}
	if got := <-entry.decision; !got.approved {
		t.Fatal("decision = false, want true")
	}
}
