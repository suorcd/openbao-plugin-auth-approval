package plugin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestRegistryTable covers registration errors and listing.
func TestRegistryTable(t *testing.T) {
	factory := func(deps NotifierDeps) (Notifier, error) {
		return &recordingNotifier{}, nil
	}
	if err := RegisterNotifier("", factory); err == nil {
		t.Error("empty name was accepted")
	}
	if err := RegisterNotifier("sweep-nil-factory", nil); err == nil {
		t.Error("nil factory was accepted")
	}
	if err := RegisterNotifier("ntfy", factory); err == nil {
		t.Error("duplicate registration was accepted")
	}
	names := RegisteredNotifiers()
	if !slices.IsSorted(names) {
		t.Errorf("names not sorted: %v", names)
	}
	for _, want := range []string{"ntfy", "webhook"} {
		found := false
		for _, name := range names {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("registered names %v lack %q", names, want)
		}
	}
	if _, err := NewNotifier("sweep-unknown", NotifierDeps{}); err == nil ||
		!strings.Contains(err.Error(), "registered notifiers are") {
		t.Errorf("unknown type error = %v", err)
	}
}

// TestConfigValidationTable covers write-time rejection.
// Unknown keys in the opaque map stay accepted by design.
// A secret-like unknown key still redacts on read.
func TestConfigValidationTable(t *testing.T) {
	cases := []struct {
		name string
		data map[string]interface{}
		ok   bool
	}{
		{"unknown provider", map[string]interface{}{
			"notifier_type": "sweep-unknown"}, false},
		{"ntfy missing topic", map[string]interface{}{
			"notifier_type": "ntfy",
			"notifier_config": map[string]interface{}{
				"ntfy_url": "https://ntfy.example"}}, false},
		{"ntfy complete", map[string]interface{}{
			"notifier_type": "ntfy",
			"notifier_config": map[string]interface{}{
				"ntfy_url": "https://ntfy.example", "ntfy_topic": "t"}}, true},
		{"webhook missing url", map[string]interface{}{
			"notifier_type":   "webhook",
			"notifier_config": map[string]interface{}{}}, false},
		{"webhook complete with unknown key", map[string]interface{}{
			"notifier_type": "webhook",
			"notifier_config": map[string]interface{}{
				"webhook_url": "https://bridge.example/hook",
				"future_key":  "kept"}}, true},
		{"policy only write", map[string]interface{}{
			"token_policies": []string{"readonly"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s := testBackend(t)
			resp, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.UpdateOperation, Path: "config",
				Storage: s, Data: tc.data,
			})
			if err != nil {
				t.Fatalf("write: %v", err)
			}
			if tc.ok && resp != nil && resp.IsError() {
				t.Fatalf("write rejected: %v", resp.Error())
			}
			if !tc.ok && (resp == nil || !resp.IsError()) {
				t.Fatalf("write accepted, want error: %#v", resp)
			}
		})
	}
}

// TestPendingStoreRemovalAndCap covers removal and the cap.
// Removal is safe to repeat. A full store evicts nothing.
func TestPendingStoreRemovalAndCap(t *testing.T) {
	store := newPendingStore()
	mk := func(id string) *pendingEntry {
		return &pendingEntry{id: id, decision: make(chan decision, 1)}
	}
	if !store.addBounded(mk("a"), 2) || !store.addBounded(mk("b"), 2) {
		t.Fatal("add under cap failed")
	}
	if store.addBounded(mk("c"), 2) {
		t.Fatal("add over cap succeeded")
	}
	if store.len() != 2 {
		t.Fatalf("len = %d, want 2, no eviction", store.len())
	}
	store.remove("a")
	store.remove("a")
	if store.len() != 1 {
		t.Fatalf("len = %d, want 1", store.len())
	}
	if store.decide("a", true) {
		t.Fatal("decide after removal succeeded")
	}
	if !store.addBounded(mk("c"), 2) {
		t.Fatal("add after removal failed")
	}
}

// TestCapabilityTokenConcurrentDecideOnce races many callbacks.
// Exactly one decision wins. The rest see request not found.
func TestCapabilityTokenConcurrentDecideOnce(t *testing.T) {
	store := newPendingStore()
	secret, err := newRequestSecret()
	if err != nil {
		t.Fatal(err)
	}
	entry := &pendingEntry{id: "x", secret: secret,
		decision: make(chan decision, 1)}
	store.add(entry)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if store.decideVerified("x", entry.actionToken(), true) {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins = %d, want exactly 1", wins)
	}
}

// TestConcurrentLoginsApproveIndependently races two logins.
func TestConcurrentLoginsApproveIndependently(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out1 := startLogin(b, s, context.Background())
	out2 := startLogin(b, s, context.Background())
	req1 := waitCalled(t, fake)
	req2 := waitCalled(t, fake)
	if req1.RequestID == req2.RequestID {
		t.Fatal("two logins share one request id")
	}
	for _, req := range []ApprovalRequest{req1, req2} {
		resp := handle(t, b, s, logical.UpdateOperation, "callback",
			map[string]interface{}{"request_id": req.RequestID,
				"action": "approve", "action_token": req.ApproveBody["action_token"]})
		if resp.IsError() {
			t.Fatalf("callback error: %#v", resp)
		}
	}
	for _, out := range []chan loginResult{out1, out2} {
		select {
		case got := <-out:
			if got.err != nil || got.resp.Auth == nil {
				t.Fatalf("login result = %#v err %v", got.resp, got.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("login did not return")
		}
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

// TestCallbackBadActionLeavesEntryAlive covers a bad action.
// The entry survives for the real approver.
func TestCallbackBadActionLeavesEntryAlive(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	configureFake(t, b, s, "fake-login", 30)
	out := startLogin(b, s, context.Background())
	req := waitCalled(t, fake)
	resp := handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID,
			"action": "maybe", "action_token": req.ApproveBody["action_token"]})
	if !resp.IsError() {
		t.Fatalf("bad action resp = %#v, want error", resp)
	}
	if b.pending.len() != 1 {
		t.Fatalf("pending = %d, want 1", b.pending.len())
	}
	handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{"request_id": req.RequestID,
			"action": "deny", "action_token": req.DenyBody["action_token"]})
	select {
	case got := <-out:
		if !errors.Is(got.err, logical.ErrPermissionDenied) {
			t.Fatalf("err = %v, want permission denied", got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

// TestLoginNotifierErrorLeavesNoEntry covers a send failure.
// The login fails fast. No pending entry remains.
func TestLoginNotifierErrorLeavesNoEntry(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-login")
	fake.err = errors.New("bridge down")
	defer func() { fake.err = nil }()
	configureFake(t, b, s, "fake-login", 30)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "login",
		MountPoint: "auth/approval/", Storage: s,
		Data:       map[string]interface{}{"agent_id": "agent-1", "reason": "x"},
		Connection: &logical.Connection{RemoteAddr: "10.0.0.9:1234"},
	})
	if err != nil {
		t.Fatalf("login err: %v", err)
	}
	if resp == nil || !resp.IsError() ||
		resp.Error().Error() != "send approval request failed" {
		t.Fatalf("resp = %#v, want general send error", resp)
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d, want 0", b.pending.len())
	}
}

// TestConfigDefaults covers zero and negative config values.
func TestConfigDefaults(t *testing.T) {
	var nilCfg *mountConfig
	if nilCfg.tokenTTL() != 5*time.Minute {
		t.Errorf("nil tokenTTL = %v", nilCfg.tokenTTL())
	}
	if nilCfg.approvalTimeout() != defaultTimeoutSeconds*time.Second {
		t.Errorf("nil approvalTimeout = %v", nilCfg.approvalTimeout())
	}
	neg := &mountConfig{TokenTTLSeconds: -5, TimeoutSeconds: -5, MaxPending: -1}
	if neg.tokenTTL() != 5*time.Minute ||
		neg.approvalTimeout() != defaultTimeoutSeconds*time.Second ||
		neg.maxPending() != defaultMaxPending {
		t.Errorf("negative values did not fall back to defaults")
	}
	set := &mountConfig{TokenTTLSeconds: 60, TimeoutSeconds: 9, MaxPending: 3}
	if set.tokenTTL() != time.Minute ||
		set.approvalTimeout() != 9*time.Second || set.maxPending() != 3 {
		t.Errorf("set values were not honored")
	}
}

// TestRateLimiterBoundedState covers the state cap.
// A full map of fresh callers evicts one oldest entry.
// A full map of old callers prunes and admits a new caller.
func TestRateLimiterBoundedState(t *testing.T) {
	now := time.Now()
	limiter := newRateLimiter()
	limiter.now = func() time.Time { return now }
	for i := 0; i < rateMaxCallers; i++ {
		limiter.buckets[fmt.Sprintf("10.0.%d.%d", i/256, i%256)] =
			&rateBucket{tokens: rateBurst, last: now}
	}
	if !limiter.allow("192.0.2.1") {
		t.Fatal("new caller refused when full")
	}
	if len(limiter.buckets) != rateMaxCallers {
		t.Fatalf("bucket count = %d, want %d", len(limiter.buckets), rateMaxCallers)
	}
	for _, bucket := range limiter.buckets {
		bucket.last = now.Add(-ratePruneAfter - time.Minute)
	}
	now = now.Add(ratePruneAfter + time.Minute)
	if !limiter.allow("192.0.2.1") {
		t.Fatal("new caller refused after pruning old state")
	}
}

// TestFactoryAndInvalidate covers setup and cache invalidation.
func TestFactoryAndInvalidate(t *testing.T) {
	built, err := Factory(context.Background(), &logical.BackendConfig{
		StorageView: &logical.InmemStorage{},
	})
	if err != nil {
		t.Fatalf("Factory: %v", err)
	}
	b, ok := built.(*backend)
	if !ok {
		t.Fatalf("Factory returned %T", built)
	}
	b.httpClient = &cachedClient{digest: "x"}
	b.invalidate(context.Background(), "other-key")
	if b.httpClient == nil {
		t.Fatal("unrelated invalidation cleared the client")
	}
	b.invalidate(context.Background(), configStoragePath)
	if b.httpClient != nil {
		t.Fatal("config invalidation kept the client")
	}
}
