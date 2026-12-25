package plugin

import (
	"context"
	"errors"
	"testing"

	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// standbyBackend returns one backend with a performance
// standby system view.
func standbyBackend(t *testing.T) (*backend, logical.Storage) {
	t.Helper()
	b := newBackend()
	storage := &logical.InmemStorage{}
	view := logical.TestSystemView()
	view.ReplicationStateVal = consts.ReplicationPerformanceStandby
	if err := b.Setup(context.Background(), &logical.BackendConfig{
		StorageView: storage, System: view}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage
}

// TestStandbyForwardsAllPaths covers H3.
// A performance standby must forward, not hold state.
func TestStandbyForwardsAllPaths(t *testing.T) {
	b, s := standbyBackend(t)
	cases := []struct {
		op   logical.Operation
		path string
	}{
		{logical.UpdateOperation, "login"},
		{logical.UpdateOperation, "callback"},
		{logical.ReadOperation, "review/req-1"},
		{logical.UpdateOperation, "poll"},
		{logical.ListOperation, "pending"},
		{logical.ReadOperation, "pending"},
		{logical.UpdateOperation, "pending/req-1"},
		{logical.DeleteOperation, "pending/req-1"},
	}
	for _, c := range cases {
		_, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: c.op, Path: c.path, Storage: s,
			Data: map[string]interface{}{
				"agent_id": "agent-1", "reason": "x",
				"request_id": "req-1", "action": "approve",
				"action_token": "bad", "view_token": "bad",
				"poll_token": "bad",
			},
		})
		if !errors.Is(err, logical.ErrPerfStandbyPleaseForward) {
			t.Fatalf("%s %s: err = %v, want ErrPerfStandbyPleaseForward", c.op, c.path, err)
		}
	}
}

// TestActiveNodeDoesNotForward covers H3.
// A node that is not a standby runs the login path.
func TestActiveNodeDoesNotForward(t *testing.T) {
	b := newBackend()
	storage := &logical.InmemStorage{}
	view := logical.TestSystemView()
	view.ReplicationStateVal = consts.ReplicationPerformancePrimary
	if err := b.Setup(context.Background(), &logical.BackendConfig{
		StorageView: storage, System: view}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "login", Storage: storage,
		Data: map[string]interface{}{"agent_id": "agent-1", "reason": "x"},
	})
	if errors.Is(err, logical.ErrPerfStandbyPleaseForward) {
		t.Fatal("primary node forwarded the login")
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("login without config: resp = %#v, err = %v", resp, err)
	}
}
