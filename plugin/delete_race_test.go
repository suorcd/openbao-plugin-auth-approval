package plugin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

type racingPutStorage struct {
	*logical.InmemStorage
	armed   bool
	started chan struct{}
	release chan struct{}
}

func (s *racingPutStorage) Put(ctx context.Context, e *logical.StorageEntry) error {
	if s.armed && strings.HasPrefix(e.Key, "agents/") {
		s.armed = false
		close(s.started)
		<-s.release
	}
	return s.InmemStorage.Put(ctx, e)
}

// TestAgentDeleteWaitsForUpdate covers the pass 1 finding.
// A delete must take the same lock as an update, so a
// concurrent update can not resurrect the deleted agent.
func TestAgentDeleteWaitsForUpdate(t *testing.T) {
	slow := &racingPutStorage{
		InmemStorage: &logical.InmemStorage{},
		started:      make(chan struct{}),
		release:      make(chan struct{}),
	}
	b := newBackend()
	if err := b.Setup(context.Background(), &logical.BackendConfig{StorageView: slow}); err != nil {
		t.Fatal(err)
	}
	s := logical.Storage(slow)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	slow.armed = true
	updated := make(chan struct{})
	go func() {
		defer close(updated)
		_, _ = b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.UpdateOperation, Path: "agents/bot-1",
			Storage: s,
			Data:    map[string]interface{}{"disabled": true},
		})
	}()
	<-slow.started
	deleted := make(chan struct{})
	go func() {
		defer close(deleted)
		_, _ = b.HandleRequest(context.Background(), &logical.Request{
			Operation: logical.DeleteOperation, Path: "agents/bot-1", Storage: s,
		})
	}()
	time.Sleep(50 * time.Millisecond)
	close(slow.release)
	<-updated
	<-deleted
	resp := handle(t, b, s, logical.ReadOperation, "agents/bot-1", nil)
	if resp != nil && !resp.IsError() && resp.Data != nil {
		t.Fatalf("deleted agent resurrected: %#v", resp.Data)
	}
}
