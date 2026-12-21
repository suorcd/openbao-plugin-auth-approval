package plugin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

type fakeNotifier struct {
	config map[string]interface{}
	sent   []ApprovalRequest
}

func (f *fakeNotifier) Send(ctx context.Context, req ApprovalRequest) error {
	f.sent = append(f.sent, req)
	return nil
}

// registerFake registers a fake provider from the test file.
// Acceptance criterion from #2: it resolves through NewNotifier
// with no production change.
func registerFake(t *testing.T, name string) {
	t.Helper()
	err := RegisterNotifier(name, func(deps NotifierDeps) (Notifier, error) {
		if deps.Config["require_me"] == nil && deps.Config["allow_missing"] != true {
			// Only enforce in the validation test, which sets
			// the marker explicitly.
			if deps.Config["enforce"] == true {
				return nil, errors.New("require_me is required")
			}
		}
		return &fakeNotifier{config: deps.Config}, nil
	})
	if err != nil {
		// Already registered by an earlier test in this package.
		if !strings.Contains(err.Error(), "already registered") {
			t.Fatalf("register fake: %v", err)
		}
	}
}

func TestFakeNotifierResolvesThroughRegistry(t *testing.T) {
	registerFake(t, "fake-test")
	n, err := NewNotifier("fake-test", NotifierDeps{Config: map[string]interface{}{"k": "v"}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	fake, ok := n.(*fakeNotifier)
	if !ok {
		t.Fatalf("NewNotifier returned %T, want *fakeNotifier", n)
	}
	if err := fake.Send(context.Background(), ApprovalRequest{RequestID: "r1", Caller: CallerAssertion{AgentID: "a", Reason: "why"}}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(fake.sent) != 1 || fake.sent[0].RequestID != "r1" {
		t.Fatalf("sent = %#v, want one request r1", fake.sent)
	}
}

func TestUnknownNotifierTypeRejected(t *testing.T) {
	_, err := NewNotifier("no-such-provider", NotifierDeps{})
	if err == nil {
		t.Fatal("NewNotifier with unknown type succeeded, want registry error")
	}
	if !strings.Contains(err.Error(), "unknown notifier_type") {
		t.Fatalf("error = %q, want registry error naming the type", err)
	}
}

func TestDefaultNotifierTypeIsNtfy(t *testing.T) {
	if DefaultNotifierType != "ntfy" {
		t.Fatalf("DefaultNotifierType = %q, want ntfy", DefaultNotifierType)
	}
	cfg := &mountConfig{}
	if cfg.effectiveNotifierType() != "ntfy" {
		t.Fatalf("effectiveNotifierType = %q, want ntfy", cfg.effectiveNotifierType())
	}
}

func TestConfigWriteUnknownNotifierTypeRejected(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"notifier_type": "no-such-provider",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("config write with unknown notifier_type = %#v, want error response", resp)
	}
	// Nothing was stored.
	resp = handle(t, b, s, logical.ReadOperation, "config", nil)
	if resp != nil {
		t.Fatalf("config read after rejected write = %#v, want nil", resp)
	}
}

func TestConfigWriteRunsFactoryValidation(t *testing.T) {
	registerFake(t, "fake-test")
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"notifier_type":   "fake-test",
		"notifier_config": map[string]interface{}{"enforce": true},
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("config write failing factory validation = %#v, want error response", resp)
	}
	resp = handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"notifier_type":   "fake-test",
		"notifier_config": map[string]interface{}{"enforce": true, "require_me": "yes"},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("config write passing factory validation = %#v, want success", resp)
	}
}
