package plugin

import (
	"context"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func testBackend(t *testing.T) (*backend, logical.Storage) {
	t.Helper()
	b := newBackend()
	storage := &logical.InmemStorage{}
	conf := &logical.BackendConfig{StorageView: storage}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage
}

func handle(t *testing.T, b *backend, s logical.Storage, op logical.Operation, path string, data map[string]interface{}) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: op,
		Path:      path,
		Data:      data,
		Storage:   s,
	})
	if err != nil {
		t.Fatalf("%s %s: %v", op, path, err)
	}
	return resp
}

// TestConfigPathIsRootProtected covers M1.
// A config write sets token policies and a notifier URL.
// It must need the same capability as agent administration.
func TestConfigPathIsRootProtected(t *testing.T) {
	b := newBackend()
	want := map[string]bool{
		"agents*": false, "scopes*": false, "pending*": false, "config": false,
	}
	for _, p := range b.PathsSpecial.Root {
		if _, ok := want[p]; ok {
			want[p] = true
		}
	}
	for p, seen := range want {
		if !seen {
			t.Fatalf("PathsSpecial.Root = %v, want it to include %q", b.PathsSpecial.Root, p)
		}
	}
}

func TestBackendShape(t *testing.T) {
	b := newBackend()
	if b.BackendType != logical.TypeCredential {
		t.Fatalf("BackendType = %v, want TypeCredential", b.BackendType)
	}
	if got := b.PathsSpecial.Unauthenticated; len(got) != 4 || got[0] != "login" || got[1] != "callback" || got[2] != "review/*" || got[3] != "poll" {
		t.Fatalf("Unauthenticated = %v, want [login callback review/* poll] only", got)
	}
	found := false
	for _, p := range b.PathsSpecial.SealWrapStorage {
		if p == configStoragePath {
			found = true
		}
	}
	if !found {
		t.Fatalf("SealWrapStorage = %v, want it to cover %q", b.PathsSpecial.SealWrapStorage, configStoragePath)
	}
	if b.RunningVersion == "" || b.RunningVersion[0] != 'v' {
		t.Fatalf("RunningVersion = %q, want v-prefixed semver", b.RunningVersion)
	}
}

func TestConfigReadNilBeforeWrite(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.ReadOperation, "config", nil)
	if resp != nil {
		t.Fatalf("config read before write = %#v, want nil", resp)
	}
}

func TestLoginUnconfiguredReturnsErrorNotPanic(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "test-agent",
		"reason":   "testing",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("login on unconfigured mount = %#v, want error response", resp)
	}
}

func TestConfigWriteThenRead(t *testing.T) {
	b, s := testBackend(t)
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"token_policies": []string{"readonly"},
		"token_ttl":      600,
	})
	resp := handle(t, b, s, logical.ReadOperation, "config", nil)
	if resp == nil {
		t.Fatal("config read after write = nil")
	}
	if got := resp.Data["token_ttl"]; got != int64(600) {
		t.Fatalf("token_ttl = %#v, want 600", got)
	}
	policies, ok := resp.Data["token_policies"].([]string)
	if !ok || len(policies) != 1 || policies[0] != "readonly" {
		t.Fatalf("token_policies = %#v, want [readonly]", resp.Data["token_policies"])
	}
}
