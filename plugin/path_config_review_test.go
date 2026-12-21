package plugin

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestNotifierTypeSwitchResetsConfig checks that a provider
// switch drops the old provider settings. Old keys and old
// secrets must not stay in storage. They must not show in a
// config read under the new provider.
func TestNotifierTypeSwitchResetsConfig(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{
		"notifier_type": "ntfy",
		"notifier_config": map[string]interface{}{
			"ntfy_url":   "https://ntfy.example",
			"ntfy_topic": "approvals",
			"ntfy_token": "tk_old_secret",
		},
	})
	resp := writeConfig(t, b, s, map[string]interface{}{
		"notifier_type": "webhook",
		"notifier_config": map[string]interface{}{
			"webhook_url":   "https://hooks.example/approve",
			"webhook_token": "wh_new_secret",
		},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("switch write = %#v, want success", resp)
	}
	cfg, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	for key := range cfg.NotifierConfig {
		if strings.HasPrefix(key, "ntfy_") {
			t.Fatalf("old provider key %q survived the switch: %v", key, cfg.NotifierConfig)
		}
	}
	if cfg.NotifierConfig["webhook_url"] != "https://hooks.example/approve" {
		t.Fatalf("webhook_url = %#v, want stored value", cfg.NotifierConfig["webhook_url"])
	}
	nc := readConfig(t, b, s)["notifier_config"].(map[string]interface{})
	for key, value := range nc {
		if strings.HasPrefix(key, "ntfy_") {
			t.Fatalf("read shows old provider key %q: %v", key, nc)
		}
		if str, ok := value.(string); ok && strings.Contains(str, "secret") {
			t.Fatalf("read leaks a secret in key %q", key)
		}
	}
	if nc["webhook_token_set"] != true {
		t.Fatalf("webhook_token_set = %#v, want true", nc["webhook_token_set"])
	}
}

// TestCommaStringSliceFields checks the comma form from the
// CLI and the array form from JSON. Both forms must store
// the same list.
func TestCommaStringSliceFields(t *testing.T) {
	b, s := testBackend(t)
	writeConfig(t, b, s, map[string]interface{}{"token_policies": "readonly,deploy"})
	if got := readConfig(t, b, s)["token_policies"].([]string); len(got) != 2 || got[0] != "readonly" || got[1] != "deploy" {
		t.Fatalf("token_policies comma form = %v, want [readonly deploy]", got)
	}
	writeConfig(t, b, s, map[string]interface{}{
		"token_policies": []interface{}{"audit", "readonly"},
	})
	if got := readConfig(t, b, s)["token_policies"].([]string); len(got) != 2 || got[0] != "audit" {
		t.Fatalf("token_policies array form = %v, want [audit readonly]", got)
	}

	resp := handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": "agent-readonly,agent-deploy",
		"allowed_scopes":   "deploy,ops",
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("agent comma write = %#v, want success", resp)
	}
	if got := resp.Data["allowed_policies"].([]string); len(got) != 2 || got[1] != "agent-deploy" {
		t.Fatalf("allowed_policies comma form = %v", got)
	}
	if got := resp.Data["allowed_scopes"].([]string); len(got) != 2 || got[0] != "deploy" {
		t.Fatalf("allowed_scopes comma form = %v", got)
	}

	resp = handle(t, b, s, logical.UpdateOperation, "scopes/deploy", map[string]interface{}{
		"title":           "Production deploy",
		"policies":        "deploy-prod,deploy-audit",
		"required_claims": "target,host",
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("scope comma write = %#v, want success", resp)
	}
	if got := resp.Data["policies"].([]string); len(got) != 2 || got[0] != "deploy-prod" {
		t.Fatalf("policies comma form = %v", got)
	}
	if got := resp.Data["required_claims"].([]string); len(got) != 2 || got[1] != "host" {
		t.Fatalf("required_claims comma form = %v", got)
	}
}

// TestCallbackBaseURLValidation checks that a bad callback
// base URL fails at write time. The approver device must be
// able to open the callback URL.
func TestCallbackBaseURLValidation(t *testing.T) {
	invalid := []string{
		"bao.mesh.example",
		"ftp://bao.mesh.example",
		"https://",
		"https://bao.mesh.example/path?debug=1",
		"https://bao.mesh.example/path#fragment",
	}
	for _, value := range invalid {
		b, s := testBackend(t)
		resp := writeConfig(t, b, s, map[string]interface{}{"callback_base_url": value})
		if resp == nil || !resp.IsError() {
			t.Fatalf("callback_base_url %q = %#v, want error response", value, resp)
		}
	}
	b, s := testBackend(t)
	resp := writeConfig(t, b, s, map[string]interface{}{
		"callback_base_url": "https://bao.mesh.example:8200",
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("valid callback_base_url = %#v, want success", resp)
	}
}

// slowStorage delays each read. The delay makes a lost
// update in concurrent config writes easy to see.
type slowStorage struct {
	logical.Storage
}

func (s slowStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	time.Sleep(20 * time.Millisecond)
	return s.Storage.Get(ctx, key)
}

// TestConcurrentConfigWritesKeepBothFields checks that two
// config writes at the same time do not lose a field. Each
// write merges into the stored config.
func TestConcurrentConfigWritesKeepBothFields(t *testing.T) {
	b, s := testBackend(t)
	slow := slowStorage{s}
	var wg sync.WaitGroup
	for _, data := range []map[string]interface{}{
		{"token_ttl": 111},
		{"max_pending": 22},
	} {
		wg.Add(1)
		go func(data map[string]interface{}) {
			defer wg.Done()
			resp, err := b.HandleRequest(context.Background(), &logical.Request{
				Operation: logical.UpdateOperation,
				Path:      "config",
				Data:      data,
				Storage:   slow,
			})
			if err != nil {
				t.Errorf("config write %v: %v", data, err)
			}
			if resp != nil && resp.IsError() {
				t.Errorf("config write %v = %#v, want success", data, resp)
			}
		}(data)
	}
	wg.Wait()
	data := readConfig(t, b, s)
	if data["token_ttl"] != int64(111) || data["max_pending"] != int64(22) {
		t.Fatalf("config after concurrent writes = %v, want both fields kept", data)
	}
}
