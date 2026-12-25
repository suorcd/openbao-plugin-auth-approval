package plugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	hclog "github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/helper/logging"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func testBackendWithLog(t *testing.T) (*backend, logical.Storage, *bytes.Buffer) {
	t.Helper()
	logBuf := &bytes.Buffer{}
	b := newBackend()
	storage := &logical.InmemStorage{}
	conf := &logical.BackendConfig{
		StorageView: storage,
		Logger:      logging.NewVaultLoggerWithWriter(logBuf, hclog.Trace),
	}
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}
	return b, storage, logBuf
}

// TestLoginHidesNotifierErrorDetail covers M11.
// The caller gets a general error. The detail goes to
// the plugin log only.
func TestLoginHidesNotifierErrorDetail(t *testing.T) {
	b, s, logBuf := testBackendWithLog(t)
	fake := registerRecording(t, "fake-notifier-error")
	configureFake(t, b, s, "fake-notifier-error", 30)
	const detail = "https://notifier.internal/secret-topic upstream-body-token-value"
	fake.err = errors.New("publish failed: " + detail)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("login = %#v, want error response", resp)
	}
	errText := resp.Error().Error()
	for _, leaked := range []string{"notifier.internal", "upstream-body-token-value", "publish failed"} {
		if strings.Contains(errText, leaked) {
			t.Fatalf("caller error leaked %q: %s", leaked, errText)
		}
	}
	if !strings.Contains(logBuf.String(), detail) {
		t.Fatalf("plugin log lacks notifier detail:\n%s", logBuf.String())
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d after notifier error", b.pending.len())
	}
}

// TestWebhookURLHiddenInConfigRead covers M11.
// webhook_url is a secret key in config reads.
func TestWebhookURLHiddenInConfigRead(t *testing.T) {
	b, s := testBackend(t)
	const url = "https://hooks.example/approve"
	resp := handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"notifier_type": "webhook",
		"notifier_config": map[string]interface{}{
			"webhook_url":   url,
			"webhook_token": "wh_secret",
		},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("config write: %#v", resp)
	}
	data := handle(t, b, s, logical.ReadOperation, "config", nil).Data
	nc, ok := data["notifier_config"].(map[string]interface{})
	if !ok {
		t.Fatalf("notifier_config = %#v", data["notifier_config"])
	}
	if _, present := nc["webhook_url"]; present {
		t.Fatalf("config read returned webhook_url: %#v", nc)
	}
	if nc["webhook_url_set"] != true {
		t.Fatalf("webhook_url_set = %#v, want true", nc["webhook_url_set"])
	}
	if strings.Contains(fmt.Sprint(nc), url) {
		t.Fatalf("config read leaked webhook_url value: %#v", nc)
	}
	cfg, err := b.loadConfig(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NotifierConfig["webhook_url"] != url {
		t.Fatalf("stored webhook_url = %#v, want %q", cfg.NotifierConfig["webhook_url"], url)
	}
}
