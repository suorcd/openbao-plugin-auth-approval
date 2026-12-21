package plugin

import (
	"context"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestConfigWriteRejectsValuesAboveBounds checks the upper
// bounds on numeric config. The bounds stop a typing error
// from making a mount wait or issue tokens for too long.
func TestConfigWriteRejectsValuesAboveBounds(t *testing.T) {
	cases := []struct {
		name string
		data map[string]interface{}
	}{
		{"max_pending", map[string]interface{}{"max_pending": 10001}},
		{"timeout_seconds", map[string]interface{}{"timeout_seconds": 3601}},
		{"token_ttl", map[string]interface{}{"token_ttl": 86401}},
		{"max_pending negative", map[string]interface{}{"max_pending": -1}},
		{"timeout_seconds negative", map[string]interface{}{"timeout_seconds": -1}},
		{"token_ttl negative", map[string]interface{}{"token_ttl": -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, s := testBackend(t)
			resp := writeConfig(t, b, s, tc.data)
			if resp == nil || !resp.IsError() {
				t.Fatalf("config write %v = %#v, want error response", tc.data, resp)
			}
			// A rejected write stores nothing.
			if got := handle(t, b, s, logical.ReadOperation, "config", nil); got != nil {
				t.Fatalf("config read after rejected write = %#v, want nil", got)
			}
		})
	}
}

// TestConfigWriteAcceptsValuesAtBounds checks that each bound
// value itself is still valid config.
func TestConfigWriteAcceptsValuesAtBounds(t *testing.T) {
	b, s := testBackend(t)
	resp := writeConfig(t, b, s, map[string]interface{}{
		"max_pending":     10000,
		"timeout_seconds": 3600,
		"token_ttl":       86400,
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("config write at bounds = %#v, want success", resp)
	}
	data := readConfig(t, b, s)
	if data["max_pending"] != int64(10000) ||
		data["timeout_seconds"] != int64(3600) ||
		data["token_ttl"] != int64(86400) {
		t.Fatalf("config read = %v, want bound values stored", data)
	}
}

// TestStoreConfigClearsCachedHTTPClient checks that storing
// config drops the cached outbound client. Each config write
// path then rebuilds the client from the new config. No caller
// can forget the clear step.
func TestStoreConfigClearsCachedHTTPClient(t *testing.T) {
	b, s := testBackend(t)
	cfg := &mountConfig{}
	if _, err := b.httpClientFor(cfg); err != nil {
		t.Fatalf("httpClientFor: %v", err)
	}
	if b.httpClient == nil {
		t.Fatal("cached client = nil before store, want seeded cache")
	}
	if err := b.storeConfig(context.Background(), s, cfg); err != nil {
		t.Fatalf("storeConfig: %v", err)
	}
	if b.httpClient != nil {
		t.Fatal("cached client survived storeConfig, want cleared")
	}
}
