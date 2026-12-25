package plugin

import (
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestNotifierURLsRequireHTTPS covers L8.
// Plain HTTP is allowed only on a loopback IP.
func TestNotifierURLsRequireHTTPS(t *testing.T) {
	for _, u := range []string{
		"http://ntfy.example",
		"http://10.0.0.5:8080",
		"https://ntfy.example",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		_, err := newNtfyNotifier(NotifierDeps{Config: map[string]interface{}{
			"ntfy_url": u, "ntfy_topic": "alerts",
		}})
		want := u == "http://ntfy.example" || u == "http://10.0.0.5:8080"
		if want && err == nil {
			t.Fatalf("ntfy_url %q accepted plain HTTP off loopback", u)
		}
		if !want && err != nil {
			t.Fatalf("ntfy_url %q refused: %v", u, err)
		}
	}
	for _, u := range []string{
		"http://hooks.example/approve",
		"http://10.0.0.5:8080/hook",
		"https://hooks.example/approve",
		"http://127.0.0.1:8080/hook",
		"http://[::1]:8080/hook",
	} {
		_, err := newWebhookNotifier(NotifierDeps{Config: map[string]interface{}{
			"webhook_url": u,
		}})
		want := u == "http://hooks.example/approve" || u == "http://10.0.0.5:8080/hook"
		if want && err == nil {
			t.Fatalf("webhook_url %q accepted plain HTTP off loopback", u)
		}
		if !want && err != nil {
			t.Fatalf("webhook_url %q refused: %v", u, err)
		}
	}
}

// TestCallbackAndConfigURLsRequireHTTPS covers L8.
func TestCallbackAndConfigURLsRequireHTTPS(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"callback_base_url": "http://bao.mesh.example:8200",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("callback_base_url accepted plain HTTP off loopback: %#v", resp)
	}
	resp = handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"notifier_type": "ntfy",
		"notifier_config": map[string]interface{}{
			"ntfy_url": "http://ntfy.example", "ntfy_topic": "alerts",
		},
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("ntfy_url accepted plain HTTP off loopback: %#v", resp)
	}
	resp = handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"callback_base_url": "http://127.0.0.1:8200",
		"notifier_type":     "ntfy",
		"notifier_config": map[string]interface{}{
			"ntfy_url": "http://127.0.0.1:8080", "ntfy_topic": "alerts",
		},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("loopback HTTP config refused: %#v", resp)
	}
}
