package plugin

import (
	"strings"
	"testing"
	"time"
)

func TestNotifierURLsRejectQueryAndFragment(t *testing.T) {
	for _, u := range []string{
		"https://ntfy.example?foo=bar", "https://ntfy.example#frag",
	} {
		if _, err := newNtfyNotifier(NotifierDeps{Config: map[string]interface{}{
			"ntfy_url": u, "ntfy_topic": "alerts"}}); err == nil {
			t.Fatalf("ntfy_url %q accepted", u)
		}
		if _, err := newWebhookNotifier(NotifierDeps{Config: map[string]interface{}{
			"webhook_url": u}}); err == nil {
			t.Fatalf("webhook_url %q accepted", u)
		}
	}
}

func TestCaseVariantEnrolledNameNeedsToken(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-spoof-case")
	configureFake(t, b, s, "fake-spoof-case", 30)
	enrollBot(t, b, s)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "Bot-1", "reason": "x", "async": true,
	})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() ||
			!strings.Contains(got.resp.Error().Error(),
				"agent_id is enrolled: agent_token is required") {
			t.Fatalf("case-variant spoof = %#v, want enrolled-name error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times, want 0", fake.count())
	}
}
