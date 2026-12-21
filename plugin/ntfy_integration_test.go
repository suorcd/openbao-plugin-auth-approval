package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNtfyIntegration runs against a real ntfy server.
// Set NTFY_TEST_URL, NTFY_TEST_TOKEN, and NTFY_TEST_TOPIC.
// The Nix check phase sets all three values.
// The test skips when the values are not set.
func TestNtfyIntegration(t *testing.T) {
	serverURL := os.Getenv("NTFY_TEST_URL")
	token := os.Getenv("NTFY_TEST_TOKEN")
	topic := os.Getenv("NTFY_TEST_TOPIC")
	if serverURL == "" || token == "" || topic == "" {
		t.Skip("NTFY_TEST_URL, NTFY_TEST_TOKEN, or NTFY_TEST_TOPIC is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req := ApprovalRequest{
		RequestID:   "integration-request",
		CallbackURL: "http://127.0.0.1:8200/v1/auth/approval/callback",
		Verified: VerifiedScope{
			MountPoint:      "auth/approval/",
			GrantedPolicies: []string{"readonly"},
			TokenTTL:        5 * time.Minute,
			RemoteAddr:      "10.0.0.9",
		},
		Caller: CallerAssertion{
			AgentID: "integration-agent",
			Reason:  "integration test",
		},
		ApproveBody: map[string]interface{}{
			"request_id": "integration-request", "action": "approve",
			"action_token": "test-action-token",
		},
		DenyBody: map[string]interface{}{
			"request_id": "integration-request", "action": "deny",
			"action_token": "test-action-token",
		},
	}

	// A wrong token must fail. The topic is protected.
	wrong, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": serverURL, "ntfy_topic": topic,
		"ntfy_token": "tk_wrongtokenwrongtokenwrongto",
	}})
	if err != nil {
		t.Fatalf("build wrong-token notifier: %v", err)
	}
	if err := wrong.Send(ctx, req); err == nil {
		t.Fatal("wrong token publish succeeded, want error")
	}

	// No token must fail too.
	anon, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": serverURL, "ntfy_topic": topic,
	}})
	if err != nil {
		t.Fatalf("build anonymous notifier: %v", err)
	}
	if err := anon.Send(ctx, req); err == nil {
		t.Fatal("anonymous publish succeeded, want error")
	}

	// The right token publishes.
	good, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": serverURL, "ntfy_topic": topic,
		"ntfy_token": token,
	}})
	if err != nil {
		t.Fatalf("build notifier: %v", err)
	}
	if err := good.Send(ctx, req); err != nil {
		t.Fatalf("publish with token: %v", err)
	}

	// Poll the topic cache with the token. Find the message.
	pollURL := strings.TrimRight(serverURL, "/") + "/" + topic +
		"/json?poll=1&since=all"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("poll topic: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll status = %s, body = %s", resp.Status, body)
	}
	found := false
	for _, line := range strings.Split(string(body), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var msg struct {
			Event   string `json:"event"`
			Topic   string `json:"topic"`
			Message string `json:"message"`
			Actions []struct {
				Label string `json:"label"`
				Body  string `json:"body"`
			} `json:"actions"`
		}
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			continue
		}
		if msg.Event != "message" || msg.Topic != topic {
			continue
		}
		if !strings.Contains(msg.Message, "integration-agent") ||
			!strings.Contains(msg.Message, "readonly") {
			continue
		}
		labels := map[string]bool{}
		for _, action := range msg.Actions {
			labels[action.Label] = true
			if !strings.Contains(action.Body, "test-action-token") {
				t.Fatalf("action body lacks token: %s", action.Body)
			}
		}
		if !labels["Approve"] || !labels["Deny"] {
			t.Fatalf("actions = %v, want Approve and Deny", labels)
		}
		found = true
	}
	if !found {
		t.Fatalf("message not found in poll output: %s", body)
	}
}
