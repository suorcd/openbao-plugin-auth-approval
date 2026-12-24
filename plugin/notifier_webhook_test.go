package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestWebhookSendPostsRequestJSON(t *testing.T) {
	var gotAuth, gotContentType string
	var got map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "wh_secret") {
			t.Error("webhook body contains the webhook token")
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("decode webhook body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	n, err := NewNotifier("webhook", NotifierDeps{Config: map[string]interface{}{
		"webhook_url":   server.URL + "/bridge",
		"webhook_token": "wh_secret",
	}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	if err := n.Send(context.Background(), testApprovalRequest()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotAuth != "Bearer wh_secret" {
		t.Errorf("Authorization = %q, want bearer token", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if got["request_id"] != "req-1" {
		t.Errorf("request_id = %v", got["request_id"])
	}
	if got["callback_url"] != "https://bao.example/v1/auth/approval/callback" {
		t.Errorf("callback_url = %v", got["callback_url"])
	}
	prompt, _ := got["prompt"].(string)
	for _, want := range []string{
		"Policies on approval: git-read",
		"Unverified caller text.",
		"Agent (self-reported): agent-1",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt does not contain %q:\n%s", want, prompt)
		}
	}
	verified, _ := got["verified"].(map[string]interface{})
	if verified["mount_point"] != "auth/approval/" ||
		verified["remote_addr"] != "100.64.1.2" {
		t.Errorf("verified = %#v", verified)
	}
	caller, _ := got["caller"].(map[string]interface{})
	if caller["agent_id"] != "agent-1" || caller["reason"] != "deploy the fix" {
		t.Errorf("caller = %#v", caller)
	}
	approve, _ := got["approve_body"].(map[string]interface{})
	deny, _ := got["deny_body"].(map[string]interface{})
	if approve["action"] != "approve" || approve["action_token"] != "tok-a" {
		t.Errorf("approve_body = %#v", approve)
	}
	if deny["action"] != "deny" || deny["action_token"] != "tok-d" {
		t.Errorf("deny_body = %#v", deny)
	}
}

func TestWebhookMissingURLRejectedAtWrite(t *testing.T) {
	b, s := testBackend(t)
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config",
		Storage:   s,
		Data: map[string]interface{}{
			"notifier_type":   "webhook",
			"notifier_config": map[string]interface{}{},
		},
	})
	if err != nil {
		t.Fatalf("config write: %v", err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("missing webhook_url was accepted: %#v", resp)
	}
	if !strings.Contains(resp.Error().Error(), "webhook_url is required") {
		t.Errorf("error = %v", resp.Error())
	}
}

func TestWebhookConfigValidation(t *testing.T) {
	cases := []map[string]interface{}{
		{},
		{"webhook_url": ""},
		{"webhook_url": "not a url"},
		{"webhook_url": "ftp://example.com/hook"},
		{"webhook_url": "https://"},
	}
	for _, cfg := range cases {
		if _, err := NewNotifier("webhook", NotifierDeps{Config: cfg}); err == nil {
			t.Errorf("config %#v was accepted", cfg)
		}
	}
}

func TestWebhookServerErrorSurfaces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("bridge down"))
	}))
	defer server.Close()
	n, err := NewNotifier("webhook", NotifierDeps{Config: map[string]interface{}{
		"webhook_url": server.URL,
	}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	err = n.Send(context.Background(), testApprovalRequest())
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("Send error = %v, want status 500", err)
	}
}

// TestWebhookDoesNotFollowRedirect covers M14.
// A redirect must not receive the capability token body.
func TestWebhookDoesNotFollowRedirect(t *testing.T) {
	var secondCalled bool
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	client, err := buildHTTPClient(&mountConfig{})
	if err != nil {
		t.Fatalf("buildHTTPClient: %v", err)
	}
	n := &webhookNotifier{endpoint: first.URL, client: client}
	err = n.Send(context.Background(), testApprovalRequest())
	if err == nil {
		t.Fatal("Send accepted a 307 redirect")
	}
	if secondCalled {
		t.Fatal("redirect target received the request")
	}
}
