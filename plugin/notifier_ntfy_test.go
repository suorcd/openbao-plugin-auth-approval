package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func testApprovalRequest() ApprovalRequest {
	req, err := buildApprovalRequest(
		&mountConfig{TokenPolicies: []string{"git-read"}, TokenTTLSeconds: 300},
		&logical.Request{
			MountPoint: "auth/approval/",
			Connection: &logical.Connection{RemoteAddr: "100.64.1.2:1234"},
		},
		"req-1", "agent-1", "deploy the fix",
		"https://bao.example/v1/auth/approval/callback",
		map[string]interface{}{"request_id": "req-1", "action": "approve", "action_token": "tok-a"},
		map[string]interface{}{"request_id": "req-1", "action": "deny", "action_token": "tok-d"},
	)
	if err != nil {
		panic(err)
	}
	return req
}

func TestNtfySendPublishesActionsWithAuth(t *testing.T) {
	var gotAuth, gotContentType string
	var got ntfyMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("decode publish body: %v", err)
		}
		if strings.Contains(string(body), "tk_secret") {
			t.Error("publish body contains the ntfy token")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	n, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url":   server.URL,
		"ntfy_topic": "approvals",
		"ntfy_token": "tk_secret",
	}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	if err := n.Send(context.Background(), testApprovalRequest()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotAuth != "Bearer tk_secret" {
		t.Errorf("Authorization = %q, want bearer token", gotAuth)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q", gotContentType)
	}
	if got.Topic != "approvals" || got.Priority != 4 {
		t.Errorf("topic/priority = %q/%d", got.Topic, got.Priority)
	}
	for _, want := range []string{
		"Policies on approval: git-read",
		"Source address: 100.64.1.2",
		"Unverified caller text.",
		"Agent (self-reported): agent-1",
		"Reason (self-reported): deploy the fix",
		"Request: req-1",
	} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message does not contain %q:\n%s", want, got.Message)
		}
	}
	if len(got.Actions) != 2 {
		t.Fatalf("actions = %d, want 2", len(got.Actions))
	}
	approve, deny := got.Actions[0], got.Actions[1]
	if approve.Label != "Approve" || deny.Label != "Deny" {
		t.Errorf("labels = %q/%q", approve.Label, deny.Label)
	}
	for _, action := range got.Actions {
		if action.Action != "http" || action.Method != "POST" ||
			action.URL != "https://bao.example/v1/auth/approval/callback" {
			t.Errorf("bad action: %#v", action)
		}
	}
	if !strings.Contains(approve.Body, `"action":"approve"`) ||
		!strings.Contains(approve.Body, "tok-a") {
		t.Errorf("approve body = %s", approve.Body)
	}
	if !strings.Contains(deny.Body, `"action":"deny"`) ||
		!strings.Contains(deny.Body, "tok-d") {
		t.Errorf("deny body = %s", deny.Body)
	}
}

func TestNtfyBasicAuth(t *testing.T) {
	var user, pass string
	var ok bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok = r.BasicAuth()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	n, err := NewNotifier("", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": server.URL, "ntfy_topic": "t",
		"ntfy_username": "archie", "ntfy_password": "pw",
	}})
	if err != nil {
		t.Fatalf("NewNotifier default: %v", err)
	}
	if err := n.Send(context.Background(), testApprovalRequest()); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if !ok || user != "archie" || pass != "pw" {
		t.Errorf("basic auth = %q/%q ok=%v", user, pass, ok)
	}
}

func TestNtfyConfigValidation(t *testing.T) {
	bad := []map[string]interface{}{
		{},
		{"ntfy_topic": "approvals"},
		{"ntfy_url": "https://ntfy.example"},
		{"ntfy_url": "not a url", "ntfy_topic": "approvals"},
		{"ntfy_url": "ftp://ntfy.example", "ntfy_topic": "approvals"},
		{"ntfy_url": "https://ntfy.example", "ntfy_topic": "bad topic!"},
		{"ntfy_url": "https://ntfy.example", "ntfy_topic": "approvals", "ntfy_priority": 9},
	}
	for i, cfg := range bad {
		if _, err := NewNotifier("ntfy", NotifierDeps{Config: cfg}); err == nil {
			t.Errorf("case %d: NewNotifier succeeded, want error", i)
		}
	}
}

func TestNtfyMissingConfigRejectedAtWrite(t *testing.T) {
	b, s := testBackend(t)
	resp := writeConfig(t, b, s, map[string]interface{}{
		"notifier_config": map[string]interface{}{"ntfy_url": "https://ntfy.example"},
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("config write without topic = %#v, want error response", resp)
	}
	if !strings.Contains(resp.Error().Error(), "ntfy_topic") {
		t.Fatalf("error = %v, want ntfy_topic named", resp.Error())
	}
	// A policy-only write does not touch notifier settings.
	resp = writeConfig(t, b, s, map[string]interface{}{
		"token_policies": []string{"readonly"},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("policy-only write = %#v, want success", resp)
	}
}

func TestNtfyServerErrorSurfaces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()
	n, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": server.URL, "ntfy_topic": "approvals",
	}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = n.Send(ctx, testApprovalRequest())
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("Send error = %v, want status 500 named", err)
	}
}

func TestNtfyTokenTopicAcceptance(t *testing.T) {
	// The #14 live acceptance item, against a token-protected
	// test endpoint: no token or a wrong token is refused,
	// the configured token publishes.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tk_right" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	for _, token := range []string{"", "tk_wrong"} {
		n, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
			"ntfy_url": server.URL, "ntfy_topic": "approvals", "ntfy_token": token,
		}})
		if err != nil {
			t.Fatalf("NewNotifier: %v", err)
		}
		if err := n.Send(context.Background(), testApprovalRequest()); err == nil {
			t.Errorf("token %q published, want refusal", token)
		}
	}
	n, err := NewNotifier("ntfy", NotifierDeps{Config: map[string]interface{}{
		"ntfy_url": server.URL, "ntfy_topic": "approvals", "ntfy_token": "tk_right",
	}})
	if err != nil {
		t.Fatalf("NewNotifier: %v", err)
	}
	if err := n.Send(context.Background(), testApprovalRequest()); err != nil {
		t.Fatalf("Send with right token: %v", err)
	}
}
