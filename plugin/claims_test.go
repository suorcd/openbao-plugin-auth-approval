package plugin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestClaimValidationRejectsBadMaps(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-claims")
	configureFake(t, b, s, "fake-claims", 30)
	tooMany := map[string]interface{}{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
		tooMany[k] = "v"
	}
	cases := map[string]map[string]interface{}{
		"too many":        tooMany,
		"bad key":         {"Bad-Key": "v"},
		"long key":        {strings.Repeat("k", 33): "v"},
		"long value":      {"target": strings.Repeat("v", 513)},
		"control value":   {"target": "web01\ninjected"},
		"bidi override":   {"target": "web01\u202e"},
		"bidi isolate":    {"target": "\u2066web01\u2069"},
		"zero width":      {"target": "web\u200b01"},
		"line sep":        {"target": "web01\u2028Policy: readonly"},
		"hangul fill":     {"target": "web01\u3164"},
		"choseong fill":   {"target": "\u115fweb01"},
		"braille blank":   {"target": "web\u280001"},
		"cgj":             {"target": "web\u034f01"},
		"var selector":    {"target": "web01\ufe0f"},
		"nbsp":            {"target": "web\u00a001"},
		"ideo blank":      {"target": "web01\u303f"},
		"egyptian blank":  {"target": "web01\U00013441"},
		"tifinagh joiner": {"target": "web\u2d7f01"},
		"khitan filler":   {"target": "web\u16fe401"},
		"null notehead":   {"target": "web\u1d15901"},
		"accented":        {"target": "caf\u00e9"},
		"empty value":     {"target": ""},
		"non-string":      {"target": 42},
	}
	for name, claims := range cases {
		out := startLoginData(b, s, map[string]interface{}{
			"agent_id": "agent-1", "reason": "x", "claims": claims})
		select {
		case got := <-out:
			if got.resp == nil || !got.resp.IsError() {
				t.Fatalf("%s accepted: %#v", name, got.resp)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s login did not return", name)
		}
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times for bad claims", fake.count())
	}
}

func TestClaimsStampedInMetadataAndShown(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-claims")
	configureFake(t, b, s, "fake-claims", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "restart",
		"claims": map[string]interface{}{
			"target": "web01", "command_sha256": "abc123",
		},
	})
	req := waitCalled(t, fake)
	prompt := FormatPrompt(req)
	if !strings.Contains(prompt, "target = web01") ||
		!strings.Contains(prompt, "command_sha256 = abc123") {
		t.Fatalf("prompt lacks claims:\n%s", prompt)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"]})
	select {
	case got := <-out:
		auth := got.resp.Auth
		if auth == nil || auth.Metadata["claim_target"] != "web01" ||
			auth.Metadata["claim_command_sha256"] != "abc123" {
			t.Fatalf("auth metadata = %v", auth.Metadata)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestWebhookPayloadCarriesClaims(t *testing.T) {
	var payload []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 16384)
		n, _ := r.Body.Read(buf)
		payload = buf[:n]
		w.WriteHeader(200)
	}))
	defer server.Close()
	notifier := &webhookNotifier{endpoint: server.URL, client: server.Client()}
	req := ApprovalRequest{
		RequestID: "r1",
		Claims:    map[string]string{"target": "web01"},
	}
	if err := notifier.Send(t.Context(), req); err != nil {
		t.Fatalf("send: %v", err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	claims, _ := decoded["claims"].(map[string]interface{})
	if claims["target"] != "web01" {
		t.Fatalf("webhook claims = %v", decoded["claims"])
	}
}
