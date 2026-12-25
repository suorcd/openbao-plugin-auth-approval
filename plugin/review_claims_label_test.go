package plugin

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestReviewPageLabelsClaimsUnverified covers L11.
func TestReviewPageLabelsClaimsUnverified(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-review-claims")
	configureFake(t, b, s, "fake-review-claims", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "x",
		"claims": map[string]interface{}{"target": "web01"},
	})
	req := waitCalled(t, fake)
	parsed, err := url.Parse(req.ReviewURL)
	if err != nil {
		t.Fatalf("parse review URL: %v", err)
	}
	resp := reviewGET(t, b, s, req.RequestID, parsed.Query().Get("view_token"))
	body := string(resp.Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, "Structured claims (unverified)") {
		t.Fatalf("claims card lacks unverified label:\n%s", body)
	}
	if !strings.Contains(body, "The caller supplied these values.") {
		t.Fatalf("claims card lacks caller text note:\n%s", body)
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "deny",
		"action_token": req.DenyBody["action_token"],
	})
	select {
	case <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}
