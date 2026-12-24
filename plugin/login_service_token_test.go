package plugin

import (
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestLoginIssuesServiceTokens covers M6.
// A batch token ignores the use limit. The mount must
// issue service tokens.
func TestLoginIssuesServiceTokens(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-service-token")
	configureFake(t, b, s, "fake-service-token", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "x",
	})
	req := waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id":   req.RequestID,
		"action":       "approve",
		"action_token": req.ApproveBody["action_token"],
	})
	select {
	case got := <-out:
		if got.resp == nil || got.resp.Auth == nil {
			t.Fatalf("login response = %#v", got.resp)
		}
		if got.resp.Auth.TokenType != logical.TokenTypeService {
			t.Fatalf("TokenType = %v, want TokenTypeService", got.resp.Auth.TokenType)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}
