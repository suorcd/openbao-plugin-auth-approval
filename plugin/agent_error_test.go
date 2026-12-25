package plugin

import (
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestAgentLoginErrorsAreGeneral covers L10.
// Enrolled and unknown agent failures use one error text.
func TestAgentLoginErrorsAreGeneral(t *testing.T) {
	b, s := testBackend(t)
	registerRecording(t, "fake-agent-error-text")
	configureFake(t, b, s, "fake-agent-error-text", 30)
	enrollBot(t, b, s)
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "bot-1", "reason": "x",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("enrolled name without token = %#v, want error", resp)
	}
	enrolledErr := resp.Error().Error()
	resp = handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "unknown-1", "reason": "x",
		"agent_token": "wrong-enrollment-value",
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("unknown name with bad token = %#v, want error", resp)
	}
	unknownErr := resp.Error().Error()
	if enrolledErr != unknownErr {
		t.Fatalf("error texts differ: enrolled=%q unknown=%q",
			enrolledErr, unknownErr)
	}
	if enrolledErr != "agent authentication failed" {
		t.Fatalf("error = %q, want general text", enrolledErr)
	}
	if strings.Contains(strings.ToLower(enrolledErr), "enrolled") {
		t.Fatalf("error reveals enrollment: %q", enrolledErr)
	}
}
