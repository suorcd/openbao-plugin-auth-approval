package plugin

import (
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestEnrolledAgentNameCaseConflictRefused covers L7.
// Two names that differ only in letter case must not both enroll.
func TestEnrolledAgentNameCaseConflictRefused(t *testing.T) {
	b, s := testBackend(t)
	resp := handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("enroll bot-1: %#v", resp)
	}
	for _, name := range []string{"BOT-1", "Bot-1"} {
		resp = handle(t, b, s, logical.UpdateOperation, "agents/"+name, map[string]interface{}{
			"allowed_policies": []string{"other"},
			"enrollment_token": "other-enrollment-value",
		})
		if resp == nil || !resp.IsError() {
			t.Fatalf("case variant %q accepted: %#v", name, resp)
		}
		if !strings.Contains(resp.Error().Error(), "letter case") {
			t.Fatalf("case variant %q error = %v", name, resp.Error())
		}
	}
	resp = handle(t, b, s, logical.ReadOperation, "agents/BOT-1", nil)
	if resp != nil && !resp.IsError() && len(resp.Data) > 0 {
		t.Fatalf("case variant stored: %#v", resp)
	}
	// The exact name can still update.
	resp = handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly", "agent-read"},
	})
	if resp == nil || resp.IsError() {
		t.Fatalf("exact-name update refused: %#v", resp)
	}
}
