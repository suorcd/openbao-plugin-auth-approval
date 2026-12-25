package plugin

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestLoginRefusesOversizePrompt covers L2.
// The total prompt size must stay within the notifier limit.
func TestLoginRefusesOversizePrompt(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-prompt-limit")
	configureFake(t, b, s, "fake-prompt-limit", 30)
	claims := map[string]interface{}{}
	for i := 0; i < maxClaims; i++ {
		claims[fmt.Sprintf("claim_%d", i)] = strings.Repeat("A", maxClaimValue)
	}
	resp := handle(t, b, s, logical.UpdateOperation, "login", map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "async": true,
		"claims": claims,
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("login with oversize prompt = %#v, want error response", resp)
	}
	if !strings.Contains(resp.Error().Error(), "prompt is too large") {
		t.Fatalf("login error = %v, want prompt size refusal", resp.Error())
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times for oversize prompt", fake.count())
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending = %d after oversize prompt", b.pending.len())
	}
}
