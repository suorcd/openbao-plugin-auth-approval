package plugin

import "testing"

// TestConfigRejectsBadPolicyName covers the pass 2 finding.
// Mount token_policies entries go through the same name
// validation as scope and agent policy lists.
func TestConfigRejectsBadPolicyName(t *testing.T) {
	b, s := testBackend(t)
	resp := writeConfig(t, b, s, map[string]interface{}{
		"token_policies": []string{"bad name!"},
	})
	if resp == nil || !resp.IsError() {
		t.Fatalf("bad policy name accepted: %#v", resp)
	}
	resp = writeConfig(t, b, s, map[string]interface{}{
		"token_policies": []string{"readonly"},
	})
	if resp != nil && resp.IsError() {
		t.Fatalf("valid policy name refused: %#v", resp)
	}
}
