package main

import "testing"

// TestDuplicateCredentialsRejected covers the pass 1 finding.
// Each agent needs a unique credential, so authenticate always
// selects one agent.
func TestDuplicateCredentialsRejected(t *testing.T) {
	cfg := &config{
		BaoAddr: "https://bao.mesh.example:8200",
		Agents: []agentConfig{
			{Name: "bot-a", CredentialSHA256: hashHex("same"), EnrollmentTokenFile: "/tmp/a.token"},
			{Name: "bot-b", CredentialSHA256: hashHex("same"), EnrollmentTokenFile: "/tmp/b.token"},
		},
	}
	if _, err := newServer(cfg, nil); err == nil {
		t.Fatal("two agents with the same credential hash accepted")
	}
}
