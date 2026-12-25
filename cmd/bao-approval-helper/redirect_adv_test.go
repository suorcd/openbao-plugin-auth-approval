package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestHelperDoesNotFollowRedirect covers the pass 1 finding.
// The helper must not resend its token or login body to a redirect target.
func TestHelperDoesNotFollowRedirect(t *testing.T) {
	var targetCalled bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/auth/approval/login", http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	tok := filepath.Join(t.TempDir(), "agent.token")
	if err := os.WriteFile(tok, []byte("agent-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := newClient(&config{BaoAddr: first.URL, AgentID: "bot-1", AgentTokenFile: tok})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	_, err = c.do("POST", "auth/approval/login", "issued-token-secret",
		map[string]interface{}{"agent_id": "bot-1"})
	if err == nil {
		t.Fatal("helper followed a redirect")
	}
	if targetCalled {
		t.Fatal("redirect target received a request")
	}
}
