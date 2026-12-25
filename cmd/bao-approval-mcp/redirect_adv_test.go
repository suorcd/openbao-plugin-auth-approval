package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestProxyDoesNotFollowRedirect covers the pass 1 finding.
// The OpenBao client must not send X-Vault-Token to a redirect target.
func TestProxyDoesNotFollowRedirect(t *testing.T) {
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
	cfg := proxyCfg("127.0.0.1:8471")
	cfg.BaoAddr = first.URL
	srv, err := newServer(cfg, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, first.URL+"/v1/auth/approval/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", "issued-token-secret")
	resp, err := srv.http.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if targetCalled {
		t.Fatal("proxy client followed a redirect")
	}
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307", resp.StatusCode)
	}
}
