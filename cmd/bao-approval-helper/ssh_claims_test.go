package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSSHLoginCarriesRemoteCommandClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		rest []string
		want string
	}{
		{"command", []string{"uptime", "-p"}, "uptime -p"},
		{"interactive", nil, "interactive shell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var login map[string]interface{}
			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/auth/approval/login":
						var body map[string]interface{}
						_ = json.NewDecoder(r.Body).Decode(&body)
						mu.Lock()
						login = body
						mu.Unlock()
						_ = json.NewEncoder(w).Encode(map[string]interface{}{
							"auth": map[string]interface{}{"client_token": "tok"},
						})
					case "/v1/ssh/sign/agent":
						_ = json.NewEncoder(w).Encode(map[string]interface{}{
							"data": map[string]interface{}{"signed_key": "cert"},
						})
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
			defer server.Close()
			tokFile := filepath.Join(t.TempDir(), "agent.token")
			if err := os.WriteFile(tokFile, []byte("enroll-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &config{
				BaoAddr: server.URL, Mount: "auth/approval",
				AgentID: "bot-1", AgentTokenFile: tokFile,
				SSHScope: "ssh", SSHRole: "agent",
			}
			c, err := newClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			binDir := t.TempDir()
			sshPath := filepath.Join(binDir, "ssh")
			if err := os.WriteFile(sshPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", binDir)
			if err := runSSH(cfg, c, "agent", "web01", tc.rest); err != nil {
				t.Fatalf("runSSH: %v", err)
			}
			mu.Lock()
			body := login
			mu.Unlock()
			claims, _ := body["claims"].(map[string]interface{})
			if claims["command"] != tc.want {
				t.Fatalf("command claim = %v, want %q", claims["command"], tc.want)
			}
			if claims["target_enforced"] != "false" {
				t.Fatalf("target_enforced claim = %v, want false", claims["target_enforced"])
			}
			if claims["target"] != "web01" || claims["principal"] != "agent" {
				t.Fatalf("claims = %#v", claims)
			}
		})
	}
}
