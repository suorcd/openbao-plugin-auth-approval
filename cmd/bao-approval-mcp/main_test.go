package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeBao stands in for OpenBao. It records logins.
// It approves each async login at once. Poll returns a
// token. The kv read checks that token.
type fakeBao struct {
	mu     sync.Mutex
	logins []map[string]interface{}
}

func (f *fakeBao) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approval/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.logins = append(f.logins, body)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"request_id": "req-1", "poll_token": "poll-secret",
				"status": "pending", "expires_in_seconds": 45,
			},
		})
	})
	mux.HandleFunc("/v1/auth/approval/poll", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["poll_token"] != "poll-secret" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{"status": "approved"},
			"auth": map[string]interface{}{"client_token": "issued-token-secret"},
		})
	})
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "issued-token-secret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{"id": "issued-token-secret"},
		})
	})
	mux.HandleFunc("/v1/secret/data/app", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "issued-token-secret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"data": map[string]interface{}{"password": "hunter2"},
			},
		})
	})
	mux.HandleFunc("/v1/secret/data/deploy", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "issued-token-secret" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]interface{}{
				"data": map[string]interface{}{"kubeconfig": "example"},
			},
		})
	})
	return mux
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func testServer(t *testing.T) (*server, *bytes.Buffer) {
	t.Helper()
	bao := httptest.NewServer((&fakeBao{}).handler())
	t.Cleanup(bao.Close)
	dir := t.TempDir()
	tokA := filepath.Join(dir, "a.token")
	tokB := filepath.Join(dir, "b.token")
	if err := os.WriteFile(tokA, []byte("enroll-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokB, []byte("enroll-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	audit := &bytes.Buffer{}
	cfg := &config{
		BaoAddr: bao.URL, Mount: "auth/approval",
		Agents: []agentConfig{
			{Name: "bot-a", CredentialSHA256: hashHex("cred-a"),
				EnrollmentTokenFile: tokA, AllowedScopes: []string{"read"},
				AllowedPaths:  map[string][]string{"read": {"secret/data/app"}},
				MaxConcurrent: 2, RatePerMinute: 60},
			{Name: "bot-b", CredentialSHA256: hashHex("cred-b"),
				EnrollmentTokenFile: tokB, AllowedScopes: []string{"deploy"},
				AllowedPaths:  map[string][]string{"deploy": {"secret/data/deploy"}},
				MaxConcurrent: 2, RatePerMinute: 60},
		},
	}
	srv, err := newServer(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	return srv, audit
}

func call(t *testing.T, srv *server, cred, method string, params interface{}) (int, map[string]interface{}) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": 1, "method": method, "params": params,
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	rec := httptest.NewRecorder()
	srv.httpHandler().ServeHTTP(rec, req)
	out := map[string]interface{}{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func toolCall(t *testing.T, srv *server, cred, name string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	_, resp := call(t, srv, cred, "tools/call", map[string]interface{}{
		"name": name, "arguments": args,
	})
	result, _ := resp["result"].(map[string]interface{})
	if result == nil {
		t.Fatalf("no result in %v", resp)
	}
	return result
}

func structured(t *testing.T, result map[string]interface{}) map[string]interface{} {
	t.Helper()
	sc, _ := result["structuredContent"].(map[string]interface{})
	if sc == nil {
		t.Fatalf("no structuredContent in %v", result)
	}
	return sc
}

func TestAuthBypassRefused(t *testing.T) {
	srv, _ := testServer(t)
	for _, cred := range []string{"", "wrong", "cred-a2"} {
		code, _ := call(t, srv, cred, "tools/list", nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("cred %q: code %d, want 401", cred, code)
		}
	}
	code, resp := call(t, srv, "cred-a", "initialize", map[string]interface{}{
		"protocolVersion": "2025-03-26",
	})
	if code != 200 || resp["result"] == nil {
		t.Fatalf("initialize: %d %v", code, resp)
	}
}

func TestApprovalFlowTokenNeverReturned(t *testing.T) {
	srv, audit := testServer(t)
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "read app secret",
		"path":   "secret/data/app",
		"claims": map[string]interface{}{"target": "app"},
	})
	sc := structured(t, res)
	handle, _ := sc["handle"].(string)
	if handle == "" || sc["status"] != "pending" {
		t.Fatalf("request: %v", sc)
	}
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app",
	})
	data := structured(t, res)["data"].(map[string]interface{})
	inner := data["data"].(map[string]interface{})
	if inner["password"] != "hunter2" {
		t.Fatalf("read: %v", res)
	}
	blob, _ := json.Marshal(res)
	for _, secret := range []string{"issued-token-secret", "poll-secret", "enroll-a", "cred-a"} {
		if strings.Contains(string(blob), secret) || strings.Contains(audit.String(), secret) {
			t.Fatalf("secret %q leaked in response or audit", secret)
		}
	}
}

func TestCrossAgentIsolation(t *testing.T) {
	srv, _ := testServer(t)
	// Scope not granted to bot-a.
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "deploy", "reason": "x", "path": "secret/data/deploy",
	})
	if res["isError"] != true {
		t.Fatalf("scope escalation allowed: %v", res)
	}
	res = toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	handle := structured(t, res)["handle"].(string)
	// bot-b cannot poll or read bot-a handle.
	for _, tool := range []string{"poll_approval", "read_secret"} {
		res = toolCall(t, srv, "cred-b", tool, map[string]interface{}{
			"handle": handle, "path": "secret/data/app",
		})
		if res["isError"] != true {
			t.Fatalf("cross-agent %s allowed: %v", tool, res)
		}
	}
	// Caller-asserted identity is ignored. bot-b asking
	// as bot-a still gets bot-b scopes only.
	res = toolCall(t, srv, "cred-b", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "agent_id": "bot-a",
		"path": "secret/data/app",
	})
	if res["isError"] != true {
		t.Fatalf("asserted identity accepted: %v", res)
	}
}

func TestRateAndConcurrencyLimits(t *testing.T) {
	srv, _ := testServer(t)
	srv.agents["bot-a"].cfg.RatePerMinute = 2
	srv.agents["bot-a"].cfg.MaxConcurrent = 10
	for i := 0; i < 2; i++ {
		res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
			"scope": "read", "reason": "x", "path": "secret/data/app",
		})
		if res["isError"] == true {
			t.Fatalf("request %d refused early: %v", i, res)
		}
	}
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "x", "path": "secret/data/app",
	})
	if res["isError"] != true {
		t.Fatalf("rate limit not enforced: %v", res)
	}
}

func TestConcurrentAgentsRaceClean(t *testing.T) {
	srv, _ := testServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cred, scope, path := "cred-a", "read", "secret/data/app"
			if i%2 == 1 {
				cred, scope, path = "cred-b", "deploy", "secret/data/deploy"
			}
			body, _ := json.Marshal(map[string]interface{}{
				"jsonrpc": "2.0", "id": i, "method": "tools/call",
				"params": map[string]interface{}{
					"name": "request_approval",
					"arguments": map[string]interface{}{
						"scope": scope, "reason": "x", "path": path,
					},
				},
			})
			req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+cred)
			srv.httpHandler().ServeHTTP(httptest.NewRecorder(), req)
		}(i)
	}
	wg.Wait()
}
