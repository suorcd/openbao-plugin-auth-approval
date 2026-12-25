package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newPathTestServer(t *testing.T) (*server, *fakeBao) {
	t.Helper()
	bao := &fakeBao{}
	baoServer := httptest.NewServer(bao.handler())
	t.Cleanup(baoServer.Close)
	tok := filepath.Join(t.TempDir(), "a.token")
	if err := os.WriteFile(tok, []byte("enroll-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config{
		BaoAddr: baoServer.URL, Mount: "auth/approval",
		Agents: []agentConfig{{
			Name:                "bot-a",
			CredentialSHA256:    hashHex("cred-a"),
			EnrollmentTokenFile: tok,
			AllowedScopes:       []string{"read"},
			AllowedPaths:        map[string][]string{"read": {"secret/data"}},
			MaxConcurrent:       2,
			RatePerMinute:       60,
		}},
	}
	srv, err := newServer(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, bao
}

func resultText(result map[string]interface{}) string {
	content, _ := result["content"].([]interface{})
	if len(content) == 0 {
		return ""
	}
	item, _ := content[0].(map[string]interface{})
	text, _ := item["text"].(string)
	return text
}

// TestRequestApprovalRequiresPathAndBindsRead covers M5.
// request_approval needs a path and read_secret accepts
// only that exact path.
func TestRequestApprovalRequiresPathAndBindsRead(t *testing.T) {
	srv, bao := newPathTestServer(t)
	for _, args := range []map[string]interface{}{
		{"scope": "read", "reason": "x"},
		{"scope": "read", "reason": "x", "path": ""},
		{"scope": "read", "reason": "x", "path": "secret/other"},
		{"scope": "read", "reason": "x", "path": "auth/token"},
	} {
		res := toolCall(t, srv, "cred-a", "request_approval", args)
		if res["isError"] != true {
			t.Fatalf("request with args %v accepted: %v", args, res)
		}
	}
	if len(bao.logins) != 0 {
		t.Fatalf("refused requests sent %d logins", len(bao.logins))
	}
	res := toolCall(t, srv, "cred-a", "request_approval", map[string]interface{}{
		"scope": "read", "reason": "read app secret",
		"path": "secret/data/app",
		"claims": map[string]interface{}{
			"target": "app", "path": "secret/data/other",
		},
	})
	if res["isError"] == true {
		t.Fatalf("valid request refused: %v", res)
	}
	handle := structured(t, res)["handle"].(string)
	if len(bao.logins) != 1 {
		t.Fatalf("logins = %d, want 1", len(bao.logins))
	}
	claims, _ := bao.logins[0]["claims"].(map[string]interface{})
	if claims["path"] != "secret/data/app" {
		t.Fatalf("login claims path = %v, want secret/data/app", claims["path"])
	}
	res = toolCall(t, srv, "cred-a", "poll_approval", map[string]interface{}{
		"handle": handle,
	})
	if structured(t, res)["status"] != "approved" {
		t.Fatalf("poll: %v", res)
	}
	// Another path under the same allowed prefix is refused.
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app/other",
	})
	if res["isError"] != true {
		t.Fatalf("different path allowed: %v", res)
	}
	if !strings.Contains(resultText(res), "path does not match") {
		t.Fatalf("unexpected read error: %v", res)
	}
	res = toolCall(t, srv, "cred-a", "read_secret", map[string]interface{}{
		"handle": handle, "path": "secret/data/app",
	})
	data := structured(t, res)["data"].(map[string]interface{})
	inner := data["data"].(map[string]interface{})
	if inner["password"] != "hunter2" {
		t.Fatalf("read: %v", res)
	}
}
