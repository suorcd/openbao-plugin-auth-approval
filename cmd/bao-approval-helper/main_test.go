package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandDigestBindsResolvedPathAndArgv(t *testing.T) {
	a := commandDigest("/run/current-system/sw/bin/systemctl", "systemctl",
		[]string{"systemctl", "restart", "sshd"}, "agent", "host1", "/srv")
	b := commandDigest("/run/current-system/sw/bin/systemctl", "systemctl",
		[]string{"systemctl", "restart", "nginx"}, "agent", "host1", "/srv")
	c := commandDigest("/tmp/systemctl", "systemctl",
		[]string{"systemctl", "restart", "sshd"}, "agent", "host1", "/srv")
	if a == b || a == c {
		t.Fatalf("digest does not bind argv and path: %s %s %s", a, b, c)
	}
	if len(a) != 64 {
		t.Fatalf("digest = %q, want sha256 hex", a)
	}
}

func TestVerifyClaimsRefusesDigestMismatch(t *testing.T) {
	digest := commandDigest("/bin/true", "true", []string{"true"}, "agent", "h", "/")
	good := map[string]string{
		"claim_command_sha256": digest,
		"claim_target":         "h",
	}
	if err := verifyClaims(good, digest, "h"); err != nil {
		t.Fatalf("good claims refused: %v", err)
	}
	bad := map[string]string{
		"claim_command_sha256": strings.Repeat("0", 64),
		"claim_target":         "h",
	}
	if err := verifyClaims(bad, digest, "h"); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	if err := verifyClaims(map[string]string{}, digest, "h"); err == nil {
		t.Fatal("missing claims accepted")
	}
	if err := verifyClaims(good, digest, "other"); err == nil {
		t.Fatal("target mismatch accepted")
	}
}

// fakeBao serves login, kubernetes creds, and lookup-self.
func fakeBao(t *testing.T, approve bool, meta map[string]string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approval/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["agent_id"] != "bot-1" || body["agent_token"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !approve {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"auth":{"client_token":"s.approved","lease_duration":300}}`))
	})
	mux.HandleFunc("/v1/kubernetes/creds/deploy", func(w http.ResponseWriter, r *http.Request) {
		// The real endpoint takes POST only.
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Vault-Token") != "s.approved" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"lease_duration":600,"data":{"service_account_token":"k8s-token"}}`))
	})
	mux.HandleFunc("/v1/auth/token/lookup-self", func(w http.ResponseWriter, r *http.Request) {
		out, _ := json.Marshal(map[string]interface{}{
			"data": map[string]interface{}{"meta": meta},
		})
		_, _ = w.Write(out)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testConfig(t *testing.T, addr string) *config {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "agent-token")
	if err := os.WriteFile(tokenFile, []byte("enrollment-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &config{
		BaoAddr: addr, Mount: "auth/approval", AgentID: "bot-1",
		AgentTokenFile: tokenFile,
	}
}

func TestKubectlCredentialAfterApproval(t *testing.T) {
	srv := fakeBao(t, true, nil)
	c, err := newClient(testConfig(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.kubectlCredential("k8s-deploy", "deploy", "")
	if err != nil {
		t.Fatal(err)
	}
	var cred struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Status     struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &cred); err != nil {
		t.Fatal(err)
	}
	if cred.Kind != "ExecCredential" || cred.Status.Token != "k8s-token" ||
		cred.Status.ExpirationTimestamp == "" {
		t.Fatalf("credential = %s", out)
	}
	if strings.Contains(string(out), "enrollment-secret") {
		t.Fatal("credential leaks enrollment token")
	}
}

func TestKubectlCredentialFailsClosedOnDenial(t *testing.T) {
	srv := fakeBao(t, false, nil)
	c, err := newClient(testConfig(t, srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.kubectlCredential("k8s-deploy", "deploy", "")
	if err == nil || len(out) != 0 {
		t.Fatalf("denial gave out=%s err=%v, want fail closed", out, err)
	}
}

func TestSSHKeypairWipedOnCleanup(t *testing.T) {
	dir, keyPath, pub, cleanup, err := makeSSHKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("public key = %q", pub)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v, want 0600", info.Mode().Perm())
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("key dir survives cleanup: %v", err)
	}
}

func TestPrivAllowlist(t *testing.T) {
	cfg := &config{AllowedUsers: []string{"agent"}}
	if !cfg.userAllowed("agent") || cfg.userAllowed("mallory") {
		t.Fatal("allowlist check wrong")
	}
	if (&config{}).userAllowed("agent") {
		t.Fatal("empty allowlist must allow nobody")
	}
}
