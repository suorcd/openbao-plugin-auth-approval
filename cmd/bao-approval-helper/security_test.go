package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// The audit bypass: a mock server plus -config under doas
// must never reach the mock. Root reads one fixed path.
func TestPrivRefusesConfigFlagAndEnvAsRoot(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(
				`{"auth":{"client_token":"ok"}}`))
		}))
	defer srv.Close()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	evil := filepath.Join(dir, "evil.json")
	raw, _ := json.Marshal(map[string]interface{}{
		"bao_addr":         srv.URL,
		"agent_id":         "bot-1",
		"agent_token_file": tokenFile,
		"allowed_users":    []string{"agent"},
	})
	if err := os.WriteFile(evil, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOAS_USER", "agent")
	err := run([]string{"-config", evil, "priv", "--", "/bin/true"}, 0)
	if err == nil || !strings.Contains(err.Error(), "config") {
		t.Fatalf("-config as root: err = %v, want config refusal", err)
	}
	t.Setenv("BAO_APPROVAL_CONFIG", evil)
	err = run([]string{"priv", "--", "/bin/true"}, 0)
	if err == nil || !strings.Contains(err.Error(), "config") {
		t.Fatalf("env config as root: err = %v, want config refusal", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("mock server got %d hits, want 0", hits.Load())
	}
}

func TestResolveConfigPathSplitIdentities(t *testing.T) {
	got, err := resolveConfigPath("priv", "", "", 0)
	if err != nil || got != "/etc/bao-approval-helper/config.json" {
		t.Fatalf("priv path = %q, %v", got, err)
	}
	if _, err := resolveConfigPath("kubectl", "/tmp/x.json", "", 0); err == nil {
		t.Fatal("root kubectl with -config accepted")
	}
	got, err = resolveConfigPath("kubectl", "", "", 1000)
	if err != nil || got != "/etc/bao-approval-helper/agent.json" {
		t.Fatalf("agent path = %q, %v", got, err)
	}
	got, err = resolveConfigPath("ssh", "/home/agent/c.json", "", 1000)
	if err != nil || got != "/home/agent/c.json" {
		t.Fatalf("agent -config = %q, %v", got, err)
	}
}

func TestSSHValidationAndArgs(t *testing.T) {
	for _, bad := range []string{
		"-oProxyCommand=sh", "", "a b", "a@b", "-root",
	} {
		if err := validateSSHPrincipal(bad); err == nil {
			t.Fatalf("principal %q accepted", bad)
		}
	}
	for _, bad := range []string{
		"-oProxyCommand=sh", "", "a b", "a/b", "-host",
	} {
		if err := validateSSHTarget(bad); err == nil {
			t.Fatalf("target %q accepted", bad)
		}
	}
	if err := validateSSHPrincipal("agent-1"); err != nil {
		t.Fatal(err)
	}
	if err := validateSSHTarget("web01.mesh.example"); err != nil {
		t.Fatal(err)
	}
	args := sshArgs("/k", "/k-cert.pub", "agent", "web01",
		[]string{"uptime"})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-- agent@web01 uptime") {
		t.Fatalf("ssh args = %v, want -- before destination", args)
	}
}

func TestVerifyPrivClaimsCommandAndCwd(t *testing.T) {
	digest := commandDigest("/bin/true", "true", []string{"true"}, "agent", "h", "/srv")
	meta := map[string]string{
		"claim_command_sha256": digest,
		"claim_target":         "h",
		"claim_command":        "/bin/true",
		"claim_cwd":            "/srv",
	}
	if err := verifyPrivClaims(meta, digest, "h", "/bin/true", "/srv"); err != nil {
		t.Fatal(err)
	}
	if err := verifyPrivClaims(meta, digest, "h", "/bin/false", "/srv"); err == nil {
		t.Fatal("command claim mismatch accepted")
	}
	if err := verifyPrivClaims(meta, digest, "h", "/bin/true", "/etc"); err == nil {
		t.Fatal("cwd claim mismatch accepted")
	}
}

func TestRootOwnedCheckRefusesUserFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test needs a non-root user")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := checkRootOwned(path); err == nil {
		t.Fatal("user-owned writable file accepted as root-owned")
	}
}

// NixOS installs /etc files through symlinks.
// checkRootOwned uses os.Stat, not os.Lstat.
// It judges the target file, not the symlink.
// A symlink to a root-owned safe file passes.
// A symlink to a root-owned writable path fails.
func TestRootOwnedCheckFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "config.json")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Skipf("symlink not available: %v", err)
	}
	info, err := os.Stat("/etc/passwd")
	if err != nil {
		t.Skipf("no /etc/passwd: %v", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		t.Skip("/etc/passwd is not a root-owned safe file here")
	}
	if err := checkRootOwned(link); err != nil {
		t.Fatalf("symlink to root-owned 0644 file refused: %v", err)
	}
	writable := filepath.Join(dir, "writable")
	if err := os.Symlink("/tmp", writable); err != nil {
		t.Fatal(err)
	}
	if err := checkRootOwned(writable); err == nil {
		t.Fatal("symlink to world-writable /tmp accepted")
	}
}

func TestExeHashRecheckRefusesSwap(t *testing.T) {
	dir := t.TempDir()
	// A loose umask can make the temp dir group
	// writable. The root fstat check refuses that.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "prog")
	elf := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 64)...)
	if err := os.WriteFile(exe, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	f, hash, err := openExeForExec(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := verifyExeUnchanged(exe, hash); err != nil {
		t.Fatal(err)
	}
	elf[10] = 0xff
	if err := os.WriteFile(exe, elf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifyExeUnchanged(exe, hash); err == nil {
		t.Fatal("swapped exe accepted after approval")
	}
	script := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openExeForExec(script); err == nil {
		t.Fatal("script accepted for fd exec")
	}
}
