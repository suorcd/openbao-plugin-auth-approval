package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePermConfig(t *testing.T, dir, extra string, tokenPath string) string {
	t.Helper()
	raw := fmt.Sprintf(
		`{"bao_addr":"https://bao.mesh.example:8200","agents":[{"name":"bot-a","credential_sha256":%q,"enrollment_token_file":%q}]%s}`,
		strings.Repeat("ab", 32), tokenPath, extra)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestConfigRefusesWorldReadableSecretFile covers the pass 1 low finding.
func TestConfigRefusesWorldReadableSecretFile(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := writePermConfig(t, dir, "", tok)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("world readable enrollment token file accepted")
	}
	if err := os.Chmod(tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("private enrollment token file refused: %v", err)
	}
}

func TestConfigRefusesWorldReadableTLSKey(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	for p, mode := range map[string]os.FileMode{tok: 0o600, cert: 0o644, key: 0o644} {
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	extra := fmt.Sprintf(`,"tls_cert_file":%q,"tls_key_file":%q`, cert, key)
	path := writePermConfig(t, dir, extra, tok)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("world readable tls key file accepted")
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("private tls key file refused: %v", err)
	}
}
