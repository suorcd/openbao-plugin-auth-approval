package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestHelperRefusesWorldReadableTokenFile covers the pass 1 low finding.
func TestHelperRefusesWorldReadableTokenFile(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config{BaoAddr: "https://bao.mesh.example:8200", AgentID: "bot-1", AgentTokenFile: tok}
	if _, err := newClient(cfg); err == nil {
		t.Fatal("world readable token file accepted")
	}
	if err := os.Chmod(tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(cfg); err != nil {
		t.Fatalf("private token file refused: %v", err)
	}
}
