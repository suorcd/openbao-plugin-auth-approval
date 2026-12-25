package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadConfigChecksConfigTrustForNonRoot covers #148.
func TestLoadConfigChecksConfigTrustForNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test needs a non-root user")
	}
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := writePermConfig(t, dir, "", tok)
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("private config refused: %v", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("group writable config accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.Mkdir(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	path = writePermConfig(t, loose, "", tok)
	if _, err := loadConfig(path); err == nil {
		t.Fatal("config in world writable directory accepted")
	}
}
