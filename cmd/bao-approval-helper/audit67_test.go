package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPrivCommandClaimQuotesWhitespaceArgs(t *testing.T) {
	cmd, _, err := privCommandClaim("/bin/echo", []string{"echo", "a b", "c"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, `"a b" c`) {
		t.Fatalf("claim = %q, want quoted whitespace arg", cmd)
	}
	other, _, _ := privCommandClaim("/bin/echo", []string{"echo", "a", "b", "c"})
	if cmd == other {
		t.Fatalf("claims blur arg boundaries: %q", cmd)
	}
}

func TestPrivCommandClaimEscapesInvisibleUnicode(t *testing.T) {
	cmd, _, err := privCommandClaim("/bin/echo", []string{"echo", "safe\u202e"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(cmd, '\u202e') {
		t.Fatalf("claim holds raw bidi override: %q", cmd)
	}
	if !strings.Contains(cmd, `\u202e`) {
		t.Fatalf("claim lacks escaped bidi override: %q", cmd)
	}
	plain, _, err := privCommandClaim("/bin/echo", []string{"echo", "safe"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plain, "echo safe") {
		t.Fatalf("plain claim changed: %q", plain)
	}
}

func TestArgv0SymlinkMustBeRootOwned(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "reboot")
	if err := os.Symlink("/bin/true", link); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	if err := checkArgv0Ownership(link); err == nil {
		t.Fatal("user-owned argv0 symlink accepted")
	}
	if err := checkArgv0Ownership("systemctl"); err != nil {
		t.Fatalf("bare name refused: %v", err)
	}
}

func TestSSHSignalCleanupRuns(t *testing.T) {
	sigs := make(chan os.Signal, 1)
	cleaned := make(chan struct{}, 1)
	exited := make(chan int, 1)
	stop := watchSignals(sigs,
		func() { cleaned <- struct{}{} },
		func(code int) { exited <- code })
	defer stop()
	sigs <- syscall.SIGTERM
	select {
	case <-cleaned:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not run on signal")
	}
	select {
	case code := <-exited:
		if code == 0 {
			t.Fatal("signal exit code must be nonzero")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("exit did not run on signal")
	}
}
