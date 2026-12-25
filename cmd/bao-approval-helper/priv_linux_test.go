//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestFdExecTarget is the exec target. It does nothing.
// A clean exit proves the fd exec reached this binary.
func TestFdExecTarget(t *testing.T) {}

// TestExecViaFdKeepsCloexec covers #58.
// The exe fd keeps FD_CLOEXEC. No fd leaks to the child.
// Exec through /proc/self/fd still works on Linux.
// The test binary copies itself as the target, so the
// test needs no /bin/true in a Nix sandbox.
func TestExecViaFdKeepsCloexec(t *testing.T) {
	if os.Getenv("BAO_TEST_FD_EXEC") == "1" {
		f, _, err := openExeForExec(os.Getenv("BAO_TEST_FD_EXE"))
		if err != nil {
			t.Fatal(err)
		}
		// This call replaces the child process image.
		// A clean exit proves fd exec with cloexec set.
		err = execViaFd(f, "fd-target",
			[]string{"fd-target",
				"-test.run", "^TestFdExecTarget$",
				"-test.count=1"},
			[]string{"PATH=/usr/bin:/bin"})
		t.Fatalf("execViaFd returned: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "fd-target")
	if err := os.WriteFile(target, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	f, _, err := openExeForExec(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL,
		f.Fd(), syscall.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("F_GETFD: %v", errno)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("exe fd lacks FD_CLOEXEC: it would leak to the child")
	}
	cmd := exec.Command(exe,
		"-test.run", "^TestExecViaFdKeepsCloexec$",
		"-test.count=1")
	cmd.Env = append(os.Environ(),
		"BAO_TEST_FD_EXEC=1", "BAO_TEST_FD_EXE="+target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fd exec child failed: %v\n%s", err, out)
	}
}

// TestOpenExeForExecFstatChecks covers #58.
// As root, the open descriptor must be root-owned.
// A group-writable exe refuses before approval.
func TestOpenExeForExecFstatChecks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("test needs root for the ownership check")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "prog")
	elf := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 64)...)
	if err := os.WriteFile(exe, elf, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exe, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openExeForExec(exe); err == nil ||
		!strings.Contains(err.Error(), "writable") {
		t.Fatalf("group-writable exe: err = %v, want writable refusal", err)
	}
}
