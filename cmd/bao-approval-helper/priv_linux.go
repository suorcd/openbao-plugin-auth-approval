//go:build linux

package main

// The priv subcommand is Linux only. It execs through
// /proc/self/fd and refuses non-ELF files. Other
// systems get a clean refusal in priv_other.go. The
// kubectl and ssh subcommands stay portable.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// openExeForExec opens the command before approval. It
// returns the open file and a content hash. Only ELF
// binaries run. A script interpreter would reopen the
// path after approval and reopen the swap window.
func openExeForExec(path string) (*os.File, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	// Check the open descriptor, not the path again.
	// fstat data cannot race a path swap. The parent
	// directory must also be root-owned and safe.
	if os.Geteuid() == 0 {
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, "", err
		}
		if err := checkRootOwnedInfo(info, path); err != nil {
			f.Close()
			return nil, "", err
		}
		if err := checkRootOwned(filepath.Dir(path)); err != nil {
			f.Close()
			return nil, "", err
		}
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil ||
		head[0] != 0x7f || string(head[1:]) != "ELF" {
		f.Close()
		return nil, "", fmt.Errorf("%s is not an ELF binary: priv refuses scripts", path)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, "", err
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		f.Close()
		return nil, "", err
	}
	return f, hex.EncodeToString(sum.Sum(nil)), nil
}

// verifyExeUnchanged rehashes the path after approval.
// A swap during the approval wait refuses execution.
func verifyExeUnchanged(path, wantHash string) error {
	f, hash, err := openExeForExec(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if hash != wantHash {
		return errors.New("command changed during approval: refusing")
	}
	return nil
}

// runPriv is the command-bound privilege helper. doas
// gates invocation as root. This code checks the
// invoking user, asks approval with command claims,
// verifies the claims, then execs scrubbed.
func runPriv(cfg *config, c *client, argv []string) error {
	if os.Geteuid() != 0 {
		return errors.New("priv must run as root through doas")
	}
	user := os.Getenv("DOAS_USER")
	if user == "" {
		user = os.Getenv("SUDO_USER")
	}
	if !cfg.userAllowed(user) {
		return fmt.Errorf("user %q may not use the privilege helper", user)
	}
	if len(argv) == 0 {
		return errors.New("priv needs a command after --")
	}
	// Root trusts only root-owned files. Check the token
	// file and the CA file before any prompt.
	for _, path := range []string{cfg.AgentTokenFile, cfg.CACertFile} {
		if path == "" {
			continue
		}
		if err := checkRootOwned(path); err != nil {
			return err
		}
	}
	if err := checkArgv0Ownership(argv[0]); err != nil {
		return err
	}
	exe, err := resolveExe(argv[0])
	if err != nil {
		return fmt.Errorf("resolve command: %w", err)
	}
	command, applet, err := privCommandClaim(exe, argv)
	if err != nil {
		return err
	}
	// Open the command before approval. Execution uses
	// this open file, not the path. A swap of the path
	// during the wait cannot change what runs. The hash
	// recheck after approval refuses a changed file too.
	exeFile, exeHash, err := openExeForExec(exe)
	if err != nil {
		return err
	}
	defer exeFile.Close()
	host, _ := os.Hostname()
	cwd, _ := os.Getwd()
	digest := commandDigest(exe, applet, argv, user, host, cwd)
	if len(command) > 512 || len(cwd) > 512 {
		return errors.New("command or cwd is too long for a claim")
	}
	scope := cfg.PrivScope
	if scope == "" {
		scope = "priv"
	}
	token, err := c.login(scope, map[string]string{
		"command_sha256": digest,
		"command":        command,
		"cwd":            cwd,
		"target":         host,
	}, "privilege command on "+host)
	if err != nil {
		return err
	}
	meta, err := c.lookupMeta(token)
	if err != nil {
		return err
	}
	if err := verifyPrivClaims(meta, digest, host, command, cwd); err != nil {
		return err
	}
	if err := verifyExeUnchanged(exe, exeHash); err != nil {
		return err
	}
	env := []string{
		"PATH=/run/current-system/sw/bin:/usr/bin:/bin",
		"HOME=/root",
		"USER=root",
		"LOGNAME=root",
	}
	if term := os.Getenv("TERM"); term != "" {
		env = append(env, "TERM="+term)
	}
	// Keep FD_CLOEXEC set. Linux resolves the fd path
	// during execve before it closes cloexec fds, so
	// no extra fd leaks into the root child. The
	// applet name stays as argv[0] for multicall tools.
	return execViaFd(exeFile, applet,
		append([]string{applet}, argv[1:]...), env)
}

// execViaFd execs an open ELF file through its fd path.
// The fd keeps FD_CLOEXEC. See runPriv.
func execViaFd(f *os.File, applet string, argv, env []string) error {
	fdPath := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	return syscall.Exec(fdPath, argv, env)
}
