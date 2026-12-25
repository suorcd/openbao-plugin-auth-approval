package main

import (
	"os"
	"syscall"
	"testing"
	"time"
)

type fakeFileInfo struct {
	name string
	mode os.FileMode
	stat syscall.Stat_t
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return &f.stat }

// TestArgv0SymlinkSkipsModeBits covers L3.
// Linux reports mode 0777 for a symlink. The owner check
// still applies, but the mode bits must not refuse it.
func TestArgv0SymlinkSkipsModeBits(t *testing.T) {
	rootLink := fakeFileInfo{
		name: "sh",
		mode: os.ModeSymlink | 0o777,
		stat: syscall.Stat_t{Uid: 0},
	}
	if err := checkRootOwnedInfo(rootLink, "/bin/sh"); err != nil {
		t.Fatalf("root-owned symlink refused: %v", err)
	}
	userLink := fakeFileInfo{
		name: "sh",
		mode: os.ModeSymlink | 0o777,
		stat: syscall.Stat_t{Uid: 1000},
	}
	if err := checkRootOwnedInfo(userLink, "/tmp/sh"); err == nil {
		t.Fatal("user-owned symlink accepted")
	}
	// A writable regular file must still fail.
	writable := fakeFileInfo{
		name: "tool",
		mode: 0o777,
		stat: syscall.Stat_t{Uid: 0},
	}
	if err := checkRootOwnedInfo(writable, "/tmp/tool"); err == nil {
		t.Fatal("root-owned writable file accepted")
	}
}
