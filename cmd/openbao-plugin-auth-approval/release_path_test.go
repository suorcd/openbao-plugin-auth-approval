package main

import (
	"os"
	"strings"
	"testing"
)

// TestReleasePathBuildsTestsAndSigns covers L13.
func TestReleasePathBuildsTestsAndSigns(t *testing.T) {
	cross, err := os.ReadFile("../../scripts/cross-build.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cross), "bao-approval-mcp") {
		t.Fatal("cross-build.sh does not build bao-approval-mcp")
	}
	release, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(release)
	for _, want := range []string{
		"go test",
		"cosign sign-blob",
		"id-token: write",
		"checksums.txt",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("release workflow lacks %q", want)
		}
	}
}
