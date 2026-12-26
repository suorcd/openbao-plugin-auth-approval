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
	for _, want := range []string{"openbao-plugin-auth-approval", "bao-approval-helper"} {
		if !strings.Contains(string(cross), want) {
			t.Fatalf("cross-build.sh does not build %s", want)
		}
	}
	if strings.Contains(string(cross), "bao-approval-mcp") {
		t.Fatal("cross-build.sh still builds moved bao-approval-mcp")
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
