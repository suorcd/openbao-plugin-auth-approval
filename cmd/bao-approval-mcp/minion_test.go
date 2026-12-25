package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func testCatalog() map[string]minionType {
	return map[string]minionType{
		"kv-read": {
			Image:           "registry.example.invalid/minion-kv@sha256:aaaa",
			DeadlineSeconds: 60, CPULimit: "100m", MemoryLimit: "64Mi",
		},
		"ssh": {
			Image:           "registry.example.invalid/minion-ssh@sha256:bbbb",
			DeadlineSeconds: 300, CPULimit: "250m", MemoryLimit: "128Mi",
		},
	}
}

func TestScopeMapsToExactlyOneMinionType(t *testing.T) {
	cfg := &config{Minions: minionConfig{
		Namespace: "agents",
		Catalog:   testCatalog(),
		ScopeTypes: map[string]string{
			"read": "kv-read", "ssh-prod": "ssh",
		},
	}}
	typ, mt, err := cfg.minionForScope("read")
	if err != nil || typ != "kv-read" ||
		!strings.Contains(mt.Image, "minion-kv@sha256:") {
		t.Fatalf("read scope: %q %v %v", typ, mt, err)
	}
	// Unknown scope and unknown type both refuse.
	if _, _, err := cfg.minionForScope("deploy"); err == nil {
		t.Fatal("unmapped scope accepted")
	}
	cfg.Minions.ScopeTypes["bad"] = "shell"
	if _, _, err := cfg.minionForScope("bad"); err == nil {
		t.Fatal("unknown minion type accepted")
	}
	// Unpinned image refuses. The agent never picks it.
	cfg.Minions.Catalog["kv-read"] = minionType{Image: "minion-kv:latest"}
	if _, _, err := cfg.minionForScope("read"); err == nil {
		t.Fatal("unpinned minion image accepted")
	}
}

func TestTypedMinionJobSpec(t *testing.T) {
	spec := minionJobSpec(minionRequest{
		Agent: "bot-1", Handle: "abc123", Scope: "ssh-prod",
		Type: "ssh", Image: "registry.example.invalid/minion-ssh@sha256:bbbb",
		SecretName: "minion-abc123", Namespace: "agents",
		DeadlineSeconds: 300, CPULimit: "250m", MemoryLimit: "128Mi",
	})
	raw, _ := json.Marshal(spec)
	for _, want := range []string{
		`"bao-approval-minion-type":"ssh"`,
		`"activeDeadlineSeconds":300`,
		`minion-ssh@sha256:bbbb`,
		`"fsGroup":65534`,
		`"defaultMode":288`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("typed spec missing %s: %s", want, raw)
		}
	}
}

// TestMinionTemplateUsesReadableSecret covers #153.
func TestMinionTemplateUsesReadableSecret(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/k3s/minion/job-template.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "fsGroup: 65534") {
		t.Fatal("minion template lacks fsGroup 65534")
	}
	if !strings.Contains(text, "defaultMode: 0o440") {
		t.Fatal("minion template secret mode is not 0440")
	}
}
