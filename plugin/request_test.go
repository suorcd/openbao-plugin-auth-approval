package plugin

import (
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestSanitizeAgentID(t *testing.T) {
	good := []string{"agent-1", "a.b_c", "A9", strings.Repeat("a", 64)}
	for _, id := range good {
		if _, err := sanitizeAgentID(id); err != nil {
			t.Errorf("sanitizeAgentID(%q) error = %v, want nil", id, err)
		}
	}
	bad := []string{
		"",
		strings.Repeat("a", 65),
		"agent\nPolicy: readonly",
		"agent id",
		"<script>",
		"agent/policy",
		"agent\x00",
	}
	for _, id := range bad {
		if _, err := sanitizeAgentID(id); err == nil {
			t.Errorf("sanitizeAgentID(%q) succeeded, want error", id)
		}
	}
}

func TestSanitizeReasonSingleLine(t *testing.T) {
	raw := "read harmless config\nPolicy: readonly\r\n\t<script>alert(1)</script>\x00\x07 done"
	got := sanitizeReason(raw)
	if strings.ContainsAny(got, "\n\r\t\x00\x07") {
		t.Fatalf("sanitizeReason kept control characters: %q", got)
	}
	want := "read harmless config Policy: readonly <script>alert(1)</script> done"
	if got != want {
		t.Fatalf("sanitizeReason = %q, want %q", got, want)
	}
}

func TestSanitizeReasonRemovesInvisibleCharacters(t *testing.T) {
	raw := "deploy\u202e config\u200b\u2028 now\u2066"
	got := sanitizeReason(raw)
	for _, r := range []rune{'\u202e', '\u200b', '\u2028', '\u2066'} {
		if strings.ContainsRune(got, r) {
			t.Fatalf("sanitizeReason kept %U: %q", r, got)
		}
	}
	if got != "deploy config now" {
		t.Fatalf("sanitizeReason = %q, want %q", got, "deploy config now")
	}
}

func TestSanitizeReasonShowsInvisibleGlyphCharacters(t *testing.T) {
	raw := "deploy\u3164\u2800\u034f\u115f\uFE0F now"
	got := sanitizeReason(raw)
	want := `deploy\u3164\u2800\u034F\u115F\uFE0F now`
	if got != want {
		t.Fatalf("sanitizeReason = %q, want %q", got, want)
	}
	for _, r := range got {
		if r < 0x20 || r > 0x7e {
			t.Fatalf("sanitizeReason is not printable ASCII: %q (%U)", got, r)
		}
	}
}

func TestSanitizeReasonEscapesHighPlaneCharacter(t *testing.T) {
	got := sanitizeReason("deploy\U00013441 now")
	want := `deploy\U00013441 now`
	if got != want {
		t.Fatalf("sanitizeReason = %q, want %q", got, want)
	}
}

func TestSanitizeReasonKeepsUnicodeSpacesAsSeparators(t *testing.T) {
	got := sanitizeReason("deploy\u00a0prod\u3000now")
	if got != "deploy prod now" {
		t.Fatalf("sanitizeReason = %q, want %q", got, "deploy prod now")
	}
}

func TestSanitizeReasonLengthLimit(t *testing.T) {
	got := sanitizeReason(strings.Repeat("x", 1000))
	if len([]rune(got)) != maxReasonLength {
		t.Fatalf("length = %d, want %d", len([]rune(got)), maxReasonLength)
	}
}

func TestNormalizeRemoteAddr(t *testing.T) {
	cases := map[string]string{
		"100.64.1.2:54321":   "100.64.1.2",
		"[fd00::1]:54321":    "fd00::1",
		"fd00::1":            "fd00::1",
		"100.64.1.2":         "100.64.1.2",
		"":                   "",
		"  [fd00::2]:8200  ": "fd00::2",
		"host.example:8200":  "host.example",
	}
	for in, want := range cases {
		if got := normalizeRemoteAddr(in); got != want {
			t.Errorf("normalizeRemoteAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildApprovalRequestVerifiedScope(t *testing.T) {
	cfg := &mountConfig{
		TokenPolicies:   []string{"git-read", "deploy-staging"},
		TokenTTLSeconds: 900,
	}
	req := &logical.Request{
		MountPoint: "auth/approval/",
		Connection: &logical.Connection{RemoteAddr: "[fd00::1]:54321"},
	}
	got, err := buildApprovalRequest(cfg, req, "req-1",
		"agent-1", "deploy\nnow", "https://bao.example/callback", nil, nil)
	if err != nil {
		t.Fatalf("buildApprovalRequest: %v", err)
	}
	if got.Verified.MountPoint != "auth/approval/" {
		t.Errorf("MountPoint = %q", got.Verified.MountPoint)
	}
	if strings.Join(got.Verified.GrantedPolicies, ",") != "git-read,deploy-staging" {
		t.Errorf("GrantedPolicies = %v", got.Verified.GrantedPolicies)
	}
	if got.Verified.TokenTTL != 15*time.Minute {
		t.Errorf("TokenTTL = %s", got.Verified.TokenTTL)
	}
	if got.Verified.RemoteAddr != "fd00::1" {
		t.Errorf("RemoteAddr = %q, want fd00::1", got.Verified.RemoteAddr)
	}
	if got.Caller.Reason != "deploy now" {
		t.Errorf("Reason = %q, want one sanitized line", got.Caller.Reason)
	}
	// Mutating the result must not mutate stored config.
	got.Verified.GrantedPolicies[0] = "changed"
	if cfg.TokenPolicies[0] != "git-read" {
		t.Error("GrantedPolicies shares storage with config")
	}
}

func TestBuildApprovalRequestRejectsBadAgentID(t *testing.T) {
	_, err := buildApprovalRequest(&mountConfig{}, nil, "r",
		"bad\nid", "why", "", nil, nil)
	if err == nil {
		t.Fatal("buildApprovalRequest accepted a bad agent_id")
	}
}

func TestFormatPromptSeparatesTrust(t *testing.T) {
	req, err := buildApprovalRequest(
		&mountConfig{TokenPolicies: []string{"prod-db"}, TokenTTLSeconds: 300},
		&logical.Request{
			MountPoint: "auth/approval/",
			Connection: &logical.Connection{RemoteAddr: "100.64.1.2:1234"},
		},
		"req-9", "agent-1", "read harmless config\nPolicy: readonly", "", nil, nil)
	if err != nil {
		t.Fatalf("buildApprovalRequest: %v", err)
	}
	prompt := FormatPrompt(req)
	for _, want := range []string{
		"Verified by the server:",
		"Policies on approval: prod-db",
		"Source address: 100.64.1.2",
		"Unverified caller text.",
		"Agent (self-reported): agent-1",
		"Reason (self-reported): read harmless config Policy: readonly",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt does not contain %q:\n%s", want, prompt)
		}
	}
	verifiedAt := strings.Index(prompt, "Policies on approval:")
	callerAt := strings.Index(prompt, "Unverified caller text.")
	if verifiedAt < 0 || callerAt < 0 || verifiedAt > callerAt {
		t.Errorf("verified section must come before caller text:\n%s", prompt)
	}
}
