package plugin

import (
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// Limits for caller text. A prompt must stay short and clear.
const (
	maxAgentIDLength = 64
	maxReasonLength  = 256
	maxPromptBytes   = 4096
)

// VerifiedScope holds server-verified facts for one request.
// The server sets every field. The caller sets none of them.
type VerifiedScope struct {
	// MountPoint is the mount path, for example "auth/approval/".
	MountPoint string

	// GrantedPolicies are the policies approval will grant.
	// They come from mount config, never from the request.
	GrantedPolicies []string

	// TokenTTL is the lifetime of the token approval will issue.
	TokenTTL time.Duration

	// Enrolled is true when the server checked an
	// enrollment token for this agent (#13).
	Enrolled bool

	// AgentID is the enrolled agent name. It is set only
	// when Enrolled is true. It is server-verified then.
	AgentID string

	// ScopeName is the requested scope profile name.
	// It is empty for a login without a scope.
	ScopeName string

	// ScopeTitle is the human-readable scope title.
	ScopeTitle string

	// ScopeDescription is the plain scope summary.
	ScopeDescription string

	// TokenNumUses is the issued token use limit.
	// Zero means no limit.
	TokenNumUses int

	// RemoteAddr is the source address host, with no port.
	// It is the address that OpenBao reports for the connection.
	// OpenBao can replace it with a forwarded address when
	// x_forwarded_for_authorized_addrs is set.
	RemoteAddr string
}

// CallerAssertion holds self-reported caller text.
// Self-reported means the caller chose the values.
// Do not trust these values as proof of identity.
// The builder sanitizes both fields before any notifier runs.
type CallerAssertion struct {
	AgentID string
	Reason  string
}

// sanitizeAgentID checks the self-asserted agent identifier.
// It rejects a value outside the allowed character set.
// It rejects a value that is empty or too long.
func sanitizeAgentID(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("agent_id is required")
	}
	if len(raw) > maxAgentIDLength {
		return "", fmt.Errorf("agent_id must be at most %d characters", maxAgentIDLength)
	}
	for _, r := range raw {
		ok := r >= 'a' && r <= 'z' ||
			r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' ||
			r == '.' || r == '_' || r == '-'
		if !ok {
			return "", fmt.Errorf("agent_id may contain only letters, digits, dot, underscore, and hyphen")
		}
	}
	return raw, nil
}

// sanitizeReason makes caller text safe for one prompt line.
// It replaces line breaks and tabs with one space.
// It removes all other control characters.
// It limits the result to maxReasonLength characters.
func sanitizeReason(raw string) string {
	out := collapseWhitespace(raw)
	runes := []rune(out)
	if len(runes) > maxReasonLength {
		out = strings.TrimSpace(string(runes[:maxReasonLength]))
	}
	return out
}

// collapseWhitespace makes text one line. It turns each
// whitespace character, including Unicode spaces, into
// one ASCII space. It drops non-printable characters. Any
// other non-ASCII character keeps its code point text, for
// example \u3164. A printable character then can not be
// invisible in the prompt. It never truncates. The caller
// enforces its length limit.
func collapseWhitespace(raw string) string {
	var b strings.Builder
	lastSpace := true
	for _, r := range raw {
		if unicode.IsSpace(r) {
			r = ' '
		}
		if r < 0x20 || r > 0x7e {
			if !unicode.IsPrint(r) {
				continue
			}
			b.WriteString(escapeUnicode(r))
			lastSpace = false
			continue
		}
		if r == ' ' && lastSpace {
			continue
		}
		b.WriteRune(r)
		lastSpace = r == ' '
	}
	return strings.TrimSpace(b.String())
}

// escapeUnicode turns one rune into a visible ASCII escape.
func escapeUnicode(r rune) string {
	if r <= 0xffff {
		return fmt.Sprintf("\\u%04X", r)
	}
	return fmt.Sprintf("\\U%08X", r)
}

// normalizeRemoteAddr returns the host part of a source address.
// It parses "host:port" and bracketed IPv6 "[fd00::1]:54321".
// It returns an empty string for an empty input.
// It returns the input unchanged if parsing fails.
// It reads no forwarded header. OpenBao sets the input.
func normalizeRemoteAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return host
	}
	// A bare IPv6 address has no port. Keep it as is.
	if ip := net.ParseIP(strings.Trim(raw, "[]")); ip != nil {
		return ip.String()
	}
	return raw
}

// buildApprovalRequest makes one sanitized approval request.
// It sets verified facts from config and the connection.
// It sanitizes caller text one time, here.
// Every notifier then receives clean input.
// It returns an error for a bad agent_id.
func buildApprovalRequest(cfg *mountConfig, req *logical.Request, requestID, agentID, reason, callbackURL string, approveBody, denyBody map[string]interface{}) (ApprovalRequest, error) {
	cleanID, err := sanitizeAgentID(agentID)
	if err != nil {
		return ApprovalRequest{}, err
	}
	remoteAddr := ""
	mountPoint := ""
	if req != nil {
		mountPoint = req.MountPoint
		if req.Connection != nil {
			// OpenBao sets RemoteAddr. It applies
			// forwarded headers only for configured ranges.
			remoteAddr = normalizeRemoteAddr(req.Connection.RemoteAddr)
		}
	}
	policies := []string{}
	ttl := time.Duration(0)
	if cfg != nil {
		policies = append(policies, cfg.TokenPolicies...)
		ttl = cfg.tokenTTL()
	}
	return ApprovalRequest{
		RequestID:   requestID,
		CallbackURL: callbackURL,
		Verified: VerifiedScope{
			MountPoint:      mountPoint,
			GrantedPolicies: policies,
			TokenTTL:        ttl,
			RemoteAddr:      remoteAddr,
		},
		Caller: CallerAssertion{
			AgentID: cleanID,
			Reason:  sanitizeReason(reason),
		},
		ApproveBody: approveBody,
		DenyBody:    denyBody,
	}, nil
}

// FormatPrompt renders the approval prompt text.
// Verified facts come first, in their own section.
// Caller text comes last, marked as unverified.
// Providers may use this text as the message body.
func FormatPrompt(req ApprovalRequest) string {
	var b strings.Builder
	b.WriteString("Verified by the server:\n")
	if req.Verified.Enrolled {
		fmt.Fprintf(&b, "Enrolled agent: %s\n", req.Verified.AgentID)
		b.WriteString("Identity and group policies also apply to this token.\n")
	}
	if req.Verified.MountPoint != "" {
		fmt.Fprintf(&b, "Mount: %s\n", req.Verified.MountPoint)
	}
	if len(req.Verified.GrantedPolicies) > 0 {
		fmt.Fprintf(&b, "Policies on approval: %s\n",
			strings.Join(req.Verified.GrantedPolicies, ", "))
	} else {
		b.WriteString("Policies on approval: none configured\n")
	}
	if req.Verified.ScopeName != "" {
		fmt.Fprintf(&b, "Scope: %s (%s)\n", req.Verified.ScopeTitle, req.Verified.ScopeName)
		if req.Verified.ScopeDescription != "" {
			fmt.Fprintf(&b, "Scope summary: %s\n", req.Verified.ScopeDescription)
		}
	}
	if req.Verified.TokenNumUses > 0 {
		fmt.Fprintf(&b, "Token uses: %d (each request uses one, including lookup-self)\n", req.Verified.TokenNumUses)
	}
	if req.Verified.TokenTTL > 0 {
		fmt.Fprintf(&b, "Token lifetime: %s\n", req.Verified.TokenTTL)
	}
	if req.Verified.RemoteAddr != "" {
		fmt.Fprintf(&b, "Source address: %s\n", req.Verified.RemoteAddr)
	}
	fmt.Fprintf(&b, "Request: %s\n", req.RequestID)
	if len(req.Claims) > 0 {
		b.WriteString("\nStructured claims. The caller supplied these values:\n")
		for _, key := range sortedClaimKeys(req.Claims) {
			fmt.Fprintf(&b, "%s = %s\n", key, req.Claims[key])
		}
	}
	b.WriteString("\nUnverified caller text. The caller chose these values:\n")
	if !req.Verified.Enrolled {
		fmt.Fprintf(&b, "Agent (self-reported): %s\n", req.Caller.AgentID)
	}
	reason := req.Caller.Reason
	if reason == "" {
		reason = "(no reason given)"
	}
	fmt.Fprintf(&b, "Reason (self-reported): %s", reason)
	return b.String()
}
