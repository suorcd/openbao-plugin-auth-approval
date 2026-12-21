package plugin

import (
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func terminalEntry(id, state string) *pendingEntry {
	return &pendingEntry{
		id: id, async: true, state: state, decided: true,
		decision: make(chan decision, 1),
		secret:   []byte("01234567890123456789012345678901"),
	}
}

func TestAddBoundedEvictsTerminalDeniedExpired(t *testing.T) {
	for _, state := range []string{"denied", "expired"} {
		store := newPendingStore()
		store.entries["old"] = terminalEntry("old", state)
		fresh := &pendingEntry{id: "new", state: "pending",
			decision: make(chan decision, 1)}
		if !store.addBounded(fresh, 1) {
			t.Fatalf("full store with %s entry refused new login", state)
		}
		if store.len() != 1 {
			t.Fatalf("len = %d, want 1 after eviction", store.len())
		}
	}
	// Approved uncollected and live entries never evict.
	for _, state := range []string{"approved", "pending"} {
		store := newPendingStore()
		e := terminalEntry("old", state)
		if state == "pending" {
			e.decided = false
		}
		store.entries["old"] = e
		fresh := &pendingEntry{id: "new", state: "pending",
			decision: make(chan decision, 1)}
		if store.addBounded(fresh, 1) {
			t.Fatalf("%s entry was evicted", state)
		}
	}
}

func TestAdminDeleteRemovesAsyncTerminalAndCounts(t *testing.T) {
	b, s := testBackend(t)
	b.pending.entries["done"] = terminalEntry("done", "denied")
	resp := handle(t, b, s, logical.ListOperation, "pending", nil)
	if resp.Data["terminal_uncollected_count"] != 1 {
		t.Fatalf("list data = %v, want terminal count 1", resp.Data)
	}
	resp = handle(t, b, s, logical.DeleteOperation, "pending/done", nil)
	if resp != nil && resp.IsError() {
		t.Fatalf("delete terminal = %#v", resp)
	}
	if b.pending.len() != 0 {
		t.Fatalf("pending len = %d, want terminal removed", b.pending.len())
	}
}

func TestLateCallbackAfterAsyncExpiryRefused(t *testing.T) {
	b, s := testBackend(t)
	entry := terminalEntry("late", "pending")
	entry.decided = false
	b.pending.entries["late"] = entry
	b.pending.setOutcome("late", "expired", decision{})
	resp := handle(t, b, s, logical.UpdateOperation, "callback",
		map[string]interface{}{
			"request_id":   "late",
			"action":       "approve",
			"action_token": entry.actionToken(),
			"via":          "review",
		})
	if resp == nil || resp.Data[logical.HTTPStatusCode] != 410 {
		t.Fatalf("late callback = %#v, want 410", resp)
	}
	if b.pending.decideVerified("late", entry.actionToken(), true) {
		t.Fatal("late decide accepted after expiry")
	}
}

func TestConfigZeroingClearsFields(t *testing.T) {
	b, s := testBackend(t)
	caPEM, _ := testCA(t)
	writeConfig(t, b, s, map[string]interface{}{
		"ca_cert":         caPEM,
		"tls_server_name": "bao.mesh.example",
		"token_policies":  []string{"readonly"},
		"token_ttl":       600,
		"timeout_seconds": 30,
		"max_pending":     4,
	})
	writeConfig(t, b, s, map[string]interface{}{
		"ca_cert":         "",
		"tls_server_name": "",
		"token_policies":  []string{},
		"token_ttl":       0,
		"timeout_seconds": 0,
		"max_pending":     0,
	})
	resp := handle(t, b, s, logical.ReadOperation, "config", nil)
	if resp.Data["ca_cert"] != "" || resp.Data["tls_server_name"] != "" {
		t.Fatalf("string fields not cleared: %v", resp.Data)
	}
	if resp.Data["token_ttl"] != int64(0) ||
		resp.Data["timeout_seconds"] != int64(0) ||
		resp.Data["max_pending"] != int64(0) {
		t.Fatalf("numeric fields not reset: %v", resp.Data)
	}
	policies, _ := resp.Data["token_policies"].([]string)
	if len(policies) != 0 {
		t.Fatalf("token_policies = %v, want empty", policies)
	}
}

func TestCleanScopeTextLimitsAndCRLF(t *testing.T) {
	desc := strings.Repeat("a", 300)
	out, err := cleanScopeText(desc, maxScopeDescLength)
	if err != nil || len([]rune(out)) != 300 {
		t.Fatalf("300 char desc: len=%d err=%v", len([]rune(out)), err)
	}
	if _, err := cleanScopeText(
		strings.Repeat("a", 513), maxScopeDescLength); err == nil {
		t.Fatal("513 char desc accepted")
	}
	if _, err := cleanScopeText(
		strings.Repeat("a", 129), maxScopeTitleLength); err == nil {
		t.Fatal("129 char title accepted")
	}
	out, err = cleanScopeText("line one\r\nline two", maxScopeDescLength)
	if err != nil || out != "line one line two" {
		t.Fatalf("CRLF desc = %q, %v", out, err)
	}
}

func TestAdminDeleteLeadingHyphenRequestID(t *testing.T) {
	// Request ids are base64url. One in sixty-four starts
	// with a hyphen. The pending path must accept it.
	b, s := testBackend(t)
	b.pending.entries["-abc123"] = terminalEntry("-abc123", "denied")
	resp := handle(t, b, s, logical.DeleteOperation,
		"pending/-abc123", nil)
	if resp != nil && resp.IsError() {
		t.Fatalf("delete hyphen id = %#v", resp)
	}
	if b.pending.len() != 0 {
		t.Fatal("hyphen id entry not removed")
	}
}
