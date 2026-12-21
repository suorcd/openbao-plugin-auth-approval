package plugin

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestBadTokenAttemptsAreRateLimited checks that the rate
// limit runs before agent authentication. Repeated bad
// tokens from one caller must slow down.
func TestBadTokenAttemptsAreRateLimited(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-ratelimit-auth")
	configureFake(t, b, s, "fake-ratelimit-auth", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	var last *logical.Response
	for i := 0; i < 8; i++ {
		out := startLoginData(b, s, map[string]interface{}{
			"agent_id": "bot-1", "reason": "x", "agent_token": "wrong",
		})
		select {
		case got := <-out:
			last = got.resp
		case <-time.After(5 * time.Second):
			t.Fatal("login did not return")
		}
	}
	if last == nil || !last.IsError() ||
		!strings.Contains(last.Error().Error(), "too many login requests") {
		t.Fatalf("eighth bad-token login = %#v, want rate limit error", last)
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times, want 0", fake.count())
	}
}

// TestEnrolledNameNeedsTokenWithoutRequireEnrollment checks
// the spoof guard. A caller must not use an enrolled name
// in the self-asserted flow.
func TestEnrolledNameNeedsTokenWithoutRequireEnrollment(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-spoof")
	configureFake(t, b, s, "fake-spoof", 30)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "bot-1", "reason": "x", "async": true,
	})
	select {
	case got := <-out:
		if got.resp == nil || !got.resp.IsError() ||
			!strings.Contains(got.resp.Error().Error(),
				"agent_id is enrolled: agent_token is required") {
			t.Fatalf("spoof login = %#v, want enrolled-name error", got.resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	if fake.count() != 0 {
		t.Fatalf("notifier called %d times, want 0", fake.count())
	}
}

// TestRequestedTTLWithoutScope checks the downward clamp.
// A caller may ask for less than the mount lifetime. A
// caller may never get more than the mount lifetime.
func TestRequestedTTLWithoutScope(t *testing.T) {
	for _, tc := range []struct {
		requested int
		want      time.Duration
	}{
		{60, 60 * time.Second},
		{7200, 600 * time.Second},
	} {
		b, s := testBackend(t)
		fake := registerRecording(t, "fake-requested-ttl")
		configureFake(t, b, s, "fake-requested-ttl", 30)
		out := startLoginData(b, s, map[string]interface{}{
			"agent_id": "agent-1", "reason": "x",
			"requested_ttl": tc.requested,
		})
		req := waitCalled(t, fake)
		if req.Verified.TokenTTL != tc.want {
			t.Fatalf("requested %d: prompt TTL = %v, want %v",
				tc.requested, req.Verified.TokenTTL, tc.want)
		}
		handle(t, b, s, logical.UpdateOperation, "callback",
			map[string]interface{}{"request_id": req.RequestID,
				"action":       "approve",
				"action_token": req.ApproveBody["action_token"]})
		select {
		case got := <-out:
			if got.resp == nil || got.resp.Auth == nil ||
				got.resp.Auth.TTL != tc.want {
				t.Fatalf("requested %d: auth = %#v, want TTL %v",
					tc.requested, got.resp, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("login did not return")
		}
	}
	// A negative request is an error, not a silent default.
	b, s := testBackend(t)
	registerRecording(t, "fake-requested-ttl")
	configureFake(t, b, s, "fake-requested-ttl", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "x", "requested_ttl": -5,
	})
	select {
	case got := <-out:
		if got.err == nil && (got.resp == nil || !got.resp.IsError()) {
			t.Fatalf("negative requested_ttl = %#v err %v, want error", got.resp, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

// TestClearHTTPClientClosesIdleConnections checks that a
// dropped client closes its idle connections. Old sockets
// must not stay open after a config change.
func TestClearHTTPClientClosesIdleConnections(t *testing.T) {
	closed := make(chan struct{}, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	defer server.Close()

	b, _ := testBackend(t)
	client, err := b.httpClientFor(&mountConfig{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	b.clearHTTPClient()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("idle connection stayed open after clearHTTPClient")
	}
}

// TestRotateEnrollmentToken checks server-side rotation.
// The new token returns one time. The old token stops work.
func TestRotateEnrollmentToken(t *testing.T) {
	b, s := testBackend(t)
	handle(t, b, s, logical.UpdateOperation, "agents/bot-1", map[string]interface{}{
		"allowed_policies": []string{"agent-readonly"},
		"enrollment_token": "s3cret-enrollment-value",
	})
	resp := handle(t, b, s, logical.UpdateOperation, "agents/bot-1",
		map[string]interface{}{"rotate_token": true})
	if resp == nil || resp.IsError() {
		t.Fatalf("rotate write = %#v, want success", resp)
	}
	newToken, _ := resp.Data["enrollment_token"].(string)
	if newToken == "" || newToken == "s3cret-enrollment-value" {
		t.Fatalf("rotated token = %q, want a fresh token", newToken)
	}
	if _, err := b.authenticateAgent(context.Background(), s,
		"bot-1", "s3cret-enrollment-value"); err == nil {
		t.Fatal("old token still works after rotation")
	}
	if _, err := b.authenticateAgent(context.Background(), s,
		"bot-1", newToken); err != nil {
		t.Fatalf("new token refused: %v", err)
	}
}

// TestContainsNameIsExact pins exact matching. Scope names
// differ by case are different scopes.
func TestContainsNameIsExact(t *testing.T) {
	if !containsName([]string{"deploy"}, "deploy") {
		t.Fatal("exact name not found")
	}
	if containsName([]string{"deploy"}, "Deploy") {
		t.Fatal("case-different name matched")
	}
}
