package plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

func reviewGET(t *testing.T, b *backend, s logical.Storage, id, token string) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.ReadOperation, Path: "review/" + id,
		Data: map[string]interface{}{"view_token": token}, Storage: s,
	})
	if err != nil {
		t.Fatalf("review GET: %v", err)
	}
	return resp
}

func TestReviewPageEscapesAndIsSideEffectFree(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-review")
	configureFake(t, b, s, "fake-review", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1",
		"reason":   "<script>alert(1)</script>\nsecond line",
	})
	req := waitCalled(t, fake)
	if req.ReviewURL == "" {
		t.Fatal("approval request has no review URL")
	}
	parsed, err := url.Parse(req.ReviewURL)
	if err != nil {
		t.Fatalf("parse review URL: %v", err)
	}
	viewToken := parsed.Query().Get("view_token")
	if viewToken == "" || viewToken == req.ApproveBody["action_token"] {
		t.Fatalf("view token missing or equals action token")
	}
	// Wrong view token: 404, entry alive.
	resp := reviewGET(t, b, s, req.RequestID, "wrong-token")
	if resp.Data[logical.HTTPStatusCode] != 404 {
		t.Fatalf("wrong token status = %v", resp.Data[logical.HTTPStatusCode])
	}
	// Valid GET twice: 200 HTML, escaped, no state change.
	for i := 0; i < 2; i++ {
		resp = reviewGET(t, b, s, req.RequestID, viewToken)
		if resp.Data[logical.HTTPStatusCode] != 200 {
			t.Fatalf("review status = %v", resp.Data[logical.HTTPStatusCode])
		}
		if resp.Data[logical.HTTPContentType] != "text/html; charset=utf-8" {
			t.Fatalf("content type = %v", resp.Data[logical.HTTPContentType])
		}
		body := string(resp.Data[logical.HTTPRawBody].([]byte))
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Fatalf("review page has unescaped script:\n%s", body)
		}
		if !strings.Contains(body, "&lt;script&gt;") {
			t.Fatalf("review page lacks escaped reason:\n%s", body)
		}
		if !strings.Contains(body, "Unverified") || !strings.Contains(body, "readonly") {
			t.Fatalf("review page lacks trust separation:\n%s", body)
		}
		if b.pending.len() != 1 {
			t.Fatalf("GET consumed pending entry, len=%d", b.pending.len())
		}
	}
	// Form POST with down-scoped TTL and forced single use.
	resp = handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"],
		"via":          "review", "ttl_seconds": 120, "force_single_use": true,
	})
	body := string(resp.Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, "Approved") {
		t.Fatalf("confirmation page:\n%s", body)
	}
	select {
	case got := <-out:
		auth := got.resp.Auth
		if auth == nil || auth.TTL != 120*time.Second || auth.NumUses != 1 {
			t.Fatalf("down-scoped auth = %#v", auth)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
	// Replay through the review form renders Expired.
	resp = handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"], "via": "review",
	})
	body = string(resp.Data[logical.HTTPRawBody].([]byte))
	if !strings.Contains(body, "Expired") {
		t.Fatalf("replay page:\n%s", body)
	}
	// TTL override above the effective TTL never raises it.
	out = startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "x"})
	req = waitCalled(t, fake)
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "approve",
		"action_token": req.ApproveBody["action_token"],
		"via":          "review", "ttl_seconds": 99999,
	})
	select {
	case got := <-out:
		if got.resp.Auth.TTL != 600*time.Second {
			t.Fatalf("TTL raised to %v", got.resp.Auth.TTL)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

func TestRequireReviewDisablesDirectActions(t *testing.T) {
	var payload []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8192)
		n, _ := r.Body.Read(buf)
		payload = buf[:n]
		w.WriteHeader(200)
	}))
	defer server.Close()
	notifier := &ntfyNotifier{serverURL: server.URL, topic: "t", priority: 4,
		client: server.Client()}
	req := ApprovalRequest{
		RequestID: "r1", CallbackURL: "https://bao.example/v1/auth/approval/callback",
		ReviewURL:            "https://bao.example/v1/auth/approval/review/r1?view_token=v",
		DisableDirectActions: true,
		ApproveBody:          map[string]interface{}{"action": "approve"},
		DenyBody:             map[string]interface{}{"action": "deny"},
	}
	if err := notifier.Send(context.Background(), req); err != nil {
		t.Fatalf("send: %v", err)
	}
	body := string(payload)
	if strings.Contains(body, `"label":"Approve"`) || strings.Contains(body, `"label":"Deny"`) {
		t.Fatalf("direct actions present with require_review:\n%s", body)
	}
	if !strings.Contains(body, "Review") || !strings.Contains(body, "view_token=v") {
		t.Fatalf("review action missing:\n%s", body)
	}
	// The backend marks requests when require_review is set.
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-review")
	configureFake(t, b, s, "fake-review", 30)
	handle(t, b, s, logical.UpdateOperation, "config", map[string]interface{}{
		"require_review": true})
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "x"})
	approvalReq := waitCalled(t, fake)
	if !approvalReq.DisableDirectActions {
		t.Fatal("direct actions enabled with require_review set")
	}
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": approvalReq.RequestID, "action": "deny",
		"action_token": approvalReq.DenyBody["action_token"]})
	select {
	case <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}

// TestReviewPageWrapsCallerTextInBDI covers H2.
// Invisible Unicode in caller text must not reorder
// or split the lines that the approver reads.
func TestReviewPageWrapsCallerTextInBDI(t *testing.T) {
	b, s := testBackend(t)
	fake := registerRecording(t, "fake-bdi")
	configureFake(t, b, s, "fake-bdi", 30)
	out := startLoginData(b, s, map[string]interface{}{
		"agent_id": "agent-1", "reason": "ship it",
		"claims": map[string]interface{}{"target": "web01"},
	})
	req := waitCalled(t, fake)
	parsed, err := url.Parse(req.ReviewURL)
	if err != nil {
		t.Fatalf("parse review URL: %v", err)
	}
	resp := reviewGET(t, b, s, req.RequestID, parsed.Query().Get("view_token"))
	if resp.Data[logical.HTTPStatusCode] != 200 {
		t.Fatalf("review status = %v", resp.Data[logical.HTTPStatusCode])
	}
	body := string(resp.Data[logical.HTTPRawBody].([]byte))
	for _, want := range []string{
		"<bdi>web01</bdi>", "<bdi>ship it</bdi>", "<bdi>agent-1</bdi>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("review page lacks %q:\n%s", want, body)
		}
	}
	// Finish the login so the test ends clean.
	handle(t, b, s, logical.UpdateOperation, "callback", map[string]interface{}{
		"request_id": req.RequestID, "action": "deny",
		"action_token": req.DenyBody["action_token"]})
	select {
	case <-out:
	case <-time.After(5 * time.Second):
		t.Fatal("login did not return")
	}
}
