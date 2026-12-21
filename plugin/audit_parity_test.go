package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebhookVerifiedEnrolledScopeFields(t *testing.T) {
	var got map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &got)
			w.WriteHeader(http.StatusNoContent)
		}))
	defer server.Close()
	n, err := NewNotifier("webhook", NotifierDeps{
		Config: map[string]interface{}{"webhook_url": server.URL},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := testApprovalRequest()
	req.Verified.Enrolled = true
	req.Verified.AgentID = "bot-1"
	req.Verified.ScopeName = "deploy"
	req.Verified.ScopeTitle = "Production deploy"
	req.Verified.ScopeDescription = "Deploy to production."
	req.Verified.TokenNumUses = 2
	if err := n.Send(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	verified, _ := got["verified"].(map[string]interface{})
	want := map[string]interface{}{
		"enrolled":          true,
		"agent_id":          "bot-1",
		"scope_name":        "deploy",
		"scope_title":       "Production deploy",
		"scope_description": "Deploy to production.",
		"token_num_uses":    float64(2),
	}
	for key, value := range want {
		if verified[key] != value {
			t.Fatalf("verified[%q] = %v, want %v (all: %v)",
				key, verified[key], value, verified)
		}
	}
}

func TestReviewPageReferrerAndSingleUseCheckbox(t *testing.T) {
	render := func(uses int) string {
		var out strings.Builder
		err := reviewTemplate.Execute(&out, reviewPageData{
			RequestID: "req-1", TokenNumUses: uses,
			SingleUse: uses == 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	single := render(1)
	if !strings.Contains(single,
		`<meta name="referrer" content="no-referrer">`) {
		t.Fatal("review page lacks no-referrer meta")
	}
	if strings.Contains(single, "force_single_use") {
		t.Fatal("single-use scope still shows force checkbox")
	}
	multi := render(3)
	if !strings.Contains(multi, "force_single_use") {
		t.Fatal("multi-use scope hides force checkbox")
	}
}
