package plugin

import (
	"strings"
	"testing"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// TestReviewPageForceSingleUseOnlyWithoutUses covers M10.
// The page offers force single use only when the scope sets no use limit.
func TestReviewPageForceSingleUseOnlyWithoutUses(t *testing.T) {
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
	if !strings.Contains(render(0), "force_single_use") {
		t.Fatal("unscoped review page hides force single use")
	}
	if strings.Contains(render(2), "force_single_use") {
		t.Fatal("multi-use scope shows force single use")
	}
	if !strings.Contains(render(2), "Token uses: 2") {
		t.Fatal("multi-use scope lacks use count")
	}
	if strings.Contains(render(1), "force_single_use") {
		t.Fatal("single-use scope shows force single use")
	}
}

// TestApplyDecisionDoesNotLowerScopeUses covers M10.
// A forced single use must not replace a scope use limit.
func TestApplyDecisionDoesNotLowerScopeUses(t *testing.T) {
	twoUse := &logical.Auth{NumUses: 2, Policies: []string{"deploy"}}
	got := applyDecision(twoUse, decision{approved: true, forceSingleUse: true})
	if got.NumUses != 2 {
		t.Fatalf("NumUses = %d, want 2 for a scope with two uses", got.NumUses)
	}
	unlimited := &logical.Auth{Policies: []string{"readonly"}}
	got = applyDecision(unlimited, decision{approved: true, forceSingleUse: true})
	if got.NumUses != 1 {
		t.Fatalf("NumUses = %d, want 1 for an unscoped token", got.NumUses)
	}
}
