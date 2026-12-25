package plugin

// The review page lets a person read verified facts before
// a decision. It runs only on the Nebula mesh. OpenBao is
// never on the open web for this plugin. A view token gates
// the page. The view token is read-only. It can not approve.
// The form posts the action token to the callback path.

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathReview(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "review/(?P<id>[^/]+)",
		Fields: map[string]*framework.FieldSchema{
			"id": {Type: framework.TypeString,
				Description: "Pending request identifier."},
			"view_token": {Type: framework.TypeString,
				Description: "Read-only per-request capability token."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.handleReview,
			},
		},
		HelpSynopsis:    "Review one pending login in a browser.",
		HelpDescription: "Unauthenticated. The view token gates the page. GET never changes state.",
	}
}

// htmlResponse builds one raw HTML response.
func htmlResponse(status int, body string) *logical.Response {
	return &logical.Response{Data: map[string]interface{}{
		logical.HTTPContentType: "text/html; charset=utf-8",
		logical.HTTPRawBody:     []byte(body),
		logical.HTTPStatusCode:  status,
	}}
}

const reviewCSS = `<style>
body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:2rem auto;max-width:42rem;padding:0 1rem}
.card{border:1px solid #444;border-radius:.5rem;padding:1rem;margin:1rem 0}
.verified{border-color:#2e7d32}.unverified{border-color:#b26a00}
.mono{font-family:ui-monospace,monospace;white-space:pre-wrap;word-break:break-word}
button{font-size:1rem;padding:.6rem 1.2rem;margin-right:.5rem}
</style>`

type reviewPageData struct {
	RequestID    string
	ActionToken  string
	CallbackURL  string
	Enrolled     bool
	AgentID      string
	RemoteAddr   string
	MountPoint   string
	ScopeTitle   string
	ScopeName    string
	ScopeSummary string
	Policies     string
	TokenTTL     string
	TokenNumUses int
	SingleUse    bool
	TimeLeft     string
	Claims       []claimLine
	Reason       string
	CallerAgent  string
	TTLOptions   []ttlOption
}

type claimLine struct{ Key, Value string }
type ttlOption struct {
	Seconds int64
	Label   string
}

var reviewTemplate = template.Must(template.New("review").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Approval request</title>` + reviewCSS + `</head><body>
<h1>Approval request</h1>
<div class="card verified">
<h2>Verified by the server</h2>
{{if .Enrolled}}<p>Enrolled agent: <strong>{{.AgentID}}</strong></p>
<p>Identity and group policies also apply to this token.</p>{{end}}
{{if .ScopeName}}<p>Scope: <strong>{{.ScopeTitle}}</strong> ({{.ScopeName}})</p>
{{if .ScopeSummary}}<p>{{.ScopeSummary}}</p>{{end}}{{end}}
<p>Policies on approval: <span class="mono">{{.Policies}}</span></p>
<p>Token lifetime: {{.TokenTTL}}</p>
{{if .SingleUse}}<p><strong>Single use.</strong> Each request uses one use, including lookup-self.</p>
{{else if .TokenNumUses}}<p>Token uses: {{.TokenNumUses}}</p>{{end}}
{{if .RemoteAddr}}<p>Source address: <span class="mono">{{.RemoteAddr}}</span></p>{{end}}
{{if .MountPoint}}<p>Mount: <span class="mono">{{.MountPoint}}</span></p>{{end}}
<p>Time left to decide: {{.TimeLeft}}</p>
<p>Request: <span class="mono">{{.RequestID}}</span></p>
</div>
{{if .Claims}}<div class="card unverified">
<h2>Structured claims (unverified)</h2>
<p>The caller supplied these values. Treat them as a claim.</p>
{{range .Claims}}<p class="mono"><bdi>{{.Key}}</bdi> = <bdi>{{.Value}}</bdi></p>{{end}}
</div>{{end}}
<div class="card unverified">
<h2>Unverified caller text</h2>
<p>The caller chose these values. Treat them as a claim.</p>
{{if not .Enrolled}}<p>Agent (self-reported): <bdi>{{.CallerAgent}}</bdi></p>{{end}}
<p>Reason (self-reported): <bdi>{{.Reason}}</bdi></p>
</div>
<form method="post" action="{{.CallbackURL}}">
<input type="hidden" name="request_id" value="{{.RequestID}}">
<input type="hidden" name="action_token" value="{{.ActionToken}}">
<input type="hidden" name="via" value="review">
<p><label>Token lifetime
<select name="ttl_seconds">
{{range .TTLOptions}}<option value="{{.Seconds}}">{{.Label}}</option>{{end}}
</select></label></p>
{{if not .TokenNumUses}}<p><label><input type="checkbox" name="force_single_use" value="true">
Force single use</label></p>{{end}}
<p>
<button type="submit" name="action" value="approve">Approve</button>
<button type="submit" name="action" value="deny">Deny</button>
</p>
</form>
</body></html>`))

var confirmationTemplate = template.Must(template.New("confirm").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{{.}}</title>` + reviewCSS + `</head><body>
<h1>{{.}}</h1>
<p>You can close this page.</p>
</body></html>`))

func confirmationPage(status int, word string) *logical.Response {
	var buf bytes.Buffer
	_ = confirmationTemplate.Execute(&buf, word)
	return htmlResponse(status, buf.String())
}

// ttlOptions lists lifetimes at or below the effective TTL.
// The reviewer can lower the lifetime. Never raise it.
func ttlOptions(effective time.Duration) []ttlOption {
	candidates := []time.Duration{
		effective, effective / 2, 5 * time.Minute, time.Minute,
	}
	seen := map[int64]bool{}
	var options []ttlOption
	for _, c := range candidates {
		seconds := int64(c.Seconds())
		if seconds <= 0 || c > effective || seen[seconds] {
			continue
		}
		seen[seconds] = true
		options = append(options, ttlOption{
			Seconds: seconds,
			Label:   (time.Duration(seconds) * time.Second).String(),
		})
	}
	sort.Slice(options, func(i, j int) bool {
		return options[i].Seconds > options[j].Seconds
	})
	return options
}

// handleReview renders one pending request. It never
// mutates state, so a link previewer can not approve.
func (b *backend) handleReview(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
	entry, decided := b.pending.lookupViewState(
		d.Get("id").(string), d.Get("view_token").(string))
	if decided {
		return confirmationPage(410, "Expired"), nil
	}
	if entry == nil {
		return confirmationPage(404, "Expired"), nil
	}
	now := time.Now()
	if !entry.expiresAt.IsZero() && now.After(entry.expiresAt) {
		return confirmationPage(410, "Expired"), nil
	}
	approvalReq := entry.request
	claims := make([]claimLine, 0, len(approvalReq.Claims))
	for key, value := range approvalReq.Claims {
		claims = append(claims, claimLine{Key: key, Value: value})
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].Key < claims[j].Key })
	reason := approvalReq.Caller.Reason
	if reason == "" {
		reason = "(no reason given)"
	}
	policies := strings.Join(approvalReq.Verified.GrantedPolicies, ", ")
	if policies == "" {
		policies = "none configured"
	}
	timeLeft := "unknown"
	if !entry.expiresAt.IsZero() {
		timeLeft = entry.expiresAt.Sub(now).Round(time.Second).String()
	}
	data := reviewPageData{
		RequestID:    entry.id,
		ActionToken:  entry.actionToken(),
		CallbackURL:  approvalReq.CallbackURL,
		Enrolled:     approvalReq.Verified.Enrolled,
		AgentID:      approvalReq.Verified.AgentID,
		RemoteAddr:   approvalReq.Verified.RemoteAddr,
		MountPoint:   approvalReq.Verified.MountPoint,
		ScopeTitle:   approvalReq.Verified.ScopeTitle,
		ScopeName:    approvalReq.Verified.ScopeName,
		ScopeSummary: approvalReq.Verified.ScopeDescription,
		Policies:     policies,
		TokenTTL:     approvalReq.Verified.TokenTTL.String(),
		TokenNumUses: approvalReq.Verified.TokenNumUses,
		SingleUse:    approvalReq.Verified.TokenNumUses == 1,
		TimeLeft:     timeLeft,
		Claims:       claims,
		Reason:       reason,
		CallerAgent:  approvalReq.Caller.AgentID,
		TTLOptions:   ttlOptions(approvalReq.Verified.TokenTTL),
	}
	var buf bytes.Buffer
	if err := reviewTemplate.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render review page: %w", err)
	}
	return htmlResponse(200, buf.String()), nil
}
