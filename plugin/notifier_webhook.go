package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// A webhook is an HTTP endpoint that receives a JSON body.
// This provider posts one approval request as JSON.
// A bridge program can turn the JSON into a chat message.
// The bridge posts the approve or deny body to the callback URL.
//
// Config keys, in the opaque notifier_config map:
//   - webhook_url: endpoint URL. Required.
//   - webhook_token: optional bearer token. It is a secret.
//     The provider sends it in the Authorization header only.
//     It never puts the token in the JSON body.
func init() {
	err := RegisterNotifierWithSecrets("webhook", newWebhookNotifier,
		[]string{"webhook_token", "webhook_url"})
	if err != nil {
		panic(err)
	}
}

type webhookNotifier struct {
	endpoint string
	token    string
	client   *http.Client
}

func newWebhookNotifier(deps NotifierDeps) (Notifier, error) {
	cfg := deps.Config
	endpoint := configString(cfg, "webhook_url")
	if endpoint == "" {
		return nil, fmt.Errorf("webhook_url is required")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("webhook_url must be an http or https URL with a host")
	}
	if err := requireHTTPSURL(parsed, "webhook_url"); err != nil {
		return nil, err
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("webhook_url must not contain a query or fragment")
	}
	client := deps.HTTPClient
	if client == nil {
		// The backend supplies the cached client from #14.
		// This fallback keeps a bounded timeout in tests.
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &webhookNotifier{
		endpoint: endpoint,
		token:    configString(cfg, "webhook_token"),
		client:   client,
	}, nil
}

// webhookPayload is the JSON body for the bridge program.
// Verified facts and caller text stay in separate objects.
// The prompt text marks caller text as unverified.
// The approve and deny bodies carry the capability tokens.
// The bridge must treat the whole body as secret.
type webhookPayload struct {
	RequestID   string                 `json:"request_id"`
	CallbackURL string                 `json:"callback_url"`
	ReviewURL   string                 `json:"review_url,omitempty"`
	Prompt      string                 `json:"prompt"`
	Verified    webhookVerified        `json:"verified"`
	Caller      webhookCaller          `json:"caller"`
	Claims      map[string]string      `json:"claims,omitempty"`
	ApproveBody map[string]interface{} `json:"approve_body,omitempty"`
	DenyBody    map[string]interface{} `json:"deny_body,omitempty"`
}

type webhookVerified struct {
	MountPoint       string   `json:"mount_point"`
	GrantedPolicies  []string `json:"granted_policies"`
	TokenTTLSeconds  int64    `json:"token_ttl_seconds"`
	RemoteAddr       string   `json:"remote_addr"`
	Enrolled         bool     `json:"enrolled"`
	IdentityPolicies bool     `json:"identity_policies_apply,omitempty"`
	AgentID          string   `json:"agent_id,omitempty"`
	ScopeName        string   `json:"scope_name,omitempty"`
	ScopeTitle       string   `json:"scope_title,omitempty"`
	ScopeDescription string   `json:"scope_description,omitempty"`
	TokenNumUses     int      `json:"token_num_uses,omitempty"`
}

type webhookCaller struct {
	AgentID string `json:"agent_id"`
	Reason  string `json:"reason"`
}

// Send posts one approval request to the webhook endpoint.
// It never puts the webhook token in the body.
// A non-2xx response is an error, never a hang.
func (w *webhookNotifier) Send(ctx context.Context, req ApprovalRequest) error {
	policies := req.Verified.GrantedPolicies
	if policies == nil {
		policies = []string{}
	}
	approveBody, denyBody := req.ApproveBody, req.DenyBody
	if req.DisableDirectActions {
		approveBody, denyBody = nil, nil
	}
	payload, err := json.Marshal(webhookPayload{
		RequestID:   req.RequestID,
		CallbackURL: req.CallbackURL,
		ReviewURL:   req.ReviewURL,
		Prompt:      FormatPrompt(req),
		Verified: webhookVerified{
			MountPoint:       req.Verified.MountPoint,
			GrantedPolicies:  policies,
			TokenTTLSeconds:  int64(req.Verified.TokenTTL / time.Second),
			RemoteAddr:       req.Verified.RemoteAddr,
			Enrolled:         req.Verified.Enrolled,
			IdentityPolicies: req.Verified.Enrolled,
			AgentID:          req.Verified.AgentID,
			ScopeName:        req.Verified.ScopeName,
			ScopeTitle:       req.Verified.ScopeTitle,
			ScopeDescription: req.Verified.ScopeDescription,
			TokenNumUses:     req.Verified.TokenNumUses,
		},
		Claims: req.Claims,
		Caller: webhookCaller{
			AgentID: req.Caller.AgentID,
			Reason:  req.Caller.Reason,
		},
		ApproveBody: approveBody,
		DenyBody:    denyBody,
	})
	if err != nil {
		return fmt.Errorf("encoding webhook payload: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		w.endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("building webhook request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if w.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+w.token)
	}
	resp, err := w.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("posting to webhook: %w", err)
	}
	defer resp.Body.Close()
	// Read a bounded amount. The body is only for the error text.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook post failed with status %s: %s",
			resp.Status, strings.TrimSpace(string(body)))
	}
	return nil
}
