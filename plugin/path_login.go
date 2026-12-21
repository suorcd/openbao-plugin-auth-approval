package plugin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// errNotConfigured is returned by login on a mount with no
// stored config. An error response, never a panic (#1).
var errNotConfigured = errors.New("approval mount is not configured: write auth/approval/config first")

func pathLogin(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "login",
		Fields: map[string]*framework.FieldSchema{
			"agent_id": {
				Type:        framework.TypeString,
				Description: "Agent identifier. Self-asserted unless enrollment is required.",
			},
			"agent_token": {
				Type:        framework.TypeString,
				Description: "Enrollment token for agent_id. Required when require_enrollment is true. Always checked when presented.",
			},
			"scope": {
				Type:        framework.TypeString,
				Description: "Scope profile name. Requires enrolled identity and an allowed_scopes grant.",
			},
			"requested_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Requested token lifetime in seconds. A scope clamps it to max_ttl.",
			},
			"claims": {
				Type:        framework.TypeMap,
				Description: "Structured claim values. The bao CLI needs JSON for this map.",
			},
			"reason": {
				Type:        framework.TypeString,
				Description: "Caller-supplied justification shown to the approver, sanitized and labeled unverified (#15).",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleLogin,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.handleLogin,
			},
		},
		HelpSynopsis:    "Request human approval for a token.",
		HelpDescription: "Unauthenticated. The request waits for a human decision on the callback path, a timeout, or a disconnect.",
	}
}

// newRequestID returns a 256-bit random request identifier.
// It uses URL-safe base64 with no padding.
func newRequestID() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate request id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// newRequestSecret returns a 256-bit per-request secret.
// Capability tokens derive from this secret by HMAC label.
// The raw secret never leaves this process.
func newRequestSecret() ([]byte, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate request secret: %w", err)
	}
	return buf, nil
}

// callbackURL builds the callback URL for one mount.
// The base is the public base URL of the OpenBao server.
// The result adds "/v1/", the mount point, and "callback".
func callbackURL(cfg *mountConfig, mountPoint string) (string, error) {
	return mountURL(cfg, mountPoint, "callback")
}

// mountURL builds one mount endpoint URL from the base URL.
func mountURL(cfg *mountConfig, mountPoint, suffix string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.CallbackBaseURL), "/")
	if base == "" {
		return "", errors.New("callback_base_url is not configured: write auth/approval/config first")
	}
	if mountPoint == "" {
		mountPoint = "auth/approval/"
	}
	return base + "/v1/" + strings.Trim(mountPoint, "/") + "/" + suffix, nil
}

func (b *backend) handleLogin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse(errNotConfigured.Error()), nil
	}
	cbURL, err := callbackURL(cfg, req.MountPoint)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	requestID, err := newRequestID()
	if err != nil {
		return nil, err
	}
	secret, err := newRequestSecret()
	if err != nil {
		return nil, err
	}
	entry := &pendingEntry{
		id:        requestID,
		createdAt: time.Now(),
		decision:  make(chan decision, 1),
		secret:    secret,
	}
	actionToken := entry.actionToken()
	approveBody := map[string]interface{}{
		"request_id":   requestID,
		"action":       "approve",
		"action_token": actionToken,
	}
	denyBody := map[string]interface{}{
		"request_id":   requestID,
		"action":       "deny",
		"action_token": actionToken,
	}
	agentID := d.Get("agent_id").(string)
	presentedToken := d.Get("agent_token").(string)
	var agent *enrolledAgent
	if cfg.RequireEnrollment || presentedToken != "" {
		// Enrollment is opt-in per mount. A presented
		// token is always checked, so a bad token can
		// not fall back to the self-asserted flow.
		cleanID, err := sanitizeAgentID(agentID)
		if err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		agent, err = b.authenticateAgent(ctx, req.Storage, cleanID, presentedToken)
		if err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		if len(agent.AllowedPolicies) == 0 && d.Get("scope").(string) == "" {
			return logical.ErrorResponse(
				"enrolled agent has no allowed_policies for a login without a scope"), nil
		}
	}
	claims, err := parseClaims(d.Get("claims").(map[string]interface{}))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	var scope *scopeProfile
	tokenTTL := cfg.tokenTTL()
	maxTTL := cfg.tokenTTL()
	numUses := 0
	if scopeName := d.Get("scope").(string); scopeName != "" {
		if agent == nil {
			return logical.ErrorResponse(
				"scope login requires enrolled identity"), nil
		}
		if !containsName(agent.AllowedScopes, scopeName) {
			return logical.ErrorResponse(
				"agent may not request this scope"), nil
		}
		scope, err = b.loadScope(ctx, req.Storage, scopeName)
		if err != nil {
			return nil, err
		}
		if scope == nil {
			return logical.ErrorResponse("scope not found"), nil
		}
		for _, key := range scope.RequiredClaims {
			if claims[key] == "" {
				return logical.ErrorResponse(
					"missing required claim: " + key), nil
			}
		}
		requested := time.Duration(d.Get("requested_ttl").(int)) * time.Second
		tokenTTL = scope.effectiveTTL(requested)
		maxTTL = scope.maxTTL()
		numUses = scope.TokenNumUses
	}
	approvalReq, err := buildApprovalRequest(cfg, req, requestID,
		agentID, d.Get("reason").(string),
		cbURL, approveBody, denyBody)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	grantedPolicies := append([]string{}, cfg.TokenPolicies...)
	if agent != nil {
		grantedPolicies = append([]string{}, agent.AllowedPolicies...)
		approvalReq.Verified.Enrolled = true
		approvalReq.Verified.AgentID = agent.Name
	}
	if scope != nil {
		grantedPolicies = append([]string{}, scope.Policies...)
		approvalReq.Verified.ScopeName = scope.Name
		approvalReq.Verified.ScopeTitle = scope.Title
		approvalReq.Verified.ScopeDescription = scope.Description
		approvalReq.Verified.TokenNumUses = numUses
	}
	approvalReq.Verified.GrantedPolicies = grantedPolicies
	approvalReq.Verified.TokenTTL = tokenTTL
	approvalReq.Claims = claims
	reviewBase, err := mountURL(cfg, req.MountPoint, "review/"+requestID)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	approvalReq.ReviewURL = reviewBase + "?view_token=" + entry.viewToken()
	approvalReq.DisableDirectActions = cfg.RequireReview
	entry.request = approvalReq
	entry.expiresAt = entry.createdAt.Add(cfg.approvalTimeout())
	// Pace the caller before any cost. A refused login
	// sends no notification.
	if !b.limiter.allow(approvalReq.Verified.RemoteAddr) {
		return logical.ErrorResponse(
			"too many login requests: slow down and try again"), nil
	}
	notifier, err := b.newNotifier(cfg)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	entry.agentID = approvalReq.Caller.AgentID
	if !b.pending.addBounded(entry, cfg.maxPending()) {
		// Full store or id collision. Refuse with a clear
		// error. Send no notification. Evict nothing.
		return logical.ErrorResponse(
			"too many pending approval requests: try again later"), nil
	}
	// Always remove the entry. A decision consumes it first.
	// Remove is safe after a decision.
	defer b.pending.remove(requestID)

	if err := notifier.Send(ctx, approvalReq); err != nil {
		return logical.ErrorResponse(
			fmt.Sprintf("send approval request: %v", err)), nil
	}

	timer := time.NewTimer(cfg.approvalTimeout())
	defer timer.Stop()
	select {
	case dec := <-entry.decision:
		if !dec.approved {
			return nil, logical.ErrPermissionDenied
		}
		metadata := map[string]string{
			"agent_id":         approvalReq.Caller.AgentID,
			"request_id":       requestID,
			"notifier_type":    cfg.effectiveNotifierType(),
			"granted_policies": strings.Join(grantedPolicies, ","),
		}
		if dec.ttlOverride > 0 && dec.ttlOverride < tokenTTL {
			tokenTTL = dec.ttlOverride
		}
		if dec.forceSingleUse {
			numUses = 1
		}
		if scope != nil {
			metadata["scope"] = scope.Name
		}
		for key, value := range claims {
			metadata["claim_"+key] = value
		}
		auth := &logical.Auth{
			Policies:    grantedPolicies,
			TTL:         tokenTTL,
			MaxTTL:      maxTTL,
			NumUses:     numUses,
			Renewable:   false,
			DisplayName: approvalReq.Caller.AgentID,
			Metadata:    metadata,
		}
		if agent != nil {
			// The alias ties this token to one identity
			// entity. An operator can revoke each token
			// for this agent in one operation.
			metadata["enrolled"] = "true"
			auth.Alias = &logical.Alias{Name: agent.Name}
		}
		return &logical.Response{Auth: auth}, nil
	case <-timer.C:
		return logical.ErrorResponse(
			"approval request timed out"), nil
	case <-b.ctx.Done():
		return logical.ErrorResponse(
			"approval request canceled: plugin is shutting down"), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func pathCallback(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "callback",
		Fields: map[string]*framework.FieldSchema{
			"request_id": {
				Type:        framework.TypeString,
				Description: "Pending request identifier.",
			},
			"action": {
				Type:        framework.TypeString,
				Description: "approve or deny.",
			},
			"action_token": {
				Type:        framework.TypeString,
				Description: "Per-request capability token from the notification.",
			},
			"via": {
				Type:        framework.TypeString,
				Description: "Set to review by the review page form. The reply is then an HTML confirmation page.",
			},
			"ttl_seconds": {
				Type:        framework.TypeDurationSecond,
				Description: "Reviewer lifetime override in seconds. It can only lower the resolved lifetime.",
			},
			"force_single_use": {
				Type:        framework.TypeBool,
				Description: "Reviewer flag to force a one-use token.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleCallback,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.handleCallback,
			},
		},
		HelpSynopsis:    "Approve or deny a pending login.",
		HelpDescription: "Unauthenticated. The per-request capability token authenticates the decision. A valid decision consumes the pending request one time only.",
	}
}

func (b *backend) handleCallback(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	requestID := d.Get("request_id").(string)
	var approved bool
	switch d.Get("action").(string) {
	case "approve":
		approved = true
	case "deny":
		approved = false
	default:
		return logical.ErrorResponse(
			"action must be approve or deny"), nil
	}
	viaReview := d.Get("via").(string) == "review"
	dec := decision{
		approved:       approved,
		ttlOverride:    time.Duration(d.Get("ttl_seconds").(int)) * time.Second,
		forceSingleUse: d.Get("force_single_use").(bool),
	}
	// A bad token and an unknown id return the same error.
	// A bad token leaves the entry alive for the approver.
	if !b.pending.decideVerifiedDecision(requestID,
		d.Get("action_token").(string), dec) {
		if viaReview {
			return confirmationPage(410, "Expired"), nil
		}
		return logical.ErrorResponse("request not found"), nil
	}
	if viaReview {
		if approved {
			return confirmationPage(200, "Approved"), nil
		}
		return confirmationPage(200, "Denied"), nil
	}
	return &logical.Response{
		Data: map[string]interface{}{"status": "recorded"},
	}, nil
}
