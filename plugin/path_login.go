package plugin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// errNotConfigured is returned by login on a mount with no
// stored config. An error response, never a panic (#1).
var errNotConfigured = errors.New("approval mount is not configured: write auth/approval/config first")

// standbyForward refuses a request on a performance
// standby node. Pending state is in the memory of one
// node. The active node must handle the request.
func (b *backend) standbyForward() error {
	if sv := b.System(); sv != nil &&
		sv.ReplicationState().HasState(consts.ReplicationPerformanceStandby) {
		return logical.ErrPerfStandbyPleaseForward
	}
	return nil
}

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
			"requested_policies": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Optional subset of the policies this login may receive. Each entry must be in the scope policies, the enrolled allowlist, or the mount policies. Omit for the full set.",
			},
			"requested_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Requested token lifetime in seconds. A scope clamps it to max_ttl.",
			},
			"claims": {
				Type:        framework.TypeMap,
				Description: "Structured claim values. The bao CLI needs JSON for this map.",
			},
			"async": {
				Type:        framework.TypeBool,
				Description: "Return a request id and poll token at once. Poll the poll path for the decision.",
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
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
	// Pace the caller first, before any storage read or
	// authentication work. A refused login sends no
	// notification. Bad token attempts count too.
	remoteAddr := ""
	if req.Connection != nil {
		remoteAddr = normalizeRemoteAddr(req.Connection.RemoteAddr)
	}
	if !b.limiter.allow(remoteAddr) {
		return logical.ErrorResponse(
			"too many login requests: slow down and try again"), nil
	}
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
		id:         requestID,
		sourceAddr: remoteAddr,
		createdAt:  time.Now(),
		decision:   make(chan decision, 1),
		done:       make(chan struct{}),
		secret:     secret,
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
		b.limiter.refund(remoteAddr)
		if !b.limiter.allow("agent:" + agent.Name) {
			return logical.ErrorResponse(
				"too many login requests: slow down and try again"), nil
		}
		if len(agent.AllowedPolicies) == 0 && d.Get("scope").(string) == "" {
			return logical.ErrorResponse(
				"enrolled agent has no allowed_policies for a login without a scope"), nil
		}
	} else if cleanID, err := sanitizeAgentID(agentID); err == nil {
		// Spoof guard. An enrolled name must not enter
		// through the self-asserted flow. The approver
		// would see a trusted name with no proof.
		// Case must not dodge the guard. Enrolled bot-1
		// also blocks self-asserted Bot-1. The list is
		// admin-controlled and small by design.
		enrolled, err := b.enrolledNameFold(ctx, req.Storage, cleanID)
		if err != nil {
			return nil, err
		}
		if enrolled {
			return logical.ErrorResponse(agentAuthFailure), nil
		}
	}
	claims, err := parseClaims(d.Get("claims").(map[string]interface{}))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	requestedTTL := time.Duration(d.Get("requested_ttl").(int)) * time.Second
	if requestedTTL < 0 {
		return logical.ErrorResponse(
			"requested_ttl must not be negative"), nil
	}
	entry.requestedTTL = requestedTTL
	var scope *scopeProfile
	tokenTTL := cfg.tokenTTL()
	maxTTL := cfg.tokenTTL()
	numUses := 0
	if requestedTTL > 0 && requestedTTL < tokenTTL {
		// A caller may ask for a shorter life. The mount
		// lifetime stays the ceiling without a scope.
		tokenTTL = requestedTTL
	}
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
		tokenTTL = scope.effectiveTTL(requestedTTL)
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
	// Subsetting narrows the resolved ceiling. The ceiling
	// is the scope policies, else the enrolled allowlist,
	// else the mount policies. One model, not two (#18).
	// A request outside the ceiling fails here, before any
	// notification. The prompt shows the subset only.
	if requested := d.Get("requested_policies").([]string); len(requested) > 0 {
		subset, err := resolveRequestedPolicies(requested, grantedPolicies)
		if err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		grantedPolicies = subset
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
	if len(FormatPrompt(approvalReq)) > maxPromptBytes {
		return logical.ErrorResponse(
			fmt.Sprintf("approval prompt is too large: at most %d bytes", maxPromptBytes)), nil
	}
	entry.request = approvalReq
	entry.expiresAt = entry.createdAt.Add(cfg.approvalTimeout())
	metadata := map[string]string{
		"agent_id":         approvalReq.Caller.AgentID,
		"request_id":       requestID,
		"notifier_type":    cfg.effectiveNotifierType(),
		"granted_policies": strings.Join(grantedPolicies, ","),
	}
	if scope != nil {
		metadata["scope"] = scope.Name
	}
	for key, value := range claims {
		metadata["claim_"+key] = value
	}
	authTemplate := &logical.Auth{
		Policies:    grantedPolicies,
		TTL:         tokenTTL,
		MaxTTL:      maxTTL,
		NumUses:     numUses,
		Renewable:   false,
		DisplayName: approvalReq.Caller.AgentID,
		Metadata:    metadata,
		// A batch token ignores the use limit. A service
		// token honors it, so the prompt is true.
		TokenType: logical.TokenTypeService,
	}
	if scope != nil {
		authTemplate.NoDefaultPolicy = scope.NoDefaultPolicy
	}
	if cfg.BindToSource || (scope != nil && scope.BindToSource) {
		if err := bindAuthToSource(authTemplate, remoteAddr); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if agent != nil {
		// The alias ties this token to one identity
		// entity. An operator can revoke each token
		// for this agent in one operation.
		metadata["enrolled"] = "true"
		authTemplate.Alias = &logical.Alias{Name: agent.Name}
	}
	entry.authTemplate = authTemplate
	if agent != nil {
		entry.enrolledName = agent.Name
		entry.enrolledTokenHash = agent.TokenHash
		entry.agentName = agent.Name
	}
	if scope != nil {
		entry.scopeName = scope.Name
	}
	entry.state = "pending"
	notifier, err := b.newNotifier(cfg)
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	entry.agentID = approvalReq.Caller.AgentID
	entry.notifierType = cfg.effectiveNotifierType()
	entry.async = d.Get("async").(bool)
	if !b.pending.addBounded(entry, cfg.maxPending()) {
		// Full store or id collision. Refuse with a clear
		// error. Send no notification. Evict nothing.
		return logical.ErrorResponse(
			"too many pending approval requests: try again later"), nil
	}
	if err := notifier.Send(ctx, approvalReq); err != nil {
		b.pending.remove(requestID)
		b.Logger().Error("send approval request failed",
			"request_id", requestID, "error", err.Error())
		return logical.ErrorResponse("send approval request failed"), nil
	}
	b.logApprovalEvent("request",
		"request_id", requestID,
		"source_addr", approvalReq.Verified.RemoteAddr,
		"agent_id", approvalReq.Caller.AgentID,
		"enrolled", approvalReq.Verified.Enrolled,
		"scope", approvalReq.Verified.ScopeName,
		"async", entry.async,
		"notifier", entry.notifierType)
	if d.Get("async").(bool) {
		// The entry stays in the bounded store. A watcher
		// records the outcome. Poll collects it one time.
		go b.watchAsync(entry)
		left := time.Until(entry.expiresAt)
		if left < 0 {
			left = 0
		}
		return &logical.Response{Data: map[string]interface{}{
			"request_id":         requestID,
			"poll_token":         entry.pollToken(),
			"status":             "pending",
			"expires_in_seconds": int64(left.Seconds()),
		}}, nil
	}
	// Always remove the entry on the synchronous path.
	defer b.pending.remove(requestID)

	timer := time.NewTimer(time.Until(entry.expiresAt))
	defer timer.Stop()
	// process turns one recorded decision into a response.
	process := func(dec decision) (*logical.Response, error) {
		if !dec.approved {
			return nil, logical.ErrPermissionDenied
		}
		// The agent record and policy sources may have
		// changed in the wait. Recompute the permitted
		// policies and stop the mint on a mismatch.
		if err := b.recheckIssuance(ctx, req.Storage,
			entry, authTemplate); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		return &logical.Response{Auth: applyDecision(authTemplate, dec)}, nil
	}
	select {
	case dec := <-entry.decision:
		return process(dec)
	case <-timer.C:
		// The store lock picks between the timeout and a
		// decision that arrived at the same time.
		if b.pending.expireIfUndecided(requestID) {
			b.logApprovalEvent("expiry",
				"request_id", requestID,
				"source_addr", remoteAddr,
				"reason", "timeout")
			return logical.ErrorResponse(
				"approval request timed out"), nil
		}
		return process(<-entry.decision)
	case <-b.ctx.Done():
		if b.pending.expireIfUndecided(requestID) {
			b.logApprovalEvent("expiry",
				"request_id", requestID,
				"source_addr", remoteAddr,
				"reason", "shutdown")
			return logical.ErrorResponse(
				"approval request canceled: plugin is shutting down"), nil
		}
		return process(<-entry.decision)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// maxRequestedPolicies bounds one subset request.
const maxRequestedPolicies = 32

// resolveRequestedPolicies checks a requested subset
// against the resolved ceiling. Each entry must be in the
// ceiling. Duplicates collapse. Order is kept.
func resolveRequestedPolicies(requested, ceiling []string) ([]string, error) {
	if len(requested) > maxRequestedPolicies {
		return nil, fmt.Errorf(
			"requested_policies has more than %d entries", maxRequestedPolicies)
	}
	allowed := make(map[string]bool, len(ceiling))
	for _, policy := range ceiling {
		allowed[policy] = true
	}
	seen := map[string]bool{}
	subset := []string{}
	for _, policy := range requested {
		policy = strings.TrimSpace(policy)
		if policy == "" || len(policy) > 128 {
			return nil, errors.New(
				"requested_policies entries must be non-empty policy names")
		}
		if !allowed[policy] {
			return nil, fmt.Errorf(
				"requested policy %q is not in the allowed set for this login", policy)
		}
		if !seen[policy] {
			seen[policy] = true
			subset = append(subset, policy)
		}
	}
	if len(subset) == 0 {
		return nil, errors.New("requested_policies must not be empty")
	}
	return subset, nil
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
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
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
	sourceAddr := ""
	if req.Connection != nil {
		sourceAddr = normalizeRemoteAddr(req.Connection.RemoteAddr)
	}
	viaName := "direct"
	if viaReview {
		viaName = "review"
	}
	b.logApprovalEvent("decision",
		"request_id", requestID,
		"action", d.Get("action").(string),
		"source_addr", sourceAddr,
		"via", viaName)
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

// applyDecision clones an auth template and applies
// reviewer down-scoping. Overrides only lower limits.
func applyDecision(template *logical.Auth, dec decision) *logical.Auth {
	auth := *template
	auth.Policies = append([]string{}, template.Policies...)
	auth.Metadata = map[string]string{}
	for key, value := range template.Metadata {
		auth.Metadata[key] = value
	}
	if template.Alias != nil {
		auth.Alias = &logical.Alias{Name: template.Alias.Name}
	}
	if dec.ttlOverride > 0 && dec.ttlOverride < auth.TTL {
		auth.TTL = dec.ttlOverride
	}
	if dec.forceSingleUse && auth.NumUses == 0 {
		auth.NumUses = 1
	}
	return &auth
}

// pollCollectGrace bounds how long a terminal async entry
// waits for collection. The pending cap bounds the count.
const pollCollectGrace = 5 * time.Minute

// watchAsync records the timeout of one async login and
// keeps the entry for poll collection. A decision records
// its own state under the store lock, so the timeout can
// not overwrite it. The pending lifetime is the approval
// timeout. Polling never extends it.
func (b *backend) watchAsync(entry *pendingEntry) {
	timer := time.NewTimer(time.Until(entry.expiresAt))
	defer timer.Stop()
	select {
	case <-entry.decision:
	case <-timer.C:
		if b.pending.expireIfUndecided(entry.id) {
			b.logApprovalEvent("expiry",
				"request_id", entry.id,
				"source_addr", entry.request.Verified.RemoteAddr,
				"reason", "timeout")
		}
	case <-b.ctx.Done():
		if b.pending.expireIfUndecided(entry.id) {
			b.logApprovalEvent("expiry",
				"request_id", entry.id,
				"source_addr", entry.request.Verified.RemoteAddr,
				"reason", "shutdown")
		}
	case <-entry.done:
		return
	}
	grace := time.NewTimer(pollCollectGrace)
	defer grace.Stop()
	select {
	case <-grace.C:
		b.pending.remove(entry.id)
	case <-b.ctx.Done():
		b.pending.remove(entry.id)
	case <-entry.done:
	}
}

func pathPoll(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "poll",
		Fields: map[string]*framework.FieldSchema{
			"request_id": {Type: framework.TypeString,
				Description: "Async login request identifier."},
			"poll_token": {Type: framework.TypeString,
				Description: "Per-request poll capability token."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.handlePoll},
			logical.CreateOperation: &framework.PathOperation{Callback: b.handlePoll},
		},
		HelpSynopsis:    "Poll one async login for its decision.",
		HelpDescription: "Unauthenticated. The poll token gates collection. A terminal result collects one time only.",
	}
}

// handlePoll returns pending, or one terminal result.
// An unknown id polls as expired. No internals leak.
func (b *backend) handlePoll(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
	result := b.pending.collectPoll(
		d.Get("request_id").(string), d.Get("poll_token").(string))
	if result.found && !result.tokenOK {
		return logical.ErrorResponse("poll token refused"), nil
	}
	if !result.found {
		return &logical.Response{Data: map[string]interface{}{
			"status": "expired"}}, nil
	}
	resp := &logical.Response{Data: map[string]interface{}{
		"status": result.state}}
	if result.state == "expired" && result.expiredNow {
		b.logApprovalEvent("expiry",
			"request_id", d.Get("request_id").(string),
			"source_addr", result.sourceAddr,
			"reason", "timeout")
	}
	if result.state == "approved" {
		// Approval may predate an agent disable, delete,
		// rotation, or policy change. Recheck before
		// the mint.
		if err := b.recheckIssuance(ctx, req.Storage,
			result.entry, result.auth); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
		resp.Auth = result.auth
	}
	return resp, nil
}

// recheckIssuance reloads the token controls at issuance.
// The agent record must exist, stay enabled, and keep the
// token hash from login time. Each approved policy must
// stay in the set that the mount, agent, or scope permits
// now. The lifetime, use limit, default policy option,
// source binding, and enrollment controls must stay equal.
func (b *backend) recheckIssuance(ctx context.Context, s logical.Storage, entry *pendingEntry, approved *logical.Auth) error {
	if entry == nil || approved == nil {
		return errors.New("issuance state is missing: token refused")
	}
	cfg, err := b.loadConfig(ctx, s)
	if err != nil {
		return err
	}
	if cfg == nil {
		return errors.New(
			"approval mount is no longer configured: token refused")
	}
	var agent *enrolledAgent
	var scope *scopeProfile
	if entry.enrolledName != "" {
		agent, err = b.loadAgent(ctx, s, entry.enrolledName)
		if err != nil {
			return err
		}
		if agent == nil || agent.Disabled ||
			subtle.ConstantTimeCompare(
				[]byte(agent.TokenHash), []byte(entry.enrolledTokenHash)) != 1 {
			return errors.New(
				"enrolled agent changed since approval: token refused")
		}
		if entry.scopeName != "" {
			if !containsName(agent.AllowedScopes, entry.scopeName) {
				return errors.New(
					"approved scope changed since approval: token refused")
			}
			scope, err = b.loadScope(ctx, s, entry.scopeName)
			if err != nil {
				return err
			}
			if scope == nil {
				return errors.New(
					"approved scope changed since approval: token refused")
			}
		}
	} else {
		if cfg.RequireEnrollment {
			return errors.New(
				"enrollment is now required: token refused")
		}
		enrolled, err := b.enrolledNameFold(ctx, s, entry.request.Caller.AgentID)
		if err != nil {
			return err
		}
		if enrolled {
			return errors.New(
				"agent name is now enrolled: token refused")
		}
	}
	permitted := cfg.TokenPolicies
	tokenTTL := cfg.tokenTTL()
	maxTTL := cfg.tokenTTL()
	numUses := 0
	noDefaultPolicy := false
	bindToSource := cfg.BindToSource
	if entry.requestedTTL > 0 && entry.requestedTTL < tokenTTL {
		tokenTTL = entry.requestedTTL
	}
	if agent != nil {
		if scope != nil {
			permitted = scope.Policies
			tokenTTL = scope.effectiveTTL(entry.requestedTTL)
			maxTTL = scope.maxTTL()
			numUses = scope.TokenNumUses
			noDefaultPolicy = scope.NoDefaultPolicy
			bindToSource = cfg.BindToSource || scope.BindToSource
			for _, key := range scope.RequiredClaims {
				if entry.request.Claims[key] == "" {
					return errors.New(
						"approved required claims changed since approval: token refused")
				}
			}
		} else {
			permitted = agent.AllowedPolicies
		}
	}
	for _, policy := range approved.Policies {
		if !containsName(permitted, policy) {
			return errors.New(
				"approved policies changed since approval: token refused")
		}
	}
	if approved.TTL != tokenTTL || approved.MaxTTL != maxTTL ||
		approved.NumUses != numUses {
		return errors.New(
			"approved token limits changed since approval: token refused")
	}
	if approved.NoDefaultPolicy != noDefaultPolicy {
		return errors.New(
			"approved default policy changed since approval: token refused")
	}
	if (len(approved.BoundCIDRs) > 0) != bindToSource {
		return errors.New(
			"approved source binding changed since approval: token refused")
	}
	return nil
}

// enrolledNameFold reports whether an enrolled agent
// name matches id without regard to letter case. It
// lists agent names. It loads no agent record.
func (b *backend) enrolledNameFold(ctx context.Context, s logical.Storage, id string) (bool, error) {
	keys, err := s.List(ctx, agentsStoragePrefix)
	if err != nil {
		return false, err
	}
	for _, key := range keys {
		if strings.EqualFold(key, id) {
			return true, nil
		}
	}
	return false, nil
}
