package plugin

// A scope profile is a named preset. It maps one friendly
// name to policies, time limits, a use limit, and required
// claims. Enrollment says which scopes an agent may request.
// The scope is the one authorization model with enrollment.

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	scopesStoragePrefix = "scopes/"
	maxScopeTitleLength = 128
	maxScopeDescLength  = 512
	maxScopeTTL         = 24 * time.Hour
	maxTokenNumUses     = 100
)

// scopeProfile is the stored scope record.
type scopeProfile struct {
	Name           string   `json:"name"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Policies       []string `json:"policies"`
	DefaultTTL     int64    `json:"default_ttl_seconds"`
	MaxTTL         int64    `json:"max_ttl_seconds"`
	TokenNumUses    int      `json:"token_num_uses"`
	NoDefaultPolicy bool     `json:"no_default_policy"`
	BindToSource    bool     `json:"bind_to_source"`
	RequiredClaims  []string `json:"required_claims"`
}

func (s *scopeProfile) defaultTTL() time.Duration {
	if s.DefaultTTL <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(s.DefaultTTL) * time.Second
}

func (s *scopeProfile) maxTTL() time.Duration {
	if s.MaxTTL <= 0 {
		return 15 * time.Minute
	}
	return time.Duration(s.MaxTTL) * time.Second
}

// effectiveTTL clamps a requested lifetime to the scope cap.
// A zero request uses the scope default.
func (s *scopeProfile) effectiveTTL(requested time.Duration) time.Duration {
	if requested <= 0 {
		return s.defaultTTL()
	}
	if requested > s.maxTTL() {
		return s.maxTTL()
	}
	return requested
}

// cleanScopeText cleans scope title and description
// text. It never truncates in silence. Text above the
// limit is an error. CRLF line endings are valid.
func cleanScopeText(raw string, max int) (string, error) {
	for _, r := range raw {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return "", fmt.Errorf("text must not contain control characters")
		}
	}
	out := collapseWhitespace(raw)
	if len([]rune(out)) > max {
		return "", fmt.Errorf("text must be at most %d characters", max)
	}
	return out, nil
}

func validateClaimKey(key string) error {
	if key == "" || len(key) > 32 {
		return fmt.Errorf("claim key %q must be 1 to 32 characters", key)
	}
	for _, r := range key {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_'
		if !ok {
			return fmt.Errorf("claim key %q may contain only lowercase letters, digits, and underscore", key)
		}
	}
	return nil
}

func (s *scopeProfile) validate() error {
	if strings.TrimSpace(s.Title) == "" {
		return fmt.Errorf("title is required")
	}
	if len(s.Policies) == 0 {
		return fmt.Errorf("policies is required")
	}
	if err := validateNameList("policies", s.Policies); err != nil {
		return err
	}
	if s.defaultTTL() > s.maxTTL() {
		return fmt.Errorf("default_ttl must not exceed max_ttl")
	}
	if s.maxTTL() > maxScopeTTL {
		return fmt.Errorf("max_ttl must not exceed %s", maxScopeTTL)
	}
	if s.TokenNumUses < 0 || s.TokenNumUses > maxTokenNumUses {
		return fmt.Errorf("token_num_uses must be 0 to %d", maxTokenNumUses)
	}
	if len(s.RequiredClaims) > 8 {
		return fmt.Errorf("required_claims must have at most 8 entries")
	}
	for _, key := range s.RequiredClaims {
		if err := validateClaimKey(key); err != nil {
			return err
		}
	}
	return nil
}

func (b *backend) loadScope(ctx context.Context, s logical.Storage, name string) (*scopeProfile, error) {
	entry, err := s.Get(ctx, scopesStoragePrefix+name)
	if err != nil || entry == nil {
		return nil, err
	}
	scope := &scopeProfile{}
	if err := entry.DecodeJSON(scope); err != nil {
		return nil, fmt.Errorf("decoding scope profile: %w", err)
	}
	return scope, nil
}

func pathScopes(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "scopes/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleScopeList,
				},
			},
			HelpSynopsis:    "List scope profiles.",
			HelpDescription: "Root capability required. Lists scope names.",
		},
		{
			Pattern: "scopes/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {Type: framework.TypeString, Description: "Scope name."},
				"title": {Type: framework.TypeString,
					Description: "Human-readable title for prompts. Required."},
				"description": {Type: framework.TypeString,
					Description: "Plain summary for the review page."},
				"policies": {Type: framework.TypeCommaStringSlice,
					Description: "Policies attached when approved. Required."},
				"default_ttl": {Type: framework.TypeDurationSecond,
					Description: "Default token lifetime in seconds. Default 300."},
				"max_ttl": {Type: framework.TypeDurationSecond,
					Description: "Hard token lifetime cap in seconds. Default 900."},
				"token_num_uses": {Type: framework.TypeInt,
					Description: "Token use limit. Zero means no limit. Each authenticated request uses one, including lookup-self."},
				"no_default_policy": {Type: framework.TypeBool,
					Description: "Set NoDefaultPolicy on issued tokens. True omits the default policy."},
				"bind_to_source": {Type: framework.TypeBool,
					Description: "Bind issued tokens to the login source address with BoundCIDRs."},
				"required_claims": {Type: framework.TypeCommaStringSlice,
					Description: "Claim keys each login must supply."},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.handleScopeRead},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.handleScopeWrite},
				logical.CreateOperation: &framework.PathOperation{Callback: b.handleScopeWrite},
				logical.DeleteOperation: &framework.PathOperation{Callback: b.handleScopeDelete},
			},
			HelpSynopsis:    "Manage one scope profile.",
			HelpDescription: "Root capability required.",
		},
	}
}

func (b *backend) handleScopeList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, scopesStoragePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(keys), nil
}

func scopeResponse(scope *scopeProfile) *logical.Response {
	return &logical.Response{Data: map[string]interface{}{
		"name":            scope.Name,
		"title":           scope.Title,
		"description":     scope.Description,
		"policies":        scope.Policies,
		"default_ttl":     int64(scope.defaultTTL().Seconds()),
		"max_ttl":         int64(scope.maxTTL().Seconds()),
		"token_num_uses":    scope.TokenNumUses,
		"no_default_policy": scope.NoDefaultPolicy,
		"bind_to_source":    scope.BindToSource,
		"required_claims":   scope.RequiredClaims,
	}}
}

func (b *backend) handleScopeRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	scope, err := b.loadScope(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if scope == nil {
		return nil, nil
	}
	return scopeResponse(scope), nil
}

func (b *backend) handleScopeWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Serialize the read, merge, and store steps.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	scope, err := b.loadScope(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if scope == nil {
		scope = &scopeProfile{Name: name}
	}
	if _, ok := d.Raw["title"]; ok {
		title, err := cleanScopeText(d.Get("title").(string), maxScopeTitleLength)
		if err != nil {
			return logical.ErrorResponse("title: " + err.Error()), nil
		}
		scope.Title = title
	}
	if _, ok := d.Raw["description"]; ok {
		desc, err := cleanScopeText(d.Get("description").(string), maxScopeDescLength)
		if err != nil {
			return logical.ErrorResponse("description: " + err.Error()), nil
		}
		scope.Description = desc
	}
	if _, ok := d.Raw["policies"]; ok {
		scope.Policies = d.Get("policies").([]string)
	}
	if _, ok := d.Raw["default_ttl"]; ok {
		scope.DefaultTTL = int64(d.Get("default_ttl").(int))
	}
	if _, ok := d.Raw["max_ttl"]; ok {
		scope.MaxTTL = int64(d.Get("max_ttl").(int))
	}
	if _, ok := d.Raw["token_num_uses"]; ok {
		scope.TokenNumUses = d.Get("token_num_uses").(int)
	}
	if _, ok := d.Raw["no_default_policy"]; ok {
		scope.NoDefaultPolicy = d.Get("no_default_policy").(bool)
	}
	if _, ok := d.Raw["bind_to_source"]; ok {
		scope.BindToSource = d.Get("bind_to_source").(bool)
	}
	if _, ok := d.Raw["required_claims"]; ok {
		scope.RequiredClaims = d.Get("required_claims").([]string)
	}
	if err := scope.validate(); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	entry, err := logical.StorageEntryJSON(scopesStoragePrefix+name, scope)
	if err != nil {
		return nil, err
	}
	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, err
	}
	return scopeResponse(scope), nil
}

func (b *backend) handleScopeDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Serialize with an in-flight scope write.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if err := req.Storage.Delete(ctx, scopesStoragePrefix+name); err != nil {
		return nil, err
	}
	return nil, nil
}
