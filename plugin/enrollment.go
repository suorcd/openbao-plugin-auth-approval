package plugin

// Enrollment binds one agent name to a secret token and to
// policy and scope allowlists. An allowlist is a list of
// values that the server permits. The login path checks the
// token before it sends any notification. The stored record
// holds only a hash of the token. A hash is a one-way digest.
// The raw token never stays in storage.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"slices"
)

const (
	agentsStoragePrefix = "agents/"
	maxAllowlistEntries = 32
	maxPolicyNameLength = 128
	agentAuthFailure    = "agent authentication failed"
)

// enrolledAgent is the stored enrollment record for one agent.
// AllowedScopes is stored from day one. Scope profiles in
// #19 read it. One authorization model covers #13 and #19.
type enrolledAgent struct {
	Name            string   `json:"name"`
	TokenHash       string   `json:"token_hash"`
	AllowedPolicies []string `json:"allowed_policies"`
	AllowedScopes   []string `json:"allowed_scopes"`
	Disabled        bool     `json:"disabled"`
}

func hashEnrollmentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// tokenMatchesHash compares a presented token with a stored
// hash in constant time.
func (a *enrolledAgent) tokenMatchesHash(presented string) bool {
	if a == nil || presented == "" || a.TokenHash == "" {
		return false
	}
	got := hashEnrollmentToken(presented)
	return subtle.ConstantTimeCompare([]byte(a.TokenHash), []byte(got)) == 1
}

func validateNameList(kind string, values []string) error {
	if len(values) > maxAllowlistEntries {
		return fmt.Errorf("%s must have at most %d entries", kind, maxAllowlistEntries)
	}
	for _, v := range values {
		if v == "" || len(v) > maxPolicyNameLength {
			return fmt.Errorf("%s entry %q is empty or too long", kind, v)
		}
		for _, r := range v {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '.' || r == '_' ||
				r == '-' || r == '/'
			if !ok {
				return fmt.Errorf("%s entry %q has a bad character", kind, v)
			}
		}
	}
	return nil
}

func (b *backend) loadAgent(ctx context.Context, s logical.Storage, name string) (*enrolledAgent, error) {
	entry, err := s.Get(ctx, agentsStoragePrefix+name)
	if err != nil || entry == nil {
		return nil, err
	}
	agent := &enrolledAgent{}
	if err := entry.DecodeJSON(agent); err != nil {
		return nil, fmt.Errorf("decoding enrolled agent: %w", err)
	}
	return agent, nil
}

func (b *backend) storeAgent(ctx context.Context, s logical.Storage, agent *enrolledAgent) error {
	entry, err := logical.StorageEntryJSON(agentsStoragePrefix+agent.Name, agent)
	if err != nil {
		return err
	}
	return s.Put(ctx, entry)
}

func pathAgents(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "agents/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handleAgentList,
				},
			},
			HelpSynopsis:    "List enrolled agents.",
			HelpDescription: "Root capability required. Lists enrolled agent names.",
		},
		{
			Pattern: "agents/" + framework.GenericNameRegex("name"),
			Fields: map[string]*framework.FieldSchema{
				"name": {
					Type:        framework.TypeString,
					Description: "Enrolled agent name.",
				},
				"allowed_policies": {
					Type:        framework.TypeCommaStringSlice,
					Description: "Policies this agent may receive on approval.",
				},
				"allowed_scopes": {
					Type:        framework.TypeCommaStringSlice,
					Description: "Scope profiles this agent may request (#19).",
				},
				"enrollment_token": {
					Type:        framework.TypeString,
					Description: "Secret token for this agent. Write-only. Omit on create to generate one. Omit on update to keep the current token.",
				},
				"disabled": {
					Type:        framework.TypeBool,
					Description: "Disabled agents cannot log in.",
				},
				"rotate_token": {
					Type:        framework.TypeBool,
					Description: "Generate a fresh enrollment token on the server. The write returns it one time. The old token stops work at once.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handleAgentRead,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.handleAgentWrite,
				},
				logical.CreateOperation: &framework.PathOperation{
					Callback: b.handleAgentWrite,
				},
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.handleAgentDelete,
				},
			},
			HelpSynopsis:    "Manage one enrolled agent.",
			HelpDescription: "Root capability required. Reads never return the enrollment token or its hash.",
		},
	}
}

func (b *backend) handleAgentList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	keys, err := req.Storage.List(ctx, agentsStoragePrefix)
	if err != nil {
		return nil, err
	}
	return logical.ListResponse(keys), nil
}

func agentResponse(agent *enrolledAgent) *logical.Response {
	return &logical.Response{Data: map[string]interface{}{
		"name":                 agent.Name,
		"allowed_policies":     agent.AllowedPolicies,
		"allowed_scopes":       agent.AllowedScopes,
		"disabled":             agent.Disabled,
		"enrollment_token_set": agent.TokenHash != "",
	}}
}

func (b *backend) handleAgentRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	agent, err := b.loadAgent(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if agent == nil {
		return nil, nil
	}
	return agentResponse(agent), nil
}

func (b *backend) handleAgentWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Serialize the read, merge, and store steps.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	agent, err := b.loadAgent(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	isNew := agent == nil
	if isNew {
		fold, err := b.enrolledNameFold(ctx, req.Storage, name)
		if err != nil {
			return nil, err
		}
		if fold {
			return logical.ErrorResponse(
				"agent name conflicts with an enrolled agent by letter case"), nil
		}
		agent = &enrolledAgent{Name: name}
	}
	if _, ok := d.Raw["allowed_policies"]; ok {
		agent.AllowedPolicies = d.Get("allowed_policies").([]string)
	}
	if _, ok := d.Raw["allowed_scopes"]; ok {
		agent.AllowedScopes = d.Get("allowed_scopes").([]string)
	}
	if _, ok := d.Raw["disabled"]; ok {
		agent.Disabled = d.Get("disabled").(bool)
	}
	if err := validateNameList("allowed_policies", agent.AllowedPolicies); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if err := validateNameList("allowed_scopes", agent.AllowedScopes); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if len(agent.AllowedPolicies) == 0 && len(agent.AllowedScopes) == 0 {
		return logical.ErrorResponse(
			"allowed_policies or allowed_scopes must not be empty"), nil
	}
	generated := ""
	if d.Get("rotate_token").(bool) {
		// Server-side rotation. The fresh token returns
		// one time in this response. Only its hash stays.
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate enrollment token: %w", err)
		}
		generated = base64.RawURLEncoding.EncodeToString(buf)
		agent.TokenHash = hashEnrollmentToken(generated)
	} else if token := d.Get("enrollment_token").(string); token != "" {
		if len(token) < 16 {
			return logical.ErrorResponse(
				"enrollment_token must have at least 16 characters"), nil
		}
		agent.TokenHash = hashEnrollmentToken(token)
	} else if isNew {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate enrollment token: %w", err)
		}
		generated = base64.RawURLEncoding.EncodeToString(buf)
		agent.TokenHash = hashEnrollmentToken(generated)
	}
	if err := b.storeAgent(ctx, req.Storage, agent); err != nil {
		return nil, err
	}
	resp := agentResponse(agent)
	if generated != "" {
		// The generated token is returned one time only.
		// Storage holds only its hash.
		resp.Data["enrollment_token"] = generated
	}
	return resp, nil
}

func (b *backend) handleAgentDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Serialize with an in-flight agent write, so an update
	// can not store the record again after this delete.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	name, err := sanitizeAgentID(d.Get("name").(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if err := req.Storage.Delete(ctx, agentsStoragePrefix+name); err != nil {
		return nil, err
	}
	return nil, nil
}

// authenticateAgent checks an enrolled login attempt.
// It returns the agent record for a valid token.
// It returns an error for every failure. The error text is
// the same for an unknown agent and a wrong token.
func (b *backend) authenticateAgent(ctx context.Context, s logical.Storage, agentID, presented string) (*enrolledAgent, error) {
	agent, err := b.loadAgent(ctx, s, agentID)
	if err != nil {
		return nil, err
	}
	if agent == nil || agent.Disabled || !agent.tokenMatchesHash(presented) {
		return nil, errors.New(agentAuthFailure)
	}
	return agent, nil
}

// containsName reports whether list holds name.
// The match is exact. Case must match too.
func containsName(list []string, name string) bool {
	return slices.Contains(list, name)
}
