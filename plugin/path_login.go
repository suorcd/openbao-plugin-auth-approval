package plugin

import (
	"context"
	"errors"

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
				Description: "Self-asserted agent identifier in v0.1.0. Enrolled identity is #13.",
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
		HelpDescription: "Unauthenticated. The pending-request flow lands in #4; until then this validates configuration and refuses.",
	}
}

func (b *backend) handleLogin(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse(errNotConfigured.Error()), nil
	}
	return logical.ErrorResponse("login flow not implemented yet (#4)"), nil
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
		HelpDescription: "Unauthenticated, authenticated by per-request capability token from #5. Stub until #4/#5.",
	}
}

func (b *backend) handleCallback(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return logical.ErrorResponse("callback flow not implemented yet (#4/#5)"), nil
}
