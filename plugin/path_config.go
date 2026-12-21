package plugin

import (
	"context"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathConfig(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"token_policies": {
				Type:        framework.TypeStringSlice,
				Description: "Policies attached to tokens issued on approval.",
			},
			"token_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Lifetime of tokens issued on approval, in seconds or as a duration string.",
			},
			"notifier_type": {
				Type:        framework.TypeString,
				Description: "Registered notifier provider name. Empty means the default provider.",
			},
			"notifier_config": {
				Type:        framework.TypeMap,
				Description: "Opaque provider settings map. The provider factory validates its own keys.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.handleConfigRead,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleConfigWrite,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.handleConfigWrite,
			},
		},
		HelpSynopsis:    "Configure the approval mount.",
		HelpDescription: "Reads return nil before the first write. Writes merge into stored config; omitted fields keep their stored values.",
	}
}

func (b *backend) handleConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		// Acceptance criterion from #1: nil, not an error,
		// before the first write.
		return nil, nil
	}
	return &logical.Response{
		Data: map[string]interface{}{
			"token_policies":  cfg.TokenPolicies,
			"token_ttl":       cfg.TokenTTLSeconds,
			"notifier_type":   cfg.effectiveNotifierType(),
			"notifier_config": cfg.NotifierConfig,
		},
	}, nil
}

func (b *backend) handleConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, err := b.loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &mountConfig{}
	}
	if v, ok := d.GetOk("token_policies"); ok {
		cfg.TokenPolicies = v.([]string)
	}
	if v, ok := d.GetOk("token_ttl"); ok {
		cfg.TokenTTLSeconds = int64(v.(int))
	}
	if v, ok := d.GetOk("notifier_type"); ok {
		cfg.NotifierType = v.(string)
	}
	if v, ok := d.GetOk("notifier_config"); ok {
		cfg.NotifierConfig = v.(map[string]interface{})
	}
	// Run the provider factory before storing, so a bad
	// provider configuration is rejected at write time. The
	// handlers name no provider; the registry resolves it.
	if err := validateNotifierConfig(cfg.NotifierType, cfg.NotifierConfig); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	if err := b.storeConfig(ctx, req.Storage, cfg); err != nil {
		return nil, err
	}
	// Config changed under us; any cached outbound client is
	// rebuilt from the new config on next use (#14).
	b.clearHTTPClient()
	return nil, nil
}
