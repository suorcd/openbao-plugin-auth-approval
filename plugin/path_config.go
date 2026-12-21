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
				Description: "Opaque provider settings map, merged on update. Secret keys are write-only; clear_<key> removes one. The provider factory validates its own keys.",
			},
			"ca_cert": {
				Type:        framework.TypeString,
				Description: "Optional PEM CA bundle added to system roots for outbound notifier calls.",
			},
			"callback_base_url": {
				Type:        framework.TypeString,
				Description: "Public base URL of this OpenBao server. The callback URL adds /v1/, the mount point, and callback.",
			},
			"timeout_seconds": {
				Type:        framework.TypeDurationSecond,
				Description: "Maximum approval wait in seconds. Zero means the default, below the default client timeout.",
			},
			"max_pending": {
				Type:        framework.TypeInt,
				Description: "Maximum pending approval requests. Zero means the default cap of 16.",
			},
			"require_enrollment": {
				Type:        framework.TypeBool,
				Description: "Require enrolled agent identity on login. False keeps the self-asserted flow.",
			},
			"require_review": {
				Type:        framework.TypeBool,
				Description: "Disable direct notification actions. The approver must use the review page.",
			},
			"tls_server_name": {
				Type:        framework.TypeString,
				Description: "Optional TLS server name override for outbound notifier calls.",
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
			"token_policies": cfg.TokenPolicies,
			"token_ttl":      cfg.TokenTTLSeconds,
			"notifier_type":  cfg.effectiveNotifierType(),
			// Secret values never leave storage through a
			// read; *_set booleans report presence (#14).
			"notifier_config": redactNotifierConfig(
				declaredSecretKeys(cfg.effectiveNotifierType()), cfg.NotifierConfig),
			"callback_base_url":  cfg.CallbackBaseURL,
			"timeout_seconds":    cfg.TimeoutSeconds,
			"max_pending":        cfg.MaxPending,
			"require_enrollment": cfg.RequireEnrollment,
			"require_review":     cfg.RequireReview,
			"ca_cert":            cfg.CACert,
			"tls_server_name":    cfg.TLSServerName,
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
	notifierTouched := false
	if v, ok := d.GetOk("notifier_type"); ok {
		cfg.NotifierType = v.(string)
		notifierTouched = true
	}
	if v, ok := d.GetOk("notifier_config"); ok {
		// Merge, do not replace. An omitted secret keeps its
		// stored value; clear_<key> removes one explicitly.
		cfg.NotifierConfig = mergeNotifierConfig(
			declaredSecretKeys(cfg.effectiveNotifierType()),
			cfg.NotifierConfig, v.(map[string]interface{}))
		notifierTouched = true
	}
	if v, ok := d.GetOk("callback_base_url"); ok {
		cfg.CallbackBaseURL = v.(string)
	}
	if v, ok := d.GetOk("timeout_seconds"); ok {
		cfg.TimeoutSeconds = int64(v.(int))
	}
	if v, ok := d.GetOk("max_pending"); ok {
		cfg.MaxPending = int64(v.(int))
	}
	if _, ok := d.Raw["require_enrollment"]; ok {
		cfg.RequireEnrollment = d.Get("require_enrollment").(bool)
	}
	if _, ok := d.Raw["require_review"]; ok {
		cfg.RequireReview = d.Get("require_review").(bool)
	}
	if v, ok := d.GetOk("ca_cert"); ok {
		cfg.CACert = v.(string)
	}
	if v, ok := d.GetOk("tls_server_name"); ok {
		cfg.TLSServerName = v.(string)
	}
	// Reject a bad CA bundle at write time, not at first
	// notification.
	if _, err := buildHTTPClient(cfg); err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}
	// Run the provider factory before storing, so a bad
	// provider configuration is rejected at write time. The
	// handlers name no provider; the registry resolves it.
	// Validate only a write that touches notifier settings.
	// A policy-only write must not fail on an incomplete
	// notifier config that this write did not change.
	if notifierTouched {
		if err := validateNotifierConfig(cfg.NotifierType, cfg.NotifierConfig); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if err := b.storeConfig(ctx, req.Storage, cfg); err != nil {
		return nil, err
	}
	// Config changed under us; any cached outbound client is
	// rebuilt from the new config on next use (#14).
	b.clearHTTPClient()
	return nil, nil
}
