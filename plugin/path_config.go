package plugin

import (
	"context"
	"fmt"
	"net/url"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// Upper bounds for numeric config values. The bounds are a
// guard against a typing error, not a product limit. A mount
// never needs more pending requests, a longer approval wait,
// or a longer token life than these values.
const (
	maxPendingBound     = 10000
	timeoutSecondsBound = 3600
	tokenTTLBound       = 86400
)

func pathConfig(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"token_policies": {
				Type:        framework.TypeCommaStringSlice,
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
				Description: "Maximum approval wait in seconds. Zero means the default. A sync login stops after 90 seconds. Use async mode for a longer wait.",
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
			"bind_to_source": {
				Type:        framework.TypeBool,
				Description: "Bind issued tokens to the login source address with BoundCIDRs. False disables the binding.",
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
			"bind_to_source":     cfg.BindToSource,
			"ca_cert":            cfg.CACert,
			"tls_server_name":    cfg.TLSServerName,
		},
	}, nil
}

func (b *backend) handleConfigWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	// Serialize the read, merge, and store steps. Two
	// writes at the same time must not lose a field.
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	cfg, err := b.loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &mountConfig{}
	}
	// Presence in the raw map decides. An explicit zero
	// value clears the field back to its default. This
	// SDK returns zero values from GetOk too. The raw
	// check keeps the intent clear and SDK-proof.
	if _, ok := d.Raw["token_policies"]; ok {
		cfg.TokenPolicies = d.Get("token_policies").([]string)
		if err := validateNameList("token_policies", cfg.TokenPolicies); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
	}
	if _, ok := d.Raw["token_ttl"]; ok {
		cfg.TokenTTLSeconds = int64(d.Get("token_ttl").(int))
	}
	notifierTouched := false
	if v, ok := d.GetOk("notifier_type"); ok {
		oldType := cfg.effectiveNotifierType()
		cfg.NotifierType = v.(string)
		notifierTouched = true
		if cfg.effectiveNotifierType() != oldType {
			// A provider switch starts with empty settings.
			// Old keys and old secrets must not stay in
			// storage under the new provider. The merge
			// below then adds only the new settings.
			cfg.NotifierConfig = map[string]interface{}{}
		}
	}
	if v, ok := d.GetOk("notifier_config"); ok {
		// Merge, do not replace. An omitted secret keeps its
		// stored value; clear_<key> removes one explicitly.
		cfg.NotifierConfig = mergeNotifierConfig(
			declaredSecretKeys(cfg.effectiveNotifierType()),
			cfg.NotifierConfig, v.(map[string]interface{}))
		notifierTouched = true
	}
	if _, ok := d.Raw["callback_base_url"]; ok {
		cfg.CallbackBaseURL = d.Get("callback_base_url").(string)
	}
	if _, ok := d.Raw["timeout_seconds"]; ok {
		cfg.TimeoutSeconds = int64(d.Get("timeout_seconds").(int))
	}
	if _, ok := d.Raw["max_pending"]; ok {
		cfg.MaxPending = int64(d.Get("max_pending").(int))
	}
	if _, ok := d.Raw["require_enrollment"]; ok {
		cfg.RequireEnrollment = d.Get("require_enrollment").(bool)
	}
	if _, ok := d.Raw["require_review"]; ok {
		cfg.RequireReview = d.Get("require_review").(bool)
	}
	if _, ok := d.Raw["bind_to_source"]; ok {
		cfg.BindToSource = d.Get("bind_to_source").(bool)
	}
	if _, ok := d.Raw["ca_cert"]; ok {
		cfg.CACert = d.Get("ca_cert").(string)
	}
	if _, ok := d.Raw["tls_server_name"]; ok {
		cfg.TLSServerName = d.Get("tls_server_name").(string)
	}
	// Reject numeric values above their bounds at write
	// time. Check only fields in this write. A write that
	// does not touch a field must not fail on its old value.
	bounds := []struct {
		field string
		value int64
		max   int64
	}{
		{"max_pending", cfg.MaxPending, maxPendingBound},
		{"timeout_seconds", cfg.TimeoutSeconds, timeoutSecondsBound},
		{"token_ttl", cfg.TokenTTLSeconds, tokenTTLBound},
	}
	for _, bound := range bounds {
		if _, ok := d.Raw[bound.field]; !ok {
			continue
		}
		if bound.value < 0 {
			return logical.ErrorResponse(fmt.Sprintf(
				"%s must not be negative", bound.field)), nil
		}
		if bound.value > bound.max {
			return logical.ErrorResponse(fmt.Sprintf(
				"%s must be at most %d", bound.field, bound.max)), nil
		}
	}
	// Reject a bad callback base URL at write time. The
	// approver device opens this URL to decide. It needs a
	// scheme and a host. A query or fragment breaks the
	// callback path that the plugin adds.
	if _, ok := d.Raw["callback_base_url"]; ok && cfg.CallbackBaseURL != "" {
		parsed, err := url.Parse(cfg.CallbackBaseURL)
		if err != nil || parsed.Host == "" ||
			(parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.RawQuery != "" || parsed.Fragment != "" {
			return logical.ErrorResponse(
				"callback_base_url must be an http or https URL with a host and no query or fragment"), nil
		}
		if err := requireHTTPSURL(parsed, "callback_base_url"); err != nil {
			return logical.ErrorResponse(err.Error()), nil
		}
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
	// storeConfig drops the cached outbound client after a
	// successful store. The next use rebuilds it (#14).
	if err := b.storeConfig(ctx, req.Storage, cfg); err != nil {
		return nil, err
	}
	return nil, nil
}
