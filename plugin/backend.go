package plugin

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// RunningVersion is set by main from the ldflags-stamped version
// before ServeMultiplex. It must be a v-prefixed semantic version.
var RunningVersion = "v0.0.0-dev"

// configStoragePath is the single storage entry holding mount
// configuration. It is seal-wrapped where the seal supports it,
// because notifier credentials live inside it from #14 on.
const configStoragePath = "config"

type backend struct {
	*framework.Backend

	// mu guards the cached outbound HTTP client built from
	// config in #14. Declared now so the backend shape is
	// stable across the first three PRs.
	mu         sync.Mutex
	httpClient *cachedClient

	// writeMu serializes config, agent, and scope writes.
	// Each write reads, merges, and stores one record.
	// Two writes at the same time must not lose a field.
	writeMu sync.Mutex

	// pending holds login requests that wait for a decision.
	pending *pendingStore

	// limiter paces unauthenticated login calls per caller.
	limiter *rateLimiter

	// ctx ends when Clean runs. It cancels waiting logins.
	ctx    context.Context
	cancel context.CancelFunc
}

// Factory is the plugin entrypoint OpenBao calls per mount.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

func newBackend() *backend {
	ctx, cancel := context.WithCancel(context.Background())
	b := &backend{pending: newPendingStore(), limiter: newRateLimiter(), ctx: ctx, cancel: cancel}
	b.Backend = &framework.Backend{
		Help:           strings.TrimSpace(backendHelp),
		BackendType:    logical.TypeCredential,
		RunningVersion: RunningVersion,
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{
				"login",
				"callback",
				"review/*",
				"poll",
			},
			// Root paths need a root token or the sudo
			// capability. Agent, scope, config, and
			// pending administration is never unauthenticated.
			// A config write sets token policies and the
			// notifier URL. It is equal to admin access.
			Root: []string{
				"agents*",
				"scopes*",
				"pending*",
				"config",
			},
			SealWrapStorage: []string{
				configStoragePath,
				agentsStoragePrefix,
				scopesStoragePrefix,
			},
		},
		Paths: append([]*framework.Path{
			pathConfig(b),
			pathLogin(b),
			pathCallback(b),
			pathReview(b),
			pathPoll(b),
		}, append(append(pathAgents(b), pathScopes(b)...),
			pathPending(b)...)...),
		// Invalidate is where a cached config-derived HTTP
		// client gets dropped when config changes outside
		// this process (#14).
		Invalidate: b.invalidate,
		Clean:      b.clean,
	}
	return b
}

func (b *backend) invalidate(ctx context.Context, key string) {
	if key == configStoragePath {
		b.clearHTTPClient()
	}
}

// clean runs on plugin reload, step-down, or seal.
// It cancels each waiting login at once.
// It drops the cached HTTP client.
// No stale CA pool survives a reload.
func (b *backend) clean(ctx context.Context) {
	b.cancel()
	b.clearHTTPClient()
}

// logApprovalEvent writes one structured audit line.
func (b *backend) logApprovalEvent(event string, fields ...interface{}) {
	args := make([]interface{}, 0, len(fields)+2)
	args = append(args, "event", event)
	args = append(args, fields...)
	b.Logger().Info("approval event", args...)
}

// mountConfig is the stored configuration for one mount. Provider
// settings join it as an opaque map in #2; credential hygiene
// over that map lands in #14.
type mountConfig struct {
	// TokenPolicies are attached to every token this mount
	// issues on approval. Per-agent scoping is #13/#19; until
	// then, mounting twice with different policies is the
	// documented tiering pattern.
	TokenPolicies []string `json:"token_policies"`

	// TokenTTLSeconds bounds issued token lifetime.
	TokenTTLSeconds int64 `json:"token_ttl_seconds"`

	// NotifierType names the registered provider. Empty means
	// DefaultNotifierType.
	NotifierType string `json:"notifier_type"`

	// NotifierConfig is the opaque provider settings map. The
	// core config struct and handlers name no provider and no
	// provider keys; each factory validates its own keys.
	// Decision recorded on #2 before this code landed.
	NotifierConfig map[string]interface{} `json:"notifier_config"`

	// CACert is an optional PEM bundle added to system roots
	// for outbound notifier calls, for self-hosted notifiers
	// behind an internal CA. A CA bundle is not a secret.
	CACert string `json:"ca_cert"`

	// TLSServerName overrides the TLS server name for outbound
	// notifier calls, for mesh addresses that do not match the
	// certificate.
	TLSServerName string `json:"tls_server_name"`

	// CallbackBaseURL is the public base URL of this OpenBao
	// server, for example "https://bao.mesh.example:8200".
	// The callback URL is this value plus "/v1/", the mount
	// point, and "callback".
	CallbackBaseURL string `json:"callback_base_url"`

	// TimeoutSeconds bounds one approval wait.
	// Zero means the default timeout.
	TimeoutSeconds int64 `json:"timeout_seconds"`

	// MaxPending caps pending approval requests.
	// Zero means the default cap.
	MaxPending int64 `json:"max_pending"`

	// RequireEnrollment makes enrolled identity mandatory.
	// False keeps the self-asserted flow working.
	// A presented agent_token is always checked.
	RequireEnrollment bool `json:"require_enrollment"`

	// RequireReview disables direct approve and deny
	// actions in notifications. The approver must open
	// the review page to decide.
	RequireReview bool `json:"require_review"`

	// BindToSource binds issued tokens to the login source
	// address with BoundCIDRs.
	BindToSource bool `json:"bind_to_source"`
}

func (c *mountConfig) effectiveNotifierType() string {
	if c == nil || c.NotifierType == "" {
		return DefaultNotifierType
	}
	return c.NotifierType
}

func (c *mountConfig) tokenTTL() time.Duration {
	if c == nil || c.TokenTTLSeconds <= 0 {
		return 5 * time.Minute
	}
	return time.Duration(c.TokenTTLSeconds) * time.Second
}

// defaultTimeoutSeconds bounds one approval wait by default.
// It stays below the default client timeout of 60 seconds.
// A human who needs more time needs a client with a longer
// timeout and a larger timeout_seconds value.
const defaultTimeoutSeconds = 45

func (c *mountConfig) approvalTimeout() time.Duration {
	if c == nil || c.TimeoutSeconds <= 0 {
		return defaultTimeoutSeconds * time.Second
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

// defaultMaxPending caps pending requests by default.
// The login path is unauthenticated. Each call sends one
// notification. The cap bounds that cost.
const defaultMaxPending = 16

func (c *mountConfig) maxPending() int {
	if c == nil || c.MaxPending <= 0 {
		return defaultMaxPending
	}
	return int(c.MaxPending)
}

func (b *backend) loadConfig(ctx context.Context, s logical.Storage) (*mountConfig, error) {
	entry, err := s.Get(ctx, configStoragePath)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, nil
	}
	cfg := &mountConfig{}
	if err := entry.DecodeJSON(cfg); err != nil {
		return nil, fmt.Errorf("decoding stored config: %w", err)
	}
	return cfg, nil
}

func (b *backend) storeConfig(ctx context.Context, s logical.Storage, cfg *mountConfig) error {
	entry, err := logical.StorageEntryJSON(configStoragePath, cfg)
	if err != nil {
		return err
	}
	if err := s.Put(ctx, entry); err != nil {
		return err
	}
	// Config changed under us. Drop the cached outbound
	// client here, in the one store path, so no caller can
	// forget. The next use rebuilds it from the new config.
	b.clearHTTPClient()
	return nil
}

const backendHelp = `
The approval auth backend issues short-lived OpenBao tokens only
after a human approves the login through an out-of-band notifier.

Configure the mount at auth/approval/config, then agents call
auth/approval/login. Approval and denial arrive on the
unauthenticated auth/approval/callback path, authenticated by
per-request capability tokens.
`
