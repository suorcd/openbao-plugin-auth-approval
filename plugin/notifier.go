package plugin

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
)

// DefaultNotifierType applies when config does not name a
// notifier. The ntfy provider itself lands in #3.
const DefaultNotifierType = "ntfy"

// ApprovalRequest is what a Notifier renders for the approver.
// Verified holds server-verified facts.
// Caller holds sanitized, self-reported caller text.
// Providers must show the two groups separately.
// Providers must mark caller text as unverified.
type ApprovalRequest struct {
	RequestID   string
	CallbackURL string

	// ReviewURL opens the HTML review page. It holds the
	// read-only view token. Treat it as a secret.
	ReviewURL string

	// DisableDirectActions removes approve and deny
	// actions from the notification. RequireReview sets it.
	DisableDirectActions bool
	Verified             VerifiedScope
	Caller               CallerAssertion

	// ApproveBody and DenyBody are the exact callback payloads
	// for each decision, capability token included (#5). A
	// provider either posts them itself, as ntfy action
	// buttons do, or links to a review page that does (#20).
	// Claims are validated caller values, for example a
	// target host. They are not proof by themselves.
	Claims map[string]string

	ApproveBody map[string]interface{}
	DenyBody    map[string]interface{}
}

// Notifier sends one approval request to a human. Providers are
// stateless payload builders; shared transport comes from the
// config-derived HTTP client (#14).
type Notifier interface {
	Send(ctx context.Context, req ApprovalRequest) error
}

// NotifierDeps is everything a factory may need. HTTPClient is
// the digest-keyed cached client from #14; it may be nil in
// tests that never dial out.
type NotifierDeps struct {
	Config     map[string]interface{}
	HTTPClient *http.Client
}

// NotifierFactory validates provider config and constructs the
// notifier. A config write runs the factory, so a bad provider
// configuration is rejected before it is stored.
type NotifierFactory func(deps NotifierDeps) (Notifier, error)

type registryEntry struct {
	factory    NotifierFactory
	secretKeys map[string]bool
}

var (
	registryMu sync.RWMutex
	registry   = map[string]registryEntry{}
)

// RegisterNotifier adds a provider to the registry. Providers
// call it from init(), so a new provider is one file plus its
// registration, with no config handler edits.
func RegisterNotifier(name string, factory NotifierFactory) error {
	return RegisterNotifierWithSecrets(name, factory, nil)
}

// RegisterNotifierWithSecrets also declares which config keys
// are credentials. Declared keys are write-only even when the
// name does not match the secret suffix convention (#14).
func RegisterNotifierWithSecrets(name string, factory NotifierFactory, secretKeys []string) error {
	if name == "" {
		return fmt.Errorf("notifier name must not be empty")
	}
	if factory == nil {
		return fmt.Errorf("notifier %q factory must not be nil", name)
	}
	declared := make(map[string]bool, len(secretKeys))
	for _, k := range secretKeys {
		declared[k] = true
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		return fmt.Errorf("notifier %q is already registered", name)
	}
	registry[name] = registryEntry{factory: factory, secretKeys: declared}
	return nil
}

// declaredSecretKeys returns the secret keys a provider
// declared at registration, empty for unknown providers. The
// suffix convention still applies to their config.
func declaredSecretKeys(notifierType string) map[string]bool {
	if notifierType == "" {
		notifierType = DefaultNotifierType
	}
	registryMu.RLock()
	defer registryMu.RUnlock()
	if entry, ok := registry[notifierType]; ok {
		return entry.secretKeys
	}
	return nil
}

// RegisteredNotifiers returns the sorted provider names, for
// error messages and diagnostics.
func RegisteredNotifiers() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// lookupFactory resolves a type name, applying the default.
// The error names what is registered, so an unknown
// notifier_type is rejected with a useful registry error.
func lookupFactory(notifierType string) (string, NotifierFactory, error) {
	if notifierType == "" {
		notifierType = DefaultNotifierType
	}
	registryMu.RLock()
	entry, ok := registry[notifierType]
	registryMu.RUnlock()
	if !ok {
		return notifierType, nil, fmt.Errorf(
			"unknown notifier_type %q: registered notifiers are %v",
			notifierType, RegisteredNotifiers())
	}
	return notifierType, entry.factory, nil
}

// NewNotifier constructs the named notifier, defaulting to
// ntfy when the type is unset.
func NewNotifier(notifierType string, deps NotifierDeps) (Notifier, error) {
	_, factory, err := lookupFactory(notifierType)
	if err != nil {
		return nil, err
	}
	if deps.Config == nil {
		deps.Config = map[string]interface{}{}
	}
	return factory(deps)
}

// validateNotifierConfig runs the factory for a config write.
// An unknown type is rejected with the registry error.
// The default type resolves to ntfy and validates the same way.
func validateNotifierConfig(notifierType string, cfg map[string]interface{}) error {
	_, factory, err := lookupFactory(notifierType)
	if err != nil {
		return err
	}
	if cfg == nil {
		cfg = map[string]interface{}{}
	}
	_, err = factory(NotifierDeps{Config: cfg})
	return err
}
