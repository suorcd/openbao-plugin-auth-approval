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
// Caller-supplied fields are sanitized before construction
// (#15); providers must treat AgentID and Reason as unverified.
type ApprovalRequest struct {
	RequestID   string
	AgentID     string
	Reason      string
	CallbackURL string

	// ApproveBody and DenyBody are the exact callback payloads
	// for each decision, capability token included (#5). A
	// provider either posts them itself, as ntfy action
	// buttons do, or links to a review page that does (#20).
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

var (
	registryMu sync.RWMutex
	registry   = map[string]NotifierFactory{}
)

// RegisterNotifier adds a provider to the registry. Providers
// call it from init(), so a new provider is one file plus its
// registration, with no config handler edits.
func RegisterNotifier(name string, factory NotifierFactory) error {
	if name == "" {
		return fmt.Errorf("notifier name must not be empty")
	}
	if factory == nil {
		return fmt.Errorf("notifier %q factory must not be nil", name)
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		return fmt.Errorf("notifier %q is already registered", name)
	}
	registry[name] = factory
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
	factory, ok := registry[notifierType]
	registryMu.RUnlock()
	if !ok {
		return notifierType, nil, fmt.Errorf(
			"unknown notifier_type %q: registered notifiers are %v",
			notifierType, RegisteredNotifiers())
	}
	return notifierType, factory, nil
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
// An explicitly named unknown type is rejected. The default
// type is allowed to be unregistered until its provider lands
// (#3), so a mount can be configured before then; login fails
// clearly in that state instead.
func validateNotifierConfig(notifierType string, cfg map[string]interface{}) error {
	_, factory, err := lookupFactory(notifierType)
	if err != nil {
		if notifierType == "" {
			return nil
		}
		return err
	}
	if cfg == nil {
		cfg = map[string]interface{}{}
	}
	_, err = factory(NotifierDeps{Config: cfg})
	return err
}
