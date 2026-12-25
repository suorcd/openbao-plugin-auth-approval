package plugin

// Admin paths for pending approval requests (#17).
// Operators list live requests and cancel one by id.
// These paths are root-only. They need a root token or
// the sudo capability. They are never unauthenticated.
// A listing never shows a capability token or a secret.

import (
	"context"
	"sort"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathPending(b *backend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "pending/?$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ListOperation: &framework.PathOperation{
					Callback: b.handlePendingList,
				},
				logical.ReadOperation: &framework.PathOperation{
					Callback: b.handlePendingList,
				},
			},
			HelpSynopsis:    "List pending approval requests.",
			HelpDescription: "Root token or sudo capability only. Shows agent id, age, and notifier type. Never shows capability tokens.",
		},
		{
			// Request ids are base64url and may start with a
			// hyphen. GenericNameRegex refuses that. This
			// pattern accepts the full id alphabet.
			Pattern: "pending/(?P<id>[\\w-]+)",
			Fields: map[string]*framework.FieldSchema{
				"id": {
					Type:        framework.TypeString,
					Description: "Pending request identifier.",
				},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.DeleteOperation: &framework.PathOperation{
					Callback: b.handlePendingCancel,
				},
				logical.UpdateOperation: &framework.PathOperation{
					Callback: b.handlePendingCancel,
				},
			},
			HelpSynopsis:    "Cancel one pending approval request.",
			HelpDescription: "Root token or sudo capability only. The waiting login ends as denied.",
		},
	}
}

// pendingSummary is the admin view of one pending request.
// It holds no token, secret, or caller free text.
type pendingSummary struct {
	id           string
	agentID      string
	notifierType string
	scope        string
	enrolled     bool
	async        bool
	createdAt    time.Time
	expiresAt    time.Time
}

// snapshot returns summaries of live pending requests.
// Decided and terminal entries do not appear.
func (s *pendingStore) snapshot() []pendingSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []pendingSummary{}
	for _, entry := range s.entries {
		if entry.decided {
			continue
		}
		if entry.state != "" && entry.state != "pending" {
			continue
		}
		out = append(out, pendingSummary{
			id:           entry.id,
			agentID:      entry.agentID,
			notifierType: entry.notifierType,
			scope:        entry.request.Verified.ScopeName,
			enrolled:     entry.request.Verified.Enrolled,
			async:        entry.async,
			createdAt:    entry.createdAt,
			expiresAt:    entry.expiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].createdAt.Before(out[j].createdAt)
	})
	return out
}

// terminalSummary is the admin view of one terminal
// async entry. It holds no token or caller text.
type terminalSummary struct {
	id        string
	state     string
	createdAt time.Time
}

// terminalSnapshot returns terminal async entries.
// An operator uses the ids to free slots by hand.
func (s *pendingStore) terminalSnapshot() []terminalSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []terminalSummary{}
	for _, entry := range s.entries {
		if !entry.async {
			continue
		}
		if entry.state == "" || entry.state == "pending" {
			continue
		}
		out = append(out, terminalSummary{
			id: entry.id, state: entry.state,
			createdAt: entry.createdAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].createdAt.Before(out[j].createdAt)
	})
	return out
}

// cancel denies one live pending request by id. It
// returns false for an unknown id. A synchronous entry
// leaves the store at once, which frees its pending
// slot. A live async entry stays until poll collects
// the denied outcome. A second delete on a terminal
// async entry removes it at once. An operator can
// always free a slot by hand.
func (s *pendingStore) cancel(id string) bool {
	s.mu.Lock()
	entry, ok := s.entries[id]
	if !ok {
		s.mu.Unlock()
		return false
	}
	if entry.async && entry.state != "" &&
		entry.state != "pending" {
		delete(s.entries, id)
		entry.signalDone()
		s.mu.Unlock()
		return true
	}
	if entry.decided ||
		(entry.state != "" && entry.state != "pending") {
		s.mu.Unlock()
		return false
	}
	entry.decided = true
	if entry.async {
		// Poll reads the state under the store lock. A
		// cancel is a denial, so the watcher needs no
		// action.
		entry.state = "denied"
		entry.outcome = decision{approved: false}
	} else {
		delete(s.entries, id)
		entry.signalDone()
	}
	s.mu.Unlock()
	entry.decision <- decision{approved: false}
	return true
}

func (b *backend) handlePendingList(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
	now := time.Now()
	keys := []string{}
	requests := map[string]interface{}{}
	for _, one := range b.pending.snapshot() {
		keys = append(keys, one.id)
		requests[one.id] = map[string]interface{}{
			"agent_id":      one.agentID,
			"notifier_type": one.notifierType,
			"scope":         one.scope,
			"enrolled":      one.enrolled,
			"async":         one.async,
			"age_seconds":   int64(now.Sub(one.createdAt).Seconds()),
			"created_at":    one.createdAt.UTC().Format(time.RFC3339),
			"expires_at":    one.expiresAt.UTC().Format(time.RFC3339),
		}
	}
	terminal := []map[string]interface{}{}
	for _, one := range b.pending.terminalSnapshot() {
		terminal = append(terminal, map[string]interface{}{
			"id":          one.id,
			"state":       one.state,
			"age_seconds": int64(now.Sub(one.createdAt).Seconds()),
		})
	}
	return &logical.Response{Data: map[string]interface{}{
		"keys":     keys,
		"requests": requests,
		// Terminal async entries hold slots until poll
		// or grace. The count makes that cost visible.
		// The keys name each entry. An operator can
		// delete one by id to free its slot at once.
		"terminal_uncollected_count": len(terminal),
		"terminal_keys":              terminal,
	}}, nil
}

func (b *backend) handlePendingCancel(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := b.standbyForward(); err != nil {
		return nil, err
	}
	if !b.pending.cancel(d.Get("id").(string)) {
		return logical.ErrorResponse("pending request not found"), nil
	}
	sourceAddr := ""
	if req.Connection != nil {
		sourceAddr = normalizeRemoteAddr(req.Connection.RemoteAddr)
	}
	b.logApprovalEvent("decision",
		"request_id", d.Get("id").(string),
		"action", "deny",
		"source_addr", sourceAddr,
		"via", "pending_cancel")
	return &logical.Response{Data: map[string]interface{}{
		"status": "canceled",
	}}, nil
}
