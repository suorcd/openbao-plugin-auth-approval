package plugin

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"
)

// pendingEntry is one login request that waits for a decision.
// The decision channel has a buffer of one.
// The buffer lets the callback finish without a reader.
// decision is one approver decision. The review page can
// lower the lifetime or force one use. It can never raise
// a limit past the resolved scope.
type decision struct {
	approved       bool
	ttlOverride    time.Duration
	forceSingleUse bool
}

type pendingEntry struct {
	id        string
	agentID   string
	createdAt time.Time
	decision  chan decision

	// request is the approval request for the review page.
	request ApprovalRequest

	// expiresAt bounds the pending lifetime.
	expiresAt time.Time

	// secret is the per-request capability secret.
	// It never leaves this process in raw form.
	// Derived tokens go in callback and review URLs.
	secret []byte
}

// actionToken derives the callback capability token.
// View and action tokens differ by HMAC label.
// A view token can not approve a request.
func (e *pendingEntry) actionToken() string {
	return deriveToken(e.secret, "action")
}

// viewToken derives the read-only review capability token.
// The review page in #20 uses this token.
func (e *pendingEntry) viewToken() string {
	return deriveToken(e.secret, "view")
}

func deriveToken(secret []byte, label string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(label))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// tokenMatches compares a presented token in constant time.
func tokenMatches(want, got string) bool {
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// pendingStore holds pending requests in memory.
// Pending state does not survive a plugin reload.
// A reload cancels each waiting login. See backend Clean.
type pendingStore struct {
	mu      sync.Mutex
	entries map[string]*pendingEntry
}

func newPendingStore() *pendingStore {
	return &pendingStore{entries: map[string]*pendingEntry{}}
}

// add stores one entry. It returns false for a duplicate id.
func (s *pendingStore) add(entry *pendingEntry) bool {
	return s.addBounded(entry, 0)
}

// addBounded stores one entry under a size cap.
// A cap of zero means no cap. It returns false when full.
// It never evicts a live entry to make room.
func (s *pendingStore) addBounded(entry *pendingEntry, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[entry.id]; exists {
		return false
	}
	if max > 0 && len(s.entries) >= max {
		return false
	}
	s.entries[entry.id] = entry
	return true
}

// remove deletes one entry. It is safe to call more than once.
func (s *pendingStore) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, id)
}

// decideVerified consumes one entry after token verification.
// A wrong or missing token leaves the entry alive.
// The real approver can still act after a bad attempt.
// It returns false for an unknown id or a bad token.
// Both cases look the same to the caller.
func (s *pendingStore) decideVerified(id, token string, approved bool) bool {
	return s.decideVerifiedDecision(id, token, decision{approved: approved})
}

// decideVerifiedDecision is decideVerified with reviewer
// down-scoping. The login path clamps every override.
func (s *pendingStore) decideVerifiedDecision(id, token string, dec decision) bool {
	s.mu.Lock()
	entry, ok := s.entries[id]
	if ok && tokenMatches(entry.actionToken(), token) {
		delete(s.entries, id)
	} else {
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	entry.decision <- dec
	return true
}

// lookupView returns one entry for a valid view token.
// It does not consume the entry.
// The review page in #20 reads through this method.
// It returns nil for an unknown id or a bad token.
func (s *pendingStore) lookupView(id, token string) *pendingEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[id]
	if !ok || !tokenMatches(entry.viewToken(), token) {
		return nil
	}
	return entry
}

// decide consumes one entry and sends the decision.
// It returns false if the id is unknown or already consumed.
// A second decision for one id can not replay the first.
func (s *pendingStore) decide(id string, approved bool) bool {
	s.mu.Lock()
	entry, ok := s.entries[id]
	if ok {
		delete(s.entries, id)
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	entry.decision <- decision{approved: approved}
	return true
}

// len returns the count of pending entries.
func (s *pendingStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
