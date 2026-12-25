package plugin

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

// signalDone wakes the watcher of this entry. It is safe to
// call more than one time.
func (e *pendingEntry) signalDone() {
	e.doneOnce.Do(func() {
		if e.done != nil {
			close(e.done)
		}
	})
}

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
	id         string
	agentID    string
	sourceAddr string
	agentName  string
	createdAt  time.Time
	decision   chan decision

	// notifierType names the provider that sent the
	// prompt. The admin listing shows it (#17).
	notifierType string

	// async marks a poll-collected login (#16).
	async bool

	// request is the approval request for the review page.
	request ApprovalRequest

	// expiresAt bounds the pending lifetime.
	expiresAt time.Time

	// done closes when the entry leaves the store. A watcher
	// goroutine stops on it and drops the entry.
	done     chan struct{}
	doneOnce sync.Once

	// decided marks a consumed decision. A second
	// decision for one id can not replay the first.
	decided bool

	// state is pending, approved, denied, or expired.
	// Async poll reads it under the store lock.
	state string

	// outcome is the recorded decision for async poll.
	outcome decision

	// authTemplate is the token approval will issue.
	authTemplate *logical.Auth

	// enrolledName and enrolledTokenHash pin the agent
	// record at login time. Issuance rechecks both. A
	// disable, delete, or rotation while the request
	// waits must stop the mint. Empty means no agent.
	enrolledName      string
	enrolledTokenHash string

	// scopeName pins the scope profile at login time.
	// Issuance recomputes the allowed policies for it.
	scopeName string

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

// pollToken derives the async poll capability token.
// It differs from action and view tokens by HMAC label.
func (e *pendingEntry) pollToken() string {
	return deriveToken(e.secret, "poll")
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

// Pending caps per source address and per enrolled agent.
const (
	maxPendingPerSource = 4
	maxPendingPerAgent  = 8
)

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
// It never evicts a live entry to make room. A terminal
// denied or expired async entry may leave early. Its
// outcome holds no token. An approved entry never leaves
// before collection. Unpolled denials cannot wedge the cap.
func (s *pendingStore) addBounded(entry *pendingEntry, max int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[entry.id]; exists {
		return false
	}
	if entry.sourceAddr != "" {
		count := 0
		for _, old := range s.entries {
			if old.sourceAddr == entry.sourceAddr {
				count++
			}
		}
		if count >= maxPendingPerSource {
			return false
		}
	}
	if entry.agentName != "" {
		count := 0
		for _, old := range s.entries {
			if old.agentName == entry.agentName {
				count++
			}
		}
		if count >= maxPendingPerAgent {
			return false
		}
	}
	if max > 0 && len(s.entries) >= max {
		evicted := false
		for id, old := range s.entries {
			if old.async &&
				(old.state == "denied" || old.state == "expired") {
				delete(s.entries, id)
				old.signalDone()
				evicted = true
				break
			}
		}
		if !evicted {
			return false
		}
	}
	s.entries[entry.id] = entry
	return true
}

// terminalUncollected counts terminal async entries.
// They wait for poll collection or the grace end. The
// admin listing shows the count. It shows no detail.
func (s *pendingStore) terminalUncollected() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, entry := range s.entries {
		if entry.async && entry.state != "" &&
			entry.state != "pending" {
			count++
		}
	}
	return count
}

// remove deletes one entry. It is safe to call more than once.
func (s *pendingStore) remove(id string) {
	s.mu.Lock()
	entry := s.entries[id]
	delete(s.entries, id)
	s.mu.Unlock()
	if entry != nil {
		entry.signalDone()
	}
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
// An expired entry refuses the decision. For an async
// entry the terminal state is recorded under the same
// lock, so a timeout can not overwrite the decision.
func (s *pendingStore) decideVerifiedDecision(id, token string, dec decision) bool {
	now := time.Now()
	s.mu.Lock()
	entry, ok := s.entries[id]
	if ok && !entry.decided && tokenMatches(entry.actionToken(), token) &&
		(entry.expiresAt.IsZero() || !now.After(entry.expiresAt)) {
		entry.decided = true
		if entry.async {
			if dec.approved {
				entry.state = "approved"
			} else {
				entry.state = "denied"
			}
			entry.outcome = dec
		}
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

// lookupView returns one live entry for a valid token.
// It does not consume the entry.
// The review page in #20 reads through this method.
// It returns nil for an unknown id or a bad token.
// It returns nil after a decision is recorded.
// A decided async entry waits for poll collection.
// The review page must not show a live form for it.
func (s *pendingStore) lookupView(id, token string) *pendingEntry {
	entry, _ := s.lookupViewState(id, token)
	return entry
}

// lookupViewState is lookupView with a decided flag.
// The flag is true only for a valid view token on an
// entry with a recorded decision. The review page
// uses it to show Expired, not Not Found.
func (s *pendingStore) lookupViewState(id, token string) (*pendingEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[id]
	if !ok || !tokenMatches(entry.viewToken(), token) {
		return nil, false
	}
	if entry.decided ||
		(entry.state != "" && entry.state != "pending") {
		return nil, true
	}
	return entry, false
}

// decide consumes one entry and sends the decision.
// It returns false if the id is unknown or already consumed.
// A second decision for one id can not replay the first.
func (s *pendingStore) decide(id string, approved bool) bool {
	now := time.Now()
	s.mu.Lock()
	entry, ok := s.entries[id]
	if ok && !entry.decided &&
		(entry.expiresAt.IsZero() || !now.After(entry.expiresAt)) {
		entry.decided = true
	} else {
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	entry.decision <- decision{approved: approved}
	return true
}

// expireIfUndecided marks one entry expired when no decision
// is recorded. It returns true when the entry is expired or
// gone. It returns false when a decision already owns the
// entry.
func (s *pendingStore) expireIfUndecided(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[id]
	if !ok {
		return true
	}
	if entry.decided {
		return false
	}
	entry.decided = true
	entry.state = "expired"
	entry.outcome = decision{}
	return true
}

// len returns the count of pending entries.
func (s *pendingStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// setOutcome records a terminal async state. It also
// marks the entry decided. A late callback after expiry
// is a refusal. The review page then shows 410 Expired.
// It never shows Approved for a dead request.
func (s *pendingStore) setOutcome(id, state string, dec decision) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[id]; ok {
		entry.state = state
		entry.outcome = dec
		entry.decided = true
	}
}

// collectPoll reads one async entry by poll token. A
// terminal state collects one time and removes the entry.
// It reports found and token validity separately.
// pollResult is one collected async outcome. The
// enrolled fields let the caller recheck the agent
// record before it mints the queued token.
type pollResult struct {
	state             string
	auth              *logical.Auth
	enrolledName      string
	enrolledTokenHash string
	scopeName         string
	sourceAddr        string
	expiredNow        bool
	found             bool
	tokenOK           bool
}

func (s *pendingStore) collectPoll(id, token string) pollResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[id]
	if !ok {
		return pollResult{}
	}
	if !tokenMatches(entry.pollToken(), token) {
		return pollResult{found: true}
	}
	state := entry.state
	if state == "" {
		state = "pending"
	}
	if state == "pending" && !entry.expiresAt.IsZero() &&
		time.Now().After(entry.expiresAt) {
		delete(s.entries, id)
		entry.signalDone()
		return pollResult{
			state: "expired", found: true, tokenOK: true,
			expiredNow: true, sourceAddr: entry.request.Verified.RemoteAddr,
		}
	}
	result := pollResult{
		state: state, found: true, tokenOK: true,
		enrolledName:      entry.enrolledName,
		enrolledTokenHash: entry.enrolledTokenHash,
		scopeName:         entry.scopeName,
	}
	if state == "pending" {
		return result
	}
	delete(s.entries, id)
	entry.signalDone()
	if state == "approved" && entry.authTemplate != nil {
		result.auth = applyDecision(entry.authTemplate, entry.outcome)
	}
	return result
}
