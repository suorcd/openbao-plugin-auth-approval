package plugin

import (
	"sync"
	"time"
)

// pendingEntry is one login request that waits for a decision.
// The decision channel has a buffer of one.
// The buffer lets the callback finish without a reader.
type pendingEntry struct {
	id        string
	agentID   string
	createdAt time.Time
	decision  chan bool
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[entry.id]; exists {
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
	entry.decision <- approved
	return true
}

// len returns the count of pending entries.
func (s *pendingStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
