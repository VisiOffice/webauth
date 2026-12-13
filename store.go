package webauth

import (
	"context"
	"sync"
	"time"
)

// SessionStore persists live app sessions across requests and restarts.
// Implementations must be safe for concurrent use.
type SessionStore interface {
	// Get returns the live session for id, or nil, nil when absent or expired.
	Get(ctx context.Context, id string) (*Session, error)
	// Put stores s under s.ID.
	Put(ctx context.Context, s *Session) error
	// Delete removes the session for id and returns the removed session,
	// or nil, nil if none was present.
	Delete(ctx context.Context, id string) (*Session, error)
	// DeleteExpired removes sessions whose Expires is at or before now.
	DeleteExpired(ctx context.Context, now time.Time) error
}

// MemoryStore is an in-memory SessionStore. Sessions do not survive a restart.
type MemoryStore struct {
	mu       sync.Mutex
	sessions map[string]*Session
	now      func() time.Time
}

// NewMemoryStore returns an in-memory SessionStore.
func NewMemoryStore() *MemoryStore {
	return newMemoryStore(time.Now)
}

func newMemoryStore(now func() time.Time) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryStore{
		sessions: make(map[string]*Session),
		now:      now,
	}
}

func cloneSession(s *Session) *Session {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

// Get returns the live session for id, or nil, nil when absent or expired.
func (m *MemoryStore) Get(_ context.Context, id string) (*Session, error) {
	if id == "" {
		return nil, nil
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	if s == nil {
		return nil, nil
	}
	if !now.Before(s.Expires) {
		delete(m.sessions, id)
		return nil, nil
	}
	return cloneSession(s), nil
}

// Put stores a copy of s under s.ID.
func (m *MemoryStore) Put(_ context.Context, s *Session) error {
	cp := cloneSession(s)
	m.mu.Lock()
	m.sessions[cp.ID] = cp
	m.mu.Unlock()
	return nil
}

// Delete removes the session for id and returns it, or nil, nil if absent.
func (m *MemoryStore) Delete(_ context.Context, id string) (*Session, error) {
	if id == "" {
		return nil, nil
	}
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	return cloneSession(s), nil
}

// DeleteExpired removes all sessions whose Expires is at or before now.
func (m *MemoryStore) DeleteExpired(_ context.Context, now time.Time) error {
	m.mu.Lock()
	for k, s := range m.sessions {
		if !now.Before(s.Expires) {
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
	return nil
}

// EndSessions removes the sessions a back-channel logout names and returns
// them: with sid set, those of issuer whose SID is sid (and whose Subject
// is sub, when sub is set); with sid empty, every session of (issuer, sub).
// It ends nothing when both are empty. Use it as Hooks.BackchannelLogout.
func (m *MemoryStore) EndSessions(_ context.Context, issuer, sub, sid string) ([]*Session, error) {
	if sub == "" && sid == "" {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var ended []*Session
	for k, s := range m.sessions {
		if EndsSession(s.Identity, issuer, sub, sid) {
			ended = append(ended, s)
			delete(m.sessions, k)
		}
	}
	return ended, nil
}

// EndsSession reports whether a back-channel logout for (issuer, sub, sid)
// covers a session of id, by the rule EndSessions follows.
func EndsSession(id Identity, issuer, sub, sid string) bool {
	if id.Issuer != issuer || (sub == "" && sid == "") {
		return false
	}
	if sid != "" {
		return id.SID == sid && (sub == "" || id.Subject == sub)
	}
	return id.Subject == sub
}
