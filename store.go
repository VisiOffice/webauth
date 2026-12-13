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

// SessionEnder is a SessionStore that can end sessions by the issuer's
// sign-in, for back-channel logout. MemoryStore and pgstore implement it.
type SessionEnder interface {
	// EndSessions deletes and returns the sessions of issuer that match.
	// With sid it deletes the sessions created from that issuer sign-in
	// (and, when subject is also given, only that subject's); without sid
	// it deletes every session of subject. At least one of subject and sid
	// is non-empty.
	EndSessions(ctx context.Context, issuer, subject, sid string) ([]*Session, error)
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

// EndSessions deletes and returns the sessions matching issuer and sid, or
// issuer and subject when sid is empty. See SessionEnder.
func (m *MemoryStore) EndSessions(_ context.Context, issuer, subject, sid string) ([]*Session, error) {
	if subject == "" && sid == "" {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Session
	for k, s := range m.sessions {
		if s.Identity.Issuer != issuer {
			continue
		}
		if sid != "" && s.SID != sid {
			continue
		}
		if subject != "" && s.Identity.Subject != subject {
			continue
		}
		out = append(out, cloneSession(s))
		delete(m.sessions, k)
	}
	return out, nil
}
