package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"
)

// SessionLifetime is counted from the sign-in here. It is Keycloak's default
// limit for the Broker's session, which can still end first: it may have
// started earlier, at another application.
const SessionLifetime = 10 * time.Hour

// PendingLifetime is how long a sign-in that left for the Broker may take to
// come back.
const PendingLifetime = 10 * time.Minute

// Session is a Person signed in here.
type Session struct {
	Subject string
	Email   string
	// RawIDToken is sent back to the Broker as `id_token_hint` at sign-out,
	// so that the Broker does not ask the Person to confirm.
	RawIDToken string
	SignedInAt time.Time
}

// Pending is a sign-in that left for the Broker and has not come back.
type Pending struct {
	State     string
	Nonce     string
	Verifier  string
	StartedAt time.Time
}

// Store keeps both kinds in memory: a restart signs everybody out, which an
// example can afford.
type Store struct {
	mu       sync.Mutex
	now      func() time.Time
	sessions map[string]Session
	pending  map[string]Pending
}

func NewStore(now func() time.Time) *Store {
	return &Store{now: now, sessions: map[string]Session{}, pending: map[string]Pending{}}
}

// RandomToken has 256 bits, for a cookie, a state, a nonce or a verifier.
func RandomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// StartSession always makes a new identifier, so that a cookie set before
// the sign-in never names a signed-in session. It also deletes every session
// whose lifetime is over.
func (s *Store) StartSession(session Session) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, old := range s.sessions {
		if s.now().Sub(old.SignedInAt) >= SessionLifetime {
			delete(s.sessions, id)
		}
	}
	id := RandomToken()
	session.SignedInAt = s.now()
	s.sessions[id] = session
	return id
}

// Session returns the session and deletes it once its lifetime is over.
func (s *Store) Session(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok {
		return Session{}, false
	}
	if s.now().Sub(session.SignedInAt) >= SessionLifetime {
		delete(s.sessions, id)
		return Session{}, false
	}
	return session, true
}

// EndSession deletes the session and returns it, so that the sign-out can
// still send its ID token to the Broker.
func (s *Store) EndSession(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	delete(s.sessions, id)
	return session, ok
}

// StartPending also deletes every pending sign-in that never came back, so
// that the map does not grow with each visitor who leaves at the Broker.
func (s *Store) StartPending(pending Pending) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, old := range s.pending {
		if s.now().Sub(old.StartedAt) >= PendingLifetime {
			delete(s.pending, id)
		}
	}
	id := RandomToken()
	pending.StartedAt = s.now()
	s.pending[id] = pending
	return id
}

// TakePending returns the pending sign-in once: a second callback with the
// same cookie finds nothing. An answer with another state leaves it in place,
// so that an older tab does not end the sign-in of a newer one.
func (s *Store) TakePending(id, state string) (Pending, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.pending[id]
	if !ok || subtle.ConstantTimeCompare([]byte(state), []byte(pending.State)) != 1 {
		return Pending{}, false
	}
	delete(s.pending, id)
	if s.now().Sub(pending.StartedAt) >= PendingLifetime {
		return Pending{}, false
	}
	return pending, true
}
