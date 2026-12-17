package moqt

import (
	"fmt"
	"sync"
)

type EndpointRole uint8

const (
	ClientEndpoint EndpointRole = iota
	ServerEndpoint
)

// SessionState enforces the draft's setup ordering, request-ID parity and
// per-session Track Alias uniqueness. Stream creation and control dispatch are
// supplied by a transport adapter outside this package.
type SessionState struct {
	mu                       sync.Mutex
	role                     EndpointRole
	sentSetup, receivedSetup bool
	nextRequestID            uint64
	requestIDs               map[uint64]struct{}
	aliases                  map[uint64]TrackName
	goAway                   bool
}

func NewSessionState(role EndpointRole) *SessionState {
	next := uint64(0)
	if role == ServerEndpoint {
		next = 1
	}
	return &SessionState{role: role, nextRequestID: next, requestIDs: make(map[uint64]struct{}), aliases: make(map[uint64]TrackName)}
}

func (s *SessionState) MarkSetupSent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sentSetup {
		return fmt.Errorf("%w: duplicate local SETUP", ErrProtocol)
	}
	s.sentSetup = true
	return nil
}
func (s *SessionState) MarkSetupReceived() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.receivedSetup {
		return fmt.Errorf("%w: duplicate peer SETUP", ErrProtocol)
	}
	s.receivedSetup = true
	return nil
}
func (s *SessionState) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sentSetup && s.receivedSetup
}

// ValidateRequestID checks that a new request uses the parity of its sender
// and that the identifier has not appeared previously on this session.
func (s *SessionState) ValidateRequestID(sender EndpointRole, id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := uint64(0)
	if sender == ServerEndpoint {
		want = 1
	}
	if id&1 != want {
		return fmt.Errorf("%w: request ID parity", ErrProtocol)
	}
	if _, ok := s.requestIDs[id]; ok {
		return fmt.Errorf("%w: duplicate request ID", ErrProtocol)
	}
	s.requestIDs[id] = struct{}{}
	return nil
}

func (s *SessionState) NextRequestID() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextRequestID
	if _, ok := s.requestIDs[id]; ok {
		return 0, fmt.Errorf("%w: request ID space exhausted", ErrProtocol)
	}
	s.requestIDs[id] = struct{}{}
	if id > ^uint64(0)-2 {
		return id, nil
	}
	s.nextRequestID = id + 2
	return id, nil
}

func (s *SessionState) RegisterTrackAlias(alias uint64, name TrackName) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.aliases[alias]; ok {
		return fmt.Errorf("%w: duplicate Track Alias", ErrProtocol)
	}
	s.aliases[alias] = TrackName{Namespace: cloneNamespace(name.Namespace), Name: append([]byte(nil), name.Name...)}
	return nil
}
func (s *SessionState) ResolveTrackAlias(alias uint64) (TrackName, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.aliases[alias]
	if !ok {
		return TrackName{}, false
	}
	return TrackName{Namespace: cloneNamespace(n.Namespace), Name: append([]byte(nil), n.Name...)}, true
}

func (s *SessionState) MarkGoAway() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.goAway {
		return fmt.Errorf("%w: duplicate GOAWAY", ErrProtocol)
	}
	s.goAway = true
	return nil
}
func (s *SessionState) CanInitiateRequest() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.goAway }
