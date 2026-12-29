package oauth

import (
	"context"
	"sync"
)

// Store is where a Handler keeps what a sign-in needs between requests and processes: per install, by key, and the
// clients registered by DCR, per authorization server and redirect URL. Values are opaque JSON. Tokens and client
// secrets are among them, and are credentials: seal what you keep at rest (encrypt it with a key you hold outside the
// store), as you would any other. MemoryStore is one for tests and samples.
type Store interface {
	// Get gives what's kept for an install under key, or nil.
	Get(ctx context.Context, install, key string) ([]byte, error)
	// Set keeps value for an install under key; nil deletes it.
	Set(ctx context.Context, install, key string, value []byte) error
	// Client gives the client registered by DCR with an authorization server, by its URL as discovery found it, for a
	// redirect URL, or nil.
	Client(ctx context.Context, issuer, redirectURL string) ([]byte, error)
	// SetClient keeps the client registered with an authorization server for a redirect URL; nil deletes it.
	SetClient(ctx context.Context, issuer, redirectURL string, client []byte) error
	// Lock runs fn holding the install's lock, which another call to Lock for the same install, in this process or
	// another, waits for: a refresh runs under it, so that a provider that rotates refresh tokens isn't sent the same
	// one twice. A mutex does in one process; across processes, a row lock (SELECT … FOR UPDATE) or a lease, with Get
	// and Set inside fn reading and writing under it. Where everything the handler does for an install already runs
	// under such a lock, run fn.
	Lock(ctx context.Context, install string, fn func(ctx context.Context) error) error
}

// MemoryStore keeps everything in this process's memory and locks only within it. Not for production: it forgets every
// sign-in when the process exits, and holds tokens unsealed. The zero value is ready to use.
type MemoryStore struct {
	mu       sync.Mutex
	installs map[string]map[string][]byte
	clients  map[[2]string][]byte
	locks    map[string]*memoryLock
}

type memoryLock struct {
	held  chan struct{}
	users int
}

var _ Store = (*MemoryStore)(nil)

// Get gives what's kept for an install under key, or nil.
func (s *MemoryStore) Get(_ context.Context, install, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.installs[install][key], nil
}

// Set keeps value for an install under key; nil deletes it.
func (s *MemoryStore) Set(_ context.Context, install, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value == nil {
		delete(s.installs[install], key)
		return nil
	}
	if s.installs == nil {
		s.installs = map[string]map[string][]byte{}
	}
	if s.installs[install] == nil {
		s.installs[install] = map[string][]byte{}
	}
	s.installs[install][key] = value
	return nil
}

// Client gives the client registered with an authorization server for a redirect URL, or nil.
func (s *MemoryStore) Client(_ context.Context, issuer, redirectURL string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.clients[[2]string{issuer, redirectURL}], nil
}

// SetClient keeps the client registered with an authorization server for a redirect URL; nil deletes it.
func (s *MemoryStore) SetClient(_ context.Context, issuer, redirectURL string, client []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := [2]string{issuer, redirectURL}
	if client == nil {
		delete(s.clients, k)
		return nil
	}
	if s.clients == nil {
		s.clients = map[[2]string][]byte{}
	}
	s.clients[k] = client
	return nil
}

// Lock runs fn holding the install's lock, within this process.
func (s *MemoryStore) Lock(ctx context.Context, install string, fn func(ctx context.Context) error) error {
	s.mu.Lock()
	if s.locks == nil {
		s.locks = map[string]*memoryLock{}
	}
	l := s.locks[install]
	if l == nil {
		l = &memoryLock{held: make(chan struct{}, 1)}
		s.locks[install] = l
	}
	l.users++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if l.users--; l.users == 0 {
			delete(s.locks, install)
		}
		s.mu.Unlock()
	}()
	select {
	case l.held <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-l.held }()
	return fn(ctx)
}
