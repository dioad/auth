package htpasswd

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	basicauth "github.com/dioad/auth/http/basic"
)

// Store is a basic-auth credentials store backed by an htpasswd file that can
// be updated after the server has started serving requests. It wraps
// basicauth.Handler - which owns the actual credential comparison,
// WWW-Authenticate/realm handling - and keeps it in sync with the on-disk
// htpasswd file: a missing file is a valid, empty starting state (not an
// error), and SetPassword both persists to disk (via SetPassword in this
// package) and updates the live, in-memory credentials the wrapped Handler
// authenticates against, all in one call.
type Store struct {
	path    string
	opts    []Option
	handler *basicauth.Handler
	mu      sync.Mutex // serializes updates to the on-disk file and the live auth map

	// digest identifies the file content the live auth map was loaded from, and
	// version the file it was read from, so Refresh can notice a write by
	// another process such as a command-line tool.
	digest  [sha256.Size]byte
	version os.FileInfo

	// generation increases whenever the credentials change, however the change
	// arrived. A session holder compares it to revoke sessions that predate a
	// password change.
	generation atomic.Uint64
}

// NewStore creates a Store backed by the htpasswd-style file at
// path. A missing file is not an error - HasUsers reports false and the
// wrapped Handler starts with no credentials, exactly the state a
// first-run service is in before any account has been created.
func NewStore(path string, cfg basicauth.ServerConfig, opts ...Option) (*Store, error) {
	expPath, err := credentialPath(path)
	if err != nil {
		return nil, err
	}

	snap, err := readCredentials(expPath)
	if err != nil {
		return nil, fmt.Errorf("htpasswd: failed to load credentials file %q: %w", path, err)
	}

	cfg.HTPasswdFile = expPath
	handler, err := basicauth.NewHandlerWithMap(cfg, snap.authMap)
	if err != nil {
		return nil, fmt.Errorf("htpasswd: %w", err)
	}

	return &Store{path: expPath, opts: opts, handler: handler, digest: snap.digest, version: snap.version}, nil
}

// Path returns the htpasswd file the store persists to.
func (s *Store) Path() string {
	return s.path
}

// HasUsers reports whether any account currently exists, noticing an
// account created by another process since the last check. When the file
// cannot be read it reports what was last loaded. Safe to call concurrently
// with SetPassword.
func (s *Store) HasUsers() bool {
	_ = s.Refresh()
	return len(s.handler.AuthMap()) > 0
}

// Generation identifies the current credentials; it changes whenever they do.
func (s *Store) Generation() uint64 {
	return s.generation.Load()
}

// Refresh reloads the credentials when the file may no longer hold what the
// live map was loaded from, as after a command-line tool wrote it, and
// advances Generation if they changed. It is cheap when the file is unchanged:
// one stat, compared against the file last read. An unreadable or malformed
// file is an error, every time until it is fixed, and leaves the live
// credentials as they were; callers that grant access must treat that as a
// refusal.
func (s *Store) Refresh() error {
	version, err := statCredentials(s.path)
	if err != nil {
		return fmt.Errorf("htpasswd: failed to inspect credentials file %q: %w", s.path, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if sameVersion(s.version, version) {
		return nil
	}
	if err := s.loadLocked(); err != nil {
		return fmt.Errorf("htpasswd: failed to refresh credentials file %q: %w", s.path, err)
	}
	return nil
}

// Authenticate reports whether username and password match a current account.
// It refreshes first, so a password changed by another writer takes effect at once,
// and fails closed when the credentials file cannot be read. Like
// basic.AuthMap.Authenticate, which it uses, it takes about as long for an
// unknown username as for a known one.
func (s *Store) Authenticate(username, password string) (bool, error) {
	if err := s.Refresh(); err != nil {
		return false, err
	}
	return s.handler.AuthMap().Authenticate(username, password)
}

// Wrap applies HTTP Basic authentication, checked against the live
// credential set - a credential added via SetPassword after Wrap has
// already been composed into a running server's middleware chain is
// honored on the very next request, with no server restart required.
//
// The handler throttles failed logins as cfg.Throttle says: by default a
// client address that sends ten wrong passwords within five minutes is
// refused with 429 for the next five, whatever it sends.
func (s *Store) Wrap(next http.Handler) http.Handler {
	wrapped := s.handler.Wrap(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.Refresh(); err != nil {
			http.Error(w, "local credentials are unavailable", http.StatusServiceUnavailable)
			return
		}
		wrapped.ServeHTTP(w, r)
	})
}

// SetPassword bcrypt-hashes password and writes (or updates) the
// user:hash entry for username in the on-disk htpasswd file, then updates
// the live credentials the Wrap-returned middleware authenticates against.
func (s *Store) SetPassword(username, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := SetPassword(s.path, username, password, s.opts...); err != nil {
		return err
	}
	return s.reload()
}

// CreateFirstAccount creates an account only if the authoritative credentials
// file is empty, then updates the live credentials. If another writer won,
// it refreshes the live map before returning ErrAccountAlreadyExists.
func (s *Store) CreateFirstAccount(username, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	err := CreateFirstAccount(s.path, username, password, s.opts...)
	if err != nil {
		if errors.Is(err, ErrAccountAlreadyExists) {
			if reloadErr := s.reload(); reloadErr != nil {
				return fmt.Errorf("%w (also failed to reload credentials: %w)", err, reloadErr)
			}
		}
		return err
	}
	return s.reload()
}

func (s *Store) reload() error {
	if err := s.loadLocked(); err != nil {
		return fmt.Errorf("htpasswd: failed to reload credentials file %q after write: %w", s.path, err)
	}
	return nil
}

// loadLocked reads the file into the live map, advancing Generation if the
// credentials changed. A failed read changes nothing, so the next Refresh
// reads the file again. Callers must hold s.mu.
func (s *Store) loadLocked() error {
	snap, err := readCredentials(s.path)
	if err != nil {
		return err
	}
	s.handler.SetAuthMap(snap.authMap)
	s.version = snap.version
	if snap.digest != s.digest {
		s.digest = snap.digest
		s.generation.Add(1)
	}
	return nil
}
