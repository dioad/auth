// Package htpasswd manages the bcrypt-hashed, htpasswd-style credentials file
// that the parent package, github.com/dioad/auth/http/basic, reads to
// authenticate requests. It is the write side: it creates and updates the file
// safely, and keeps a running server's credentials in step with it.
//
// Writers are serialised across goroutines and across processes, so a service
// and a command-line tool can both change the same file. Every write replaces
// the file atomically and leaves it readable only by its owner. CreateFirstAccount
// lets exactly one of several concurrent callers create the first account.
//
// A Store wraps a basic.Handler and notices changes made by other writers, so a
// password changed from the command line takes effect without a restart.
package htpasswd

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	basicauth "github.com/dioad/auth/http/basic"
	"github.com/mitchellh/go-homedir"
)

// ErrAccountAlreadyExists is returned when CreateFirstAccount finds an
// existing account in the authoritative credentials file.
var ErrAccountAlreadyExists = errors.New("a local account already exists")

// defaultLockSuffix is appended to the credentials file's path to name its
// cross-process lock file.
const defaultLockSuffix = ".lock"

// Option adjusts how the credentials file is managed.
type Option func(*options)

type options struct {
	lockSuffix string
}

func newOptions(opts []Option) options {
	o := options{lockSuffix: defaultLockSuffix}
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// WithLockSuffix names the lock file by appending suffix to the credentials
// file's path; the default is ".lock". Every process that writes the file must
// use the same suffix, because the lock is what serialises them. A program that
// already has writers in the field keeps the suffix they use.
func WithLockSuffix(suffix string) Option {
	return func(o *options) { o.lockSuffix = suffix }
}

// SetPassword bcrypt-hashes password and writes (or updates) the user:hash entry for
// username in the htpasswd-style credentials file at path, creating the file and its
// parent directory if necessary. Entries for other users already in the file are
// preserved; calling this again with the same username replaces that user's password.
// The file is always left with 0600 permissions, regardless of any prior mode.
func SetPassword(path, username, password string, opts ...Option) error {
	return updatePassword(path, username, password, false, newOptions(opts))
}

// CreateFirstAccount creates an account only if the authoritative credentials
// file is empty. The check and durable write are serialized with all
// SetPassword calls, including writers in other processes.
func CreateFirstAccount(path, username, password string, opts ...Option) error {
	return updatePassword(path, username, password, true, newOptions(opts))
}

func updatePassword(path, username, password string, firstOnly bool, o options) error {
	expPath, err := credentialPath(path)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(expPath), 0o700); err != nil { // #nosec G703 -- path is the operator-configured htpasswd file
		return fmt.Errorf("failed to create directory for htpasswd file: %w", err)
	}

	if err := basicauth.ValidateUsername(username); err != nil {
		return err
	}
	pair, err := basicauth.NewBasicAuthPairWithPlainPassword(username, password)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	return withCredentialLock(expPath, o.lockSuffix, func() error {
		authMap, err := loadExisting(expPath)
		if err != nil {
			return err
		}
		if firstOnly && len(authMap) != 0 {
			return ErrAccountAlreadyExists
		}
		authMap[username] = pair
		return writeAuthMap(expPath, authMap)
	})
}

// HasUsers reports whether path currently contains any local accounts. Unlike
// Store.HasUsers, it rereads the authoritative file so callers that gate
// unauthenticated bootstrap routes do not rely on a stale in-memory snapshot.
func HasUsers(path string) (bool, error) {
	expPath, err := credentialPath(path)
	if err != nil {
		return false, err
	}
	authMap, err := loadExisting(expPath)
	if err != nil {
		return false, fmt.Errorf("htpasswd: failed to load credentials file %q: %w", path, err)
	}
	return len(authMap) > 0, nil
}

func credentialPath(path string) (string, error) {
	expanded, err := homedir.Expand(path)
	if err != nil {
		return "", fmt.Errorf("failed to expand htpasswd file path %q: %w", path, err)
	}
	if expanded == "" {
		return "", errors.New("htpasswd file path is empty")
	}

	absolute, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("failed to resolve htpasswd file path %q: %w", path, err)
	}
	if _, err := os.Lstat(absolute); err == nil { // #nosec G703 -- path is the operator-configured htpasswd file
		resolved, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			return "", fmt.Errorf("failed to resolve htpasswd file symlink %q: %w", path, err)
		}
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to inspect htpasswd file path %q: %w", path, err)
	}
	return absolute, nil
}

// loadExisting reads path's existing entries, if any. A missing file is not an error -
// it means SetPassword is creating the credentials file for the first time.
func loadExisting(path string) (basicauth.AuthMap, error) {
	snap, err := readCredentials(path)
	return snap.authMap, err
}

// snapshot is one read of the credentials file.
type snapshot struct {
	authMap basicauth.AuthMap

	// digest identifies the exact bytes authMap was parsed from. A missing
	// file and an empty one share a digest.
	digest [sha256.Size]byte

	// version identifies the file that was read, so a later stat can tell
	// cheaply whether it may have changed. It is nil for a missing file.
	version os.FileInfo
}

// readCredentials reads and parses path.
func readCredentials(path string) (snapshot, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-configured htpasswd file
	if os.IsNotExist(err) {
		return snapshot{authMap: basicauth.AuthMap{}, digest: sha256.Sum256(nil)}, nil
	}
	if err != nil {
		return snapshot{}, fmt.Errorf("failed to open existing htpasswd file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return snapshot{}, fmt.Errorf("failed to inspect existing htpasswd file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return snapshot{}, fmt.Errorf("existing htpasswd path %q is not a regular file", path)
	}
	content, err := io.ReadAll(f)
	if err != nil {
		return snapshot{}, fmt.Errorf("failed to read existing htpasswd file %q: %w", path, err)
	}
	authMap, err := basicauth.ParseAuthMap(bytes.NewReader(content))
	if err != nil {
		return snapshot{}, fmt.Errorf("existing htpasswd file %q: %w", path, err)
	}
	return snapshot{authMap: authMap, digest: sha256.Sum256(content), version: info}, nil
}

// statCredentials returns path's file information, or nil when it does not
// exist.
func statCredentials(path string) (os.FileInfo, error) {
	info, err := os.Stat(path) // #nosec G703 -- path is the operator-configured htpasswd file
	if os.IsNotExist(err) {
		return nil, nil //nolint:nilnil // a nil FileInfo is how sameVersion records an absent file
	}
	return info, err
}

// sameVersion reports whether two stats of the credentials file describe the
// same contents. A writer in this package replaces the file, so its writes
// always produce a different file; an in-place edit changes the size or the
// modification time, which file systems record to the nanosecond or close to
// it.
func sameVersion(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// writeAuthMap serialises authMap as sorted "user:hash" lines and writes it to path
// with 0600 permissions, overwriting any existing file. Sorting keeps the file's
// line order stable across repeated writes.
func writeAuthMap(path string, authMap basicauth.AuthMap) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".htpasswd-*") // #nosec G304 -- path is the operator-configured htpasswd file
	if err != nil {
		return fmt.Errorf("failed to create temporary htpasswd file: %w", err)
	}
	tempPath := f.Name()

	if err := writeAuthEntries(f, authMap); err != nil {
		_ = os.Remove(tempPath) // #nosec G703 -- temporary file is within the configured credentials directory
		return err
	}
	if err := os.Rename(tempPath, path); err != nil { // #nosec G703 -- both paths are within the configured credentials directory
		_ = os.Remove(tempPath) // #nosec G703 -- temporary file is within the configured credentials directory
		return fmt.Errorf("failed to replace htpasswd file: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("failed to sync htpasswd directory: %w", err)
	}
	return nil
}

// writeAuthEntries restricts f to its owner, writes authMap's entries to it,
// flushes them to stable storage and closes it. The flush comes before the
// caller renames f over the credentials file: without it a crash could leave
// the rename durable but the contents not, and an empty credentials file
// reads as a service with no accounts yet.
func writeAuthEntries(f *os.File, authMap basicauth.AuthMap) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to set htpasswd file permissions: %w", err)
	}

	writeErr := basicauth.WriteAuthMap(f, authMap)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if closeErr := f.Close(); closeErr != nil && writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("failed to write htpasswd file: %w", writeErr)
	}
	return nil
}
