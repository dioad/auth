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
	"sort"
	"strings"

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
	authMap, _, err := readCredentials(path)
	return authMap, err
}

// readCredentials returns path's entries together with a digest of the exact
// bytes they were parsed from, so a caller can tell later whether the file
// changed. A missing file and an empty one are the same state and share a
// digest.
func readCredentials(path string) (basicauth.AuthMap, [sha256.Size]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- path is the operator-configured htpasswd file
	if err != nil {
		if os.IsNotExist(err) {
			return basicauth.AuthMap{}, sha256.Sum256(nil), nil
		}
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to open existing htpasswd file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to inspect existing htpasswd file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, [sha256.Size]byte{}, fmt.Errorf("existing htpasswd path %q is not a regular file", path)
	}
	content, err := io.ReadAll(f)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to read existing htpasswd file %q: %w", path, err)
	}
	if err := validateAuthFile(path, content); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return basicauth.LoadBasicAuthFromReader(bytes.NewReader(content)), sha256.Sum256(content), nil
}

func validateAuthFile(path string, content []byte) error {
	lines := strings.Split(string(content), "\n")
	seen := make(map[string]struct{}, len(lines))
	entries := 0
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		username, hash, ok := strings.Cut(line, ":")
		if !ok || username == "" || hash == "" {
			return fmt.Errorf("existing htpasswd file %q has a malformed entry on line %d", path, i+1)
		}
		if _, exists := seen[username]; exists {
			return fmt.Errorf("existing htpasswd file %q has duplicate username %q", path, username)
		}
		seen[username] = struct{}{}
		entries++
	}
	if len(basicauth.LoadBasicAuthFromReader(bytes.NewReader(content))) != entries {
		return fmt.Errorf("existing htpasswd file %q contains entries that cannot be loaded", path)
	}
	return nil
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

// writeAuthEntries restricts f to its owner, writes authMap's entries to it
// and closes it.
func writeAuthEntries(f *os.File, authMap basicauth.AuthMap) error {
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to set htpasswd file permissions: %w", err)
	}

	users := make([]string, 0, len(authMap))
	for user := range authMap {
		users = append(users, user)
	}
	sort.Strings(users)

	var writeErr error
	for _, user := range users {
		if _, err := fmt.Fprintf(f, "%s:%s\n", user, authMap[user].HashedPassword); err != nil {
			writeErr = err
			break
		}
	}
	if closeErr := f.Close(); closeErr != nil && writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return fmt.Errorf("failed to write htpasswd file: %w", writeErr)
	}
	return nil
}
