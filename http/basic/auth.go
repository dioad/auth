package basic

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/mitchellh/go-homedir"
	"golang.org/x/crypto/bcrypt"
)

// BasicAuthPair holds a username and its bcrypt-hashed password.
//
//nolint:revive // stutters, but is used externally (e.g. dioad/connect) as basic.BasicAuthPair; renaming is a breaking change
type BasicAuthPair struct {
	User           string
	HashedPassword string
}

// NewBasicAuthPairWithPlainPassword hashes password and returns a BasicAuthPair for user.
// It returns an error wrapping ErrInvalidUsername for a user that cannot be
// stored in an htpasswd-style file; see ValidateUsername.
func NewBasicAuthPairWithPlainPassword(user, password string) (BasicAuthPair, error) {
	if err := ValidateUsername(user); err != nil {
		return BasicAuthPair{}, err
	}
	hashedPassword, err := hashPassword(password)
	if err != nil {
		return BasicAuthPair{}, err
	}

	return BasicAuthPair{User: user, HashedPassword: hashedPassword}, nil
}

// VerifyPassword reports whether password matches p's stored hash. A wrong
// password is (false, nil); an error means the stored hash is unusable.
func (p BasicAuthPair) VerifyPassword(password string) (bool, error) {
	err := bcrypt.CompareHashAndPassword([]byte(p.HashedPassword), []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ClientAuth adds HTTP Basic credentials to outgoing requests.
//
// Config.User and Config.Password, when User is set, are sent with every
// request. Otherwise each request gets the netrc entry for its own host, read
// from Config.NetRCFile, else the file named by NETRC, else .netrc in the
// user's home directory; a request to a host without an entry is sent without
// credentials. A ClientAuth is safe for concurrent use.
type ClientAuth struct {
	Config ClientConfig

	netrcOnce sync.Once
	netrc     *NetrcProvider
}

// AddAuth sets the Basic credentials for req's host on req. It returns an
// error only when the netrc file exists but cannot be read.
func (a *ClientAuth) AddAuth(req *http.Request) error {
	user, password, ok, err := a.credentials(req.URL.Hostname())
	if err != nil {
		return fmt.Errorf("failed to read basic auth credentials: %w", err)
	}
	if ok {
		req.SetBasicAuth(user, password)
	}
	return nil
}

// Transport returns an http.RoundTripper that adds a's credentials to a copy
// of each request before sending it with base, or http.DefaultTransport when
// base is nil.
func (a *ClientAuth) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &clientAuthTransport{auth: a, base: base}
}

// HTTPClient returns an *http.Client that authenticates every request with a.
func (a *ClientAuth) HTTPClient() *http.Client {
	return &http.Client{Transport: a.Transport(nil)}
}

func (a *ClientAuth) credentials(host string) (user, password string, ok bool, err error) {
	if a.Config.User != "" {
		return a.Config.User, a.Config.Password.UnmaskedString(), true, nil
	}
	a.netrcOnce.Do(func() { a.netrc = NewNetrcProvider(a.Config.NetRCFile) })
	return a.netrc.Lookup(host)
}

type clientAuthTransport struct {
	auth *ClientAuth
	base http.RoundTripper
}

func (t *clientAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if err := t.auth.AddAuth(req); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// LoadBasicAuthFromFile reads an htpasswd-style file at filePath into an
// AuthMap, strictly, as ParseAuthMap does. The file must be a regular file that
// neither its group nor others can read or write.
func LoadBasicAuthFromFile(filePath string) (AuthMap, error) {
	expFilePath, err := homedir.Expand(filePath)
	if err != nil {
		return nil, err
	}
	filePathClean := filepath.Clean(expFilePath)
	// #nosec G304
	f, err := os.Open(filePathClean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("basic auth file %s is not a regular file", filePathClean)
	}
	if stat.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("basic auth file permissions %v for %s are too open: group and others must have no access", stat.Mode().Perm(), filePathClean)
	}

	authMap, err := ParseAuthMap(f)
	if err != nil {
		return nil, fmt.Errorf("failed to parse basic auth file %s: %w", filePathClean, err)
	}
	return authMap, nil
}

// LoadBasicAuthFromFileOrEmpty behaves like LoadBasicAuthFromFile, except a
// missing file returns an empty AuthMap and a nil error instead of the
// underlying os.Open error. Other errors (bad permissions, unreadable file)
// are returned unchanged. Useful for callers that treat "no credentials file
// yet" as a valid, empty starting state rather than a failure.
func LoadBasicAuthFromFileOrEmpty(filePath string) (AuthMap, error) {
	authMap, err := LoadBasicAuthFromFile(filePath)
	if errors.Is(err, fs.ErrNotExist) {
		return AuthMap{}, nil
	}
	return authMap, err
}

// ErrMalformedLine is returned by ParseAuthMap and LoadBasicAuthFromFile for
// a line that is not blank, not a "#" comment, and not a "user:hash" entry
// whose user passes ValidateUsername.
var ErrMalformedLine = errors.New("malformed basic auth line")

// LoadBasicAuthFromReader reads htpasswd-style "user:hash" lines from reader
// into an AuthMap. Blank lines and "#" comments are ignored; malformed lines
// are skipped. Use LoadBasicAuthFromFile to have them reported instead.
func LoadBasicAuthFromReader(reader io.Reader) AuthMap {
	scanner := bufio.NewScanner(reader)

	return LoadBasicAuthFromScanner(scanner)
}

// LoadBasicAuthFromScanner reads htpasswd-style "user:hash" lines from
// scanner into an AuthMap. Blank lines and "#" comments are ignored;
// malformed lines are skipped.
func LoadBasicAuthFromScanner(scanner *bufio.Scanner) AuthMap {
	userMap := make(AuthMap)
	for scanner.Scan() {
		if user, hash, ok := parseLine(scanner.Text()); ok {
			userMap.AddUserWithHashedPassword(user, hash)
		}
	}
	return userMap
}

// parseLine splits a "user:hash" line. It reports false for blank lines,
// comments, and lines missing either part.
func parseLine(line string) (string, string, bool) {
	if isIgnorableLine(line) {
		return "", "", false
	}
	user, hash, found := strings.Cut(strings.TrimSpace(line), ":")
	if !found || user == "" || hash == "" {
		return "", "", false
	}
	return user, hash, true
}

func isIgnorableLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}
