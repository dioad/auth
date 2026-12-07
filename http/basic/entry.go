package basic

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
)

// MaxUsernameLength is the longest username, in bytes, that an htpasswd-style
// file may hold.
const MaxUsernameLength = 256

var (
	// ErrInvalidUsername is returned for a username that cannot be written to
	// an htpasswd-style file and read back unchanged.
	ErrInvalidUsername = errors.New("invalid username")

	// ErrInvalidHash is returned for a password hash that cannot be written to
	// an htpasswd-style file and read back unchanged.
	ErrInvalidHash = errors.New("invalid password hash")

	// ErrDuplicateUser is returned by ParseAuthMap for a file that names the
	// same user twice.
	ErrDuplicateUser = errors.New("duplicate user")
)

// ValidateUsername reports whether name can be stored as an htpasswd-style
// entry. A name must be non-empty, at most MaxUsernameLength bytes, and free of
// ':' and control characters; it must not start with '#', which marks a
// comment, or start or end with whitespace, which a reader trims.
func ValidateUsername(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: empty", ErrInvalidUsername)
	case len(name) > MaxUsernameLength:
		return fmt.Errorf("%w: longer than %d bytes", ErrInvalidUsername, MaxUsernameLength)
	case strings.HasPrefix(name, "#"):
		return fmt.Errorf("%w: starts with '#'", ErrInvalidUsername)
	case strings.TrimSpace(name) != name:
		return fmt.Errorf("%w: starts or ends with whitespace", ErrInvalidUsername)
	case strings.ContainsRune(name, ':'):
		return fmt.Errorf("%w: contains ':'", ErrInvalidUsername)
	case strings.ContainsFunc(name, unicode.IsControl):
		return fmt.Errorf("%w: contains a control character", ErrInvalidUsername)
	}
	return nil
}

func validateHash(hash string) error {
	if hash == "" || strings.ContainsFunc(hash, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return ErrInvalidHash
	}
	return nil
}

// ParseAuthMap reads htpasswd-style "user:hash" lines from r. Blank lines and
// "#" comments are skipped. Unlike LoadBasicAuthFromReader it fails on the
// first malformed line, naming its line number, on a user named twice, and on
// a read error, so a file it accepts is exactly what WriteAuthMap would write.
func ParseAuthMap(r io.Reader) (AuthMap, error) {
	authMap := make(AuthMap)
	scanner := bufio.NewScanner(r)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if isIgnorableLine(line) {
			continue
		}
		user, hash, ok := parseLine(line)
		if !ok || ValidateUsername(user) != nil || validateHash(hash) != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber, ErrMalformedLine)
		}
		if authMap.UserExists(user) {
			return nil, fmt.Errorf("line %d: %w %q", lineNumber, ErrDuplicateUser, user)
		}
		authMap.AddUserWithHashedPassword(user, hash)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return authMap, nil
}

// WriteAuthMap writes authMap to w as "user:hash" lines sorted by user, so
// repeated writes of the same credentials produce the same bytes. It writes
// nothing and returns an error wrapping ErrInvalidUsername or ErrInvalidHash
// if any entry could not be read back unchanged by ParseAuthMap.
func WriteAuthMap(w io.Writer, authMap AuthMap) error {
	users := make([]string, 0, len(authMap))
	for user, pair := range authMap {
		if err := ValidateUsername(user); err != nil {
			return err
		}
		if err := validateHash(pair.HashedPassword); err != nil {
			return fmt.Errorf("%w for user %q", err, user)
		}
		users = append(users, user)
	}
	sort.Strings(users)

	var b strings.Builder
	for _, user := range users {
		b.WriteString(user)
		b.WriteByte(':')
		b.WriteString(authMap[user].HashedPassword)
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}
