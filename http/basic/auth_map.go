package basic

import (
	"crypto/rand"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// AuthMap is a user and password pair.
type AuthMap map[string]BasicAuthPair

// UserExists returns true if the user exists.
func (m AuthMap) UserExists(user string) bool {
	_, ok := m[user]
	return ok
}

// Authenticate reports whether user exists and password is theirs. A wrong
// password or an unknown user is (false, nil); an error means the user's
// stored hash is unusable.
//
// An unknown user's password is still checked, against a throwaway hash, so
// the answer takes about as long whether or not the account exists and
// response timing does not reveal which usernames are valid.
func (m AuthMap) Authenticate(user, password string) (bool, error) {
	pair, ok := m[user]
	if !ok {
		_ = bcrypt.CompareHashAndPassword(unknownUserHash(), []byte(password))
		return false, nil
	}
	return pair.VerifyPassword(password)
}

// unknownUserHash is a hash of a random secret, at the cost new passwords
// are hashed with, for Authenticate to compare against for unknown users.
var unknownUserHash = sync.OnceValue(func() []byte {
	secret := make([]byte, 16)
	_, _ = rand.Read(secret)
	hash, _ := bcrypt.GenerateFromPassword(secret, bcrypt.DefaultCost)
	return hash
})

// AddUserWithPlainPassword hashes password and stores it for user, replacing
// any existing entry. It changes nothing and returns an error for a user that
// fails ValidateUsername or a password bcrypt cannot hash, such as one longer
// than 72 bytes.
func (m AuthMap) AddUserWithPlainPassword(user, password string) error {
	pair, err := NewBasicAuthPairWithPlainPassword(user, password)
	if err != nil {
		return err
	}
	m[user] = pair
	return nil
}

// AddUserWithHashedPassword if user already exists it will over ride it.
func (m AuthMap) AddUserWithHashedPassword(user, hashedPassword string) {
	m[user] = BasicAuthPair{User: user, HashedPassword: hashedPassword}
}
