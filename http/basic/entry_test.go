package basic

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testHash = "$2a$10$abcdefghijklmnopqrstuv"

func TestValidateUsername(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		username string
		valid    bool
	}{
		{"plain", "alice", true},
		{"email", "alice@example.com", true},
		{"inner space", "alice smith", true},
		{"unicode letters", "ålice", true},
		{"max length", strings.Repeat("a", MaxUsernameLength), true},
		{"empty", "", false},
		{"too long", strings.Repeat("a", MaxUsernameLength+1), false},
		{"colon", "root:" + testHash, false},
		{"newline injection", "bob\nroot", false},
		{"carriage return", "bob\r", false},
		{"tab", "bob\tx", false},
		{"nul", "bob\x00", false},
		{"comment marker", "#bob", false},
		{"leading space", " bob", false},
		{"trailing space", "bob ", false},
		{"non-breaking trailing space", "bob ", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateUsername(tt.username)
			if tt.valid {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrInvalidUsername)
		})
	}
}

func TestNewBasicAuthPairWithPlainPassword_RejectsInvalidUsername(t *testing.T) {
	t.Parallel()

	_, err := NewBasicAuthPairWithPlainPassword("root:"+testHash+"\nbob", "pw")
	assert.ErrorIs(t, err, ErrInvalidUsername)
}

func TestParseAuthMap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		users   []string
		wantErr error
	}{
		{"entries comments and blanks", "# comment\nalice:" + testHash + "\n\n  bob:" + testHash + "  \r\n", []string{"alice", "bob"}, nil},
		{"empty", "", nil, nil},
		{"missing hash", "alice:\n", nil, ErrMalformedLine},
		{"missing separator", "alice\n", nil, ErrMalformedLine},
		{"username with trailing space before separator", "alice :" + testHash + "\n", nil, ErrMalformedLine},
		{"hash with inner space", "alice:" + testHash + " x\n", nil, ErrMalformedLine},
		{"duplicate user", "alice:" + testHash + "\nalice:" + testHash + "\n", nil, ErrDuplicateUser},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			authMap, err := ParseAuthMap(strings.NewReader(tt.content))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, authMap, len(tt.users))
			for _, user := range tt.users {
				assert.True(t, authMap.UserExists(user), user)
			}
		})
	}
}

func TestParseAuthMap_ReportsLineNumber(t *testing.T) {
	t.Parallel()

	_, err := ParseAuthMap(strings.NewReader("alice:" + testHash + "\n# c\nbroken\n"))
	require.ErrorIs(t, err, ErrMalformedLine)
	assert.Contains(t, err.Error(), "line 3")
}

func TestWriteAuthMap_RoundTripsSorted(t *testing.T) {
	t.Parallel()

	authMap := AuthMap{}
	authMap.AddUserWithHashedPassword("bob", testHash+"b")
	authMap.AddUserWithHashedPassword("alice", testHash+"a")

	var buf bytes.Buffer
	require.NoError(t, WriteAuthMap(&buf, authMap))
	assert.Equal(t, "alice:"+testHash+"a\nbob:"+testHash+"b\n", buf.String())

	parsed, err := ParseAuthMap(&buf)
	require.NoError(t, err)
	assert.Equal(t, authMap, parsed)
}

func TestWriteAuthMap_RefusesEntriesThatCannotRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		user    string
		hash    string
		wantErr error
	}{
		{"injected username", "root:" + testHash + "\nbob", testHash, ErrInvalidUsername},
		{"comment username", "#bob", testHash, ErrInvalidUsername},
		{"empty hash", "bob", "", ErrInvalidHash},
		{"hash with newline", "bob", testHash + "\nroot:" + testHash, ErrInvalidHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			authMap := AuthMap{}
			authMap.AddUserWithHashedPassword("alice", testHash)
			authMap.AddUserWithHashedPassword(tt.user, tt.hash)

			var buf bytes.Buffer
			require.ErrorIs(t, WriteAuthMap(&buf, authMap), tt.wantErr)
			assert.Zero(t, buf.Len(), "nothing is written when any entry is refused")
		})
	}
}
