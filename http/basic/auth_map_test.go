package basic

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthMap_Authenticate(t *testing.T) {
	t.Parallel()

	authMap := AuthMap{}
	addUser(t, authMap, "alice", "right")
	authMap.AddUserWithHashedPassword("broken", "not-a-bcrypt-hash")

	tests := []struct {
		name     string
		user     string
		password string
		want     bool
		wantErr  bool
	}{
		{"right password", "alice", "right", true, false},
		{"wrong password is not an error", "alice", "wrong", false, false},
		{"unknown user is not an error", "mallory", "right", false, false},
		{"unusable stored hash is an error", "broken", "right", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ok, err := authMap.Authenticate(tt.user, tt.password)
			assert.Equal(t, tt.want, ok)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

// TestAuthMap_Authenticate_UnknownUserCostsAsMuchAsAWrongPassword guards
// against username enumeration by timing. Without the throwaway-hash
// comparison an unknown user returns about a thousand times faster than a
// wrong password; the bound below only needs them to be the same order of
// magnitude, so scheduling noise cannot flip it.
func TestAuthMap_Authenticate_UnknownUserCostsAsMuchAsAWrongPassword(t *testing.T) {
	authMap := AuthMap{}
	addUser(t, authMap, "alice", "right")
	_, _ = authMap.Authenticate("warm-up", "x")

	fastest := func(user string) time.Duration {
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			_, _ = authMap.Authenticate(user, "wrong")
			best = min(best, time.Since(start))
		}
		return best
	}

	known, unknown := fastest("alice"), fastest("mallory")
	assert.Greater(t, unknown, known/4, "unknown user took %v, known user %v", unknown, known)
}

func addUser(t *testing.T, authMap AuthMap, user, password string) {
	t.Helper()
	pair, err := NewBasicAuthPairWithPlainPassword(user, password)
	require.NoError(t, err)
	authMap[user] = pair
}
