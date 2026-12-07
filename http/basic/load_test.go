package basic

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadBasicAuthFromFile_Permissions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{"owner read-write", 0o600, false},
		{"owner read-only", 0o400, false},
		{"setgid inherited from the directory", 0o600 | os.ModeSetgid, false},
		{"group readable", 0o640, true},
		{"world readable", 0o604, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "htpasswd")
			require.NoError(t, os.WriteFile(path, []byte("alice:"+testHash+"\n"), 0o600))
			require.NoError(t, os.Chmod(path, tt.mode))

			authMap, err := LoadBasicAuthFromFile(path)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.True(t, authMap.UserExists("alice"))
		})
	}
}

func TestLoadBasicAuthFromFile_RejectsADirectory(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "htpasswd")
	require.NoError(t, os.Mkdir(dir, 0o700))
	_, err := LoadBasicAuthFromFile(dir)
	assert.Error(t, err)
}

func TestAuthMap_AddUserWithPlainPassword_ReportsWhatItCannotStore(t *testing.T) {
	t.Parallel()

	authMap := AuthMap{}
	require.ErrorIs(t, authMap.AddUserWithPlainPassword("bob:x", "pw"), ErrInvalidUsername)
	require.Error(t, authMap.AddUserWithPlainPassword("bob", strings.Repeat("p", 73)), "bcrypt cannot hash more than 72 bytes")
	assert.Empty(t, authMap, "a refused user is not stored")

	require.NoError(t, authMap.AddUserWithPlainPassword("bob", "pw"))
	ok, err := authMap.Authenticate("bob", "pw")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestHandler_ChallengeNamesTheRealm(t *testing.T) {
	t.Parallel()

	for realm, want := range map[string]string{"": `Basic realm="` + DefaultRealm + `"`, "Ops Console": `Basic realm="Ops Console"`} {
		h, err := NewHandlerWithMap(ServerConfig{Realm: realm}, AuthMap{})
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		h.Wrap(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, want, rec.Header().Get("WWW-Authenticate"))
	}
}
