package htpasswd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	basicauth "github.com/dioad/auth/http/basic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewStore_MissingFileIsEmptyNotError(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	assert.False(t, store.HasUsers())
}

func TestStore_SetPassword_UnlocksHasUsersLive(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.False(t, store.HasUsers())

	require.NoError(t, store.SetPassword(testUser, "correct-horse-battery-staple"))
	assert.True(t, store.HasUsers())
}

func TestStore_CreateFirstAccount_RefreshesAfterAnotherStoreWins(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	first, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	second, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)

	err = first.CreateFirstAccount("first", "first-password")
	require.NoError(t, err)
	err = second.CreateFirstAccount("second", "second-password")
	require.ErrorIs(t, err, ErrAccountAlreadyExists)
	assert.True(t, first.HasUsers())
	assert.True(t, second.HasUsers(), "the losing store should refresh from the authoritative file")
}

func TestStore_Wrap_AuthenticatesLiveWithoutRebuilding(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)

	// Wrap is composed once, before any credentials exist - mirroring how the
	// management server would compose its middleware chain before Serve()
	// starts, per dch.Server's bake-once-at-construction behavior.
	handler := store.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.SetBasicAuth(testUser, "correct-horse-battery-staple")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, "no credentials exist yet")

	require.NoError(t, store.SetPassword(testUser, "correct-horse-battery-staple"))

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, "the same already-composed handler must authenticate the new credentials without being rebuilt")
}

func TestStore_PreservesOtherUsersAcrossSetPassword(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)

	require.NoError(t, store.SetPassword("alice", "alice-password"))
	require.NoError(t, store.SetPassword("bob", "bob-password"))

	handler := store.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, creds := range []struct{ user, pass string }{
		{"alice", "alice-password"},
		{"bob", "bob-password"},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		req.SetBasicAuth(creds.user, creds.pass)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "user %s should still authenticate", creds.user)
	}
}

func TestStore_ConcurrentSetPasswordAndHasUsers(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		_ = store.SetPassword(testUser, "password-a")
	})
	wg.Go(func() {
		_ = store.SetPassword(testUser, "password-b")
	})
	wg.Go(func() {
		store.HasUsers() // exercised under -race; result not asserted, absence of a data race is the point
	})
	wg.Wait()

	assert.True(t, store.HasUsers())
}

func TestStore_NoticesPasswordChangedByAnotherWriter(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.NoError(t, store.SetPassword(testUser, "first-password"))
	before := store.Generation()

	// The CLI writes the file directly, without going through the store.
	require.NoError(t, SetPassword(path, testUser, "second-password"))

	ok, err := store.Authenticate(testUser, "second-password")
	require.NoError(t, err)
	assert.True(t, ok, "the new password must work without a restart")
	ok, err = store.Authenticate(testUser, "first-password")
	require.NoError(t, err)
	assert.False(t, ok, "the replaced password must stop working")
	assert.Greater(t, store.Generation(), before, "a changed credential must advance the generation")
}

func TestStore_GenerationStaysPutWhenNothingChanged(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.NoError(t, store.SetPassword(testUser, "a-password"))
	before := store.Generation()

	require.NoError(t, store.Refresh())
	assert.True(t, store.HasUsers())

	assert.Equal(t, before, store.Generation())
}

func TestStore_NoticesAccountCreatedByAnotherWriter(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.False(t, store.HasUsers())

	require.NoError(t, CreateFirstAccount(path, testUser, "a-password"))

	assert.True(t, store.HasUsers())
}

func TestStore_FailsClosedWhenTheFileBecomesUnreadable(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.NoError(t, store.SetPassword(testUser, "a-password"))

	require.NoError(t, os.WriteFile(path, []byte("not a valid entry\n"), 0o600))

	ok, err := store.Authenticate(testUser, "a-password")
	require.Error(t, err)
	assert.False(t, ok)

	handler := store.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.SetBasicAuth(testUser, "a-password")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestStore_AuthenticateRejectsUnknownUser(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	require.NoError(t, store.SetPassword(testUser, "a-password"))

	ok, err := store.Authenticate("nobody", "a-password")
	require.NoError(t, err)
	assert.False(t, ok)
}
