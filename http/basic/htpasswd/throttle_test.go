package htpasswd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	basicauth "github.com/dioad/auth/http/basic"
)

func newThrottledStore(t *testing.T, cfg basicauth.ServerConfig) http.Handler {
	t.Helper()

	// A minimum-cost hash, not SetPassword's: these tests make many failed
	// attempts, and at the production cost each one takes most of a second
	// under the race detector. The cost doesn't change what the throttle does.
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), bcrypt.MinCost)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "htpasswd")
	require.NoError(t, os.WriteFile(path, []byte("admin:"+string(hash)+"\n"), 0o600))

	store, err := NewStore(path, cfg)
	require.NoError(t, err)
	return store.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
}

func request(t *testing.T, h http.Handler, remote, user, password string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	if user != "" {
		req.SetBasicAuth(user, password)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStore_Wrap_LocksOutAfterRepeatedFailures(t *testing.T) {
	t.Parallel()

	h := newThrottledStore(t, basicauth.ServerConfig{})

	for range basicauth.DefaultThrottleMaxFailures {
		rec := request(t, h, "192.0.2.1:1000", "admin", "wrong")
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}

	locked := request(t, h, "192.0.2.1:1001", "admin", "right-password")
	assert.Equal(t, http.StatusTooManyRequests, locked.Code, "even the right password is refused during a lockout")
	assert.NotEmpty(t, locked.Header().Get("Retry-After"))

	other := request(t, h, "192.0.2.2:1000", "admin", "right-password")
	assert.Equal(t, http.StatusNoContent, other.Code, "another client address is unaffected")
}

func TestStore_Wrap_ChallengeWithoutCredentialsIsNotAFailure(t *testing.T) {
	t.Parallel()

	h := newThrottledStore(t, basicauth.ServerConfig{})

	for range basicauth.DefaultThrottleMaxFailures * 2 {
		rec := request(t, h, "192.0.2.1:1000", "", "")
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}

	rec := request(t, h, "192.0.2.1:1000", "admin", "right-password")
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

func TestStore_Wrap_SuccessClearsFailures(t *testing.T) {
	t.Parallel()

	h := newThrottledStore(t, basicauth.ServerConfig{})

	for range basicauth.DefaultThrottleMaxFailures - 1 {
		request(t, h, "192.0.2.1:1000", "admin", "wrong")
	}
	require.Equal(t, http.StatusNoContent, request(t, h, "192.0.2.1:1000", "admin", "right-password").Code)

	for range basicauth.DefaultThrottleMaxFailures - 1 {
		request(t, h, "192.0.2.1:1000", "admin", "wrong")
	}
	rec := request(t, h, "192.0.2.1:1000", "admin", "right-password")
	assert.Equal(t, http.StatusNoContent, rec.Code, "failures before the success must not carry over")
}

func TestStore_Wrap_HonoursTheConfiguredThrottle(t *testing.T) {
	t.Parallel()

	t.Run("a lower limit locks out sooner", func(t *testing.T) {
		t.Parallel()
		h := newThrottledStore(t, basicauth.ServerConfig{Throttle: basicauth.ThrottleConfig{MaxFailures: 2}})

		request(t, h, "192.0.2.1:1000", "admin", "wrong")
		request(t, h, "192.0.2.1:1000", "admin", "wrong")

		assert.Equal(t, http.StatusTooManyRequests, request(t, h, "192.0.2.1:1000", "admin", "right-password").Code)
	})

	t.Run("disabled never locks out", func(t *testing.T) {
		t.Parallel()
		h := newThrottledStore(t, basicauth.ServerConfig{Throttle: basicauth.ThrottleConfig{Disabled: true}})

		for range basicauth.DefaultThrottleMaxFailures * 2 {
			request(t, h, "192.0.2.1:1000", "admin", "wrong")
		}

		assert.Equal(t, http.StatusNoContent, request(t, h, "192.0.2.1:1000", "admin", "right-password").Code)
	})
}
