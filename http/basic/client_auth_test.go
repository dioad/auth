package basic

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dioad/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const twoHostNetrc = "machine a.example\nlogin alice\npassword alice-pw\n\n" +
	"machine b.example\nlogin bob\npassword bob-pw\n"

func writeNetrc(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".netrc")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func addAuth(t *testing.T, auth *ClientAuth, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	require.NoError(t, auth.AddAuth(req))
	return req
}

// TestClientAuth_AddAuth_ChoosesCredentialsPerHost is the regression test for
// credentials resolved for the first host being sent to every later host.
func TestClientAuth_AddAuth_ChoosesCredentialsPerHost(t *testing.T) {
	t.Parallel()

	auth := &ClientAuth{Config: ClientConfig{NetRCFile: writeNetrc(t, twoHostNetrc)}}

	for _, tt := range []struct{ url, user, password string }{
		{"https://a.example/x", "alice", "alice-pw"},
		{"https://b.example/x", "bob", "bob-pw"},
		{"https://a.example/y", "alice", "alice-pw"},
	} {
		user, password, ok := addAuth(t, auth, tt.url).BasicAuth()
		require.True(t, ok, tt.url)
		assert.Equal(t, tt.user, user, tt.url)
		assert.Equal(t, tt.password, password, tt.url)
	}
}

func TestClientAuth_AddAuth_LeavesUnknownHostWithoutCredentials(t *testing.T) {
	t.Parallel()

	auth := &ClientAuth{Config: ClientConfig{NetRCFile: writeNetrc(t, twoHostNetrc)}}
	addAuth(t, auth, "https://a.example/")

	req := addAuth(t, auth, "https://c.example/")
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestClientAuth_AddAuth_PrefersNetRCFileOverEnvironment(t *testing.T) {
	t.Setenv("NETRC", writeNetrc(t, "machine a.example\nlogin env\npassword env-pw\n"))

	auth := &ClientAuth{Config: ClientConfig{NetRCFile: writeNetrc(t, twoHostNetrc)}}
	user, _, ok := addAuth(t, auth, "https://a.example/").BasicAuth()
	require.True(t, ok)
	assert.Equal(t, "alice", user)
}

func TestClientAuth_AddAuth_ReportsUnreadableNetrc(t *testing.T) {
	t.Parallel()

	auth := &ClientAuth{Config: ClientConfig{NetRCFile: t.TempDir()}}
	req, err := http.NewRequest(http.MethodGet, "https://a.example/", nil)
	require.NoError(t, err)
	require.Error(t, auth.AddAuth(req))
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestClientAuth_AddAuth_ConcurrentUse(t *testing.T) {
	t.Parallel()

	auth := &ClientAuth{Config: ClientConfig{NetRCFile: writeNetrc(t, twoHostNetrc)}}
	var wg sync.WaitGroup
	for i := range 20 {
		host, want := "a.example", "alice"
		if i%2 == 1 {
			host, want = "b.example", "bob"
		}
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
			if !assert.NoError(t, err) || !assert.NoError(t, auth.AddAuth(req)) {
				return
			}
			user, _, _ := req.BasicAuth()
			assert.Equal(t, want, user)
		})
	}
	wg.Wait()
}

func TestClientAuth_HTTPClient_SendsConfiguredCredentials(t *testing.T) {
	t.Parallel()

	var gotUser, gotPassword string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotUser, gotPassword, _ = r.BasicAuth()
	}))
	t.Cleanup(server.Close)

	auth := &ClientAuth{Config: ClientConfig{User: "u", Password: *util.NewMaskedString("p")}}
	resp, err := auth.HTTPClient().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Equal(t, "u", gotUser)
	assert.Equal(t, "p", gotPassword)
}

func TestClientAuth_Transport_DoesNotModifyCallerRequest(t *testing.T) {
	t.Parallel()

	var sent *http.Request
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = r
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	auth := &ClientAuth{Config: ClientConfig{User: "u", Password: *util.NewMaskedString("p")}}

	req, err := http.NewRequest(http.MethodGet, "https://a.example/", nil)
	require.NoError(t, err)
	resp, err := auth.Transport(base).RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Empty(t, req.Header.Get("Authorization"), "the caller's request is left untouched")
	user, _, ok := sent.BasicAuth()
	require.True(t, ok)
	assert.Equal(t, "u", user)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestClientAuth_AddAuth_WithoutAHomeDirectory covers environments such as
// minimal containers and service managers that set no HOME: with no netrc to
// look in, requests go out without credentials instead of failing.
func TestClientAuth_AddAuth_WithoutAHomeDirectory(t *testing.T) {
	t.Setenv("NETRC", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")

	req := addAuth(t, &ClientAuth{}, "https://a.example/")
	assert.Empty(t, req.Header.Get("Authorization"))
}
