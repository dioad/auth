package github

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/cli/oauth/api"
	"github.com/dioad/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientAuth_AddAuth(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
	require.NoError(t, ClientAuth{Config: ClientConfig{AccessToken: *util.NewMaskedString(testValidToken)}}.AddAuth(req))
	assert.Equal(t, "bearer "+testValidToken, req.Header.Get("Authorization"))
}

func TestClientAuth_AddAuth_ReportsAnUnresolvableToken(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
	cfg := ClientConfig{AccessTokenFile: filepath.Join(t.TempDir(), "missing.json")}
	require.Error(t, ClientAuth{Config: cfg}.AddAuth(req))
	assert.Empty(t, req.Header.Get("Authorization"))
}

func TestClientAuth_HTTPClient_SendsTheToken(t *testing.T) {
	t.Parallel()

	var got string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	t.Cleanup(server.Close)

	resp, err := ClientAuth{Config: ClientConfig{AccessToken: *util.NewMaskedString(testValidToken)}}.HTTPClient().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, "Bearer "+testValidToken, got)
}

func TestTokenRoundTripper_WithoutSourceSendsNoToken(t *testing.T) {
	t.Parallel()

	var got string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	t.Cleanup(server.Close)

	resp, err := (&http.Client{Transport: &TokenRoundTripper{Base: server.Client().Transport}}).Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Empty(t, got)
}

func TestResolveAccessToken_FromFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token.json")
	require.NoError(t, SaveAccessTokenToFile(&api.AccessToken{Token: testValidToken}, path))

	token, err := ResolveAccessToken(ClientConfig{AccessTokenFile: path})
	require.NoError(t, err)
	assert.Equal(t, testValidToken, token)
}

func TestResolveAccessToken_EnvironmentFallsBackWhenUnset(t *testing.T) {
	t.Setenv("GH_TEST_TOKEN_UNSET", "")

	token, err := ResolveAccessToken(ClientConfig{
		AccessToken:                      *util.NewMaskedString("static-token"),
		EnableAccessTokenFromEnvironment: true,
		EnvironmentVariableName:          "GH_TEST_TOKEN_UNSET",
	})
	require.NoError(t, err)
	assert.Equal(t, "static-token", token)
}

// TestClientAuth_AddAuth_AcceptsShortTokens is the regression test for
// logging a token prefix by slicing it, which panicked below eight bytes.
func TestClientAuth_AddAuth_AcceptsShortTokens(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
	require.NotPanics(t, func() {
		require.NoError(t, ClientAuth{Config: ClientConfig{AccessToken: *util.NewMaskedString("abc")}}.AddAuth(req))
	})
	assert.Equal(t, "bearer abc", req.Header.Get("Authorization"))
}

func TestClientAuth_AddAuth_ReplacesAnExistingAuthorization(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
	req.Header.Set("Authorization", "Basic stale")
	require.NoError(t, ClientAuth{Config: ClientConfig{AccessToken: *util.NewMaskedString(testValidToken)}}.AddAuth(req))
	assert.Equal(t, []string{"bearer " + testValidToken}, req.Header.Values("Authorization"))
}

func TestClientAuth_Token_PicksUpARewrittenTokenFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "token.json")
	auth := ClientAuth{Config: ClientConfig{AccessTokenFile: path}}
	for _, want := range []string{"first-token", "second-token"} {
		require.NoError(t, SaveAccessTokenToFile(&api.AccessToken{Token: want}, path))
		token, err := auth.Token()
		require.NoError(t, err)
		assert.Equal(t, want, token.AccessToken)
	}
}

func TestTokenRoundTripper_DoesNotModifyCallerRequest(t *testing.T) {
	t.Parallel()

	var sent *http.Request
	rt := &TokenRoundTripper{
		Source: ClientAuth{Config: ClientConfig{AccessToken: *util.NewMaskedString(testValidToken)}},
		Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sent = r
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
		}),
	}

	req := httptest.NewRequest(http.MethodGet, "https://api.example/", nil)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	assert.Empty(t, req.Header.Get("Authorization"))
	assert.Equal(t, "Bearer "+testValidToken, sent.Header.Get("Authorization"))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
