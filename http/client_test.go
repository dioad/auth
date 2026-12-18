package http

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/http/basic"
	"github.com/dioad/auth/http/hmac"
	"github.com/dioad/util"
)

func useNetrc(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".netrc")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	t.Setenv("NETRC", path)
}

func modify(t *testing.T, cfg ClientConfig, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	require.NoError(t, NewRequestModifier(cfg)(req))
	return req
}

// TestNewRequestModifier_NetrcDoesNotOverrideConfiguredAuth is the regression
// test for netrc credentials replacing the Authorization header of a
// configured authenticator whenever netrc had an entry for the host.
func TestNewRequestModifier_NetrcDoesNotOverrideConfiguredAuth(t *testing.T) {
	useNetrc(t, "machine api.example\nlogin netrc\npassword netrc-pw\n")

	cfg := ClientConfig{HMACAuthConfig: hmac.ClientConfig{
		CommonConfig: hmac.CommonConfig{SharedKey: *util.NewMaskedString("k")},
		Principal:    "svc",
	}}
	req := modify(t, cfg, "https://api.example/")

	assert.False(t, strings.HasPrefix(req.Header.Get("Authorization"), "Basic "),
		"HMAC credentials must not be replaced by netrc Basic credentials")
}

func TestNewRequestModifier_FallsBackToNetrcPerHost(t *testing.T) {
	useNetrc(t, "machine a.example\nlogin alice\npassword a\n\nmachine b.example\nlogin bob\npassword b\n")
	modifier := NewRequestModifier(ClientConfig{})

	for host, want := range map[string]string{"a.example": "alice", "b.example": "bob"} {
		req, err := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
		require.NoError(t, err)
		require.NoError(t, modifier(req))
		user, _, ok := req.BasicAuth()
		require.True(t, ok, host)
		assert.Equal(t, want, user, host)
	}
}

func TestNewRequestModifier_UsesConfiguredBasicCredentials(t *testing.T) {
	useNetrc(t, "machine api.example\nlogin netrc\npassword netrc-pw\n")

	req := modify(t, ClientConfig{BasicAuthConfig: basic.ClientConfig{User: "u", Password: *util.NewMaskedString("p")}}, "https://api.example/")
	user, password, ok := req.BasicAuth()
	require.True(t, ok)
	assert.Equal(t, "u", user)
	assert.Equal(t, "p", password)
}
