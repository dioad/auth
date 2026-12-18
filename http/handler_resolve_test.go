package http

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/http/basic"
	"github.com/dioad/auth/http/github"
	"github.com/dioad/auth/http/hmac"
	jwtmw "github.com/dioad/auth/http/middleware/jwt"
	oidcmw "github.com/dioad/auth/http/middleware/oidc"
	"github.com/dioad/auth/jwt"
	"github.com/dioad/auth/oidc"
	"github.com/dioad/util"
)

func writeHTPasswd(t *testing.T, user, password string) string {
	t.Helper()
	pair, err := basic.NewBasicAuthPairWithPlainPassword(user, password)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "htpasswd")
	require.NoError(t, os.WriteFile(path, []byte(user+":"+pair.HashedPassword+"\n"), 0o600))
	return path
}

// TestNewHandler_ResolvesTheConfiguredHandler covers both ways a ServerConfig
// selects its authenticator: an explicit Type, and the legacy detection of
// whichever block is set.
func TestNewHandler_ResolvesTheConfiguredHandler(t *testing.T) {
	t.Parallel()

	htpasswd := writeHTPasswd(t, "alice", "pw")
	basicCfg := basic.ServerConfig{HTPasswdFile: htpasswd}
	githubCfg := github.ServerConfig{ClientID: "id"}
	hmacCfg := hmac.ServerConfig{SharedKey: *util.NewMaskedString("k")}
	jwtCfg := jwt.ValidatorConfig{Issuer: "https://issuer.example", Audiences: []string{"aud"}}
	oidcCfg := OIDCServerConfig{
		URL: "https://issuer.example", ClientID: "client",
		RedirectURI: "https://app.example/callback",
	}

	tests := []struct {
		name string
		cfg  ServerConfig
		want Middleware
	}{
		{"type basic", ServerConfig{Type: "basic", BasicAuthConfig: basicCfg}, &basic.Handler{}},
		{"type github", ServerConfig{Type: "github", GitHubAuthConfig: githubCfg}, &github.Handler{}},
		{"type hmac", ServerConfig{Type: "hmac", HMACAuthConfig: hmacCfg}, &hmac.Handler{}},
		{"type jwt", ServerConfig{Type: "jwt", JWTAuthConfig: jwtCfg}, &jwtmw.Handler{}},
		{"type oidc", ServerConfig{Type: "oidc", OIDCAuthConfig: oidcCfg}, &oidcmw.Handler{}},
		{"type wins over detection", ServerConfig{Type: "hmac", HMACAuthConfig: hmacCfg, BasicAuthConfig: basicCfg}, &hmac.Handler{}},
		{"detected github", ServerConfig{GitHubAuthConfig: githubCfg}, &github.Handler{}},
		{"detected basic", ServerConfig{BasicAuthConfig: basicCfg}, &basic.Handler{}},
		{"detected hmac", ServerConfig{HMACAuthConfig: hmacCfg}, &hmac.Handler{}},
		{"detected jwt", ServerConfig{JWTAuthConfig: jwtCfg}, &jwtmw.Handler{}},
		{"detected oidc", ServerConfig{OIDCAuthConfig: oidcCfg}, &oidcmw.Handler{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, err := NewHandler(&tt.cfg)
			require.NoError(t, err)
			assert.IsType(t, tt.want, h.middleware)
		})
	}
}

func TestNewHandler_RejectsUnusableConfig(t *testing.T) {
	t.Parallel()

	missing := basic.ServerConfig{HTPasswdFile: filepath.Join(t.TempDir(), "missing")}
	badJWT := jwt.ValidatorConfig{Audiences: []string{"aud"}}

	tests := []struct {
		name string
		cfg  ServerConfig
	}{
		{"unknown type", ServerConfig{Type: "kerberos"}},
		{"type basic without its file", ServerConfig{Type: "basic", BasicAuthConfig: missing}},
		{"detected basic without its file", ServerConfig{BasicAuthConfig: missing}},
		{"type jwt without an issuer", ServerConfig{Type: "jwt", JWTAuthConfig: badJWT}},
		{"detected jwt without an issuer", ServerConfig{JWTAuthConfig: badJWT}},
		{"oidc without a redirect URI path", ServerConfig{Type: "oidc", OIDCAuthConfig: OIDCServerConfig{
			ClientConfig: oidc.ClientConfig{EndpointConfig: oidc.EndpointConfig{URL: "https://issuer.example"}, ClientID: "client"},
			OIDCConfig:   oidcmw.OIDCConfig{RedirectURI: "https://app.example"},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewHandler(&tt.cfg)
			assert.Error(t, err)
		})
	}
}

func noContent(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

func TestHandler_WithoutConfiguredAuthPassesThrough(t *testing.T) {
	t.Parallel()

	h, err := NewHandler(&ServerConfig{})
	require.NoError(t, err)
	_, ok := h.LoginRoutes()
	assert.False(t, ok)

	rec := httptest.NewRecorder()
	h.Wrap(http.HandlerFunc(noContent)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusNoContent, rec.Code)

	rec = httptest.NewRecorder()
	NullHandler(noContent).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

func TestHandlerFunc(t *testing.T) {
	t.Parallel()

	_, err := HandlerFunc(&ServerConfig{Type: "kerberos"}, noContent)
	require.Error(t, err)

	handler, err := HandlerFunc(&ServerConfig{BasicAuthConfig: basic.ServerConfig{HTPasswdFile: writeHTPasswd(t, "alice", "pw")}}, noContent)
	require.NoError(t, err)

	for password, want := range map[string]int{"pw": http.StatusNoContent, "wrong": http.StatusUnauthorized} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("alice", password)
		rec := httptest.NewRecorder()
		handler(rec, req)
		assert.Equal(t, want, rec.Code, password)
	}
}

func TestMultiAuthnHandlerFunc(t *testing.T) {
	t.Parallel()

	cfg := &ServerConfig{
		Providers:       []string{"unknown", "hmac", "basic"},
		BasicAuthConfig: basic.ServerConfig{HTPasswdFile: writeHTPasswd(t, "alice", "pw")},
		HMACAuthConfig:  hmac.ServerConfig{CommonConfig: hmac.CommonConfig{SharedKey: *util.NewMaskedString("k")}},
	}
	handler := MultiAuthnHandlerFunc(cfg, noContent)

	tests := []struct {
		name     string
		password string
		want     int
	}{
		{"a later provider accepts", "pw", http.StatusNoContent},
		{"no provider accepts", "wrong", http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.SetBasicAuth("alice", tt.password)
			rec := httptest.NewRecorder()
			handler(rec, req)
			assert.Equal(t, tt.want, rec.Code)
		})
	}
}
