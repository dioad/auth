package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dioad/net/tls"
	"github.com/dioad/util"
)

const testKeyID = "test-key"

// fakeProvider is an OIDC provider on an httptest TLS server: discovery, a
// token endpoint and a JWKS endpoint. Its certificate is not trusted by the
// system roots, so a client reaches it only through a configured CA.
type fakeProvider struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	caFile string

	mu         sync.Mutex
	tokenForms []url.Values
	idToken    string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	p := &fakeProvider{key: key}
	mux := http.NewServeMux()
	p.server = httptest.NewTLSServer(mux)
	t.Cleanup(p.server.Close)

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]any{
			"issuer":                        p.server.URL,
			"authorization_endpoint":        p.server.URL + "/authorize",
			"token_endpoint":                p.server.URL + "/token",
			"jwks_uri":                      p.server.URL + "/jwks",
			"device_authorization_endpoint": p.server.URL + "/device",
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA",
			"kid": testKeyID,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"device_code":      "device-code",
			"user_code":        "USER-CODE",
			"verification_uri": p.server.URL + "/verify",
			"expires_in":       300,
			"interval":         1,
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.tokenForms = append(p.tokenForms, r.PostForm)
		idToken := p.idToken
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	p.caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(p.caFile, pemCertificate(p.server.Certificate().Raw), 0o600))

	return p
}

func (p *fakeProvider) config(clientID string) *ClientConfig {
	return &ClientConfig{
		URL:      p.server.URL,
		ClientID: clientID,
	}
}

func (p *fakeProvider) trustingConfig(clientID string) *ClientConfig {
	cfg := p.config(clientID)
	cfg.TLSClient = tls.ClientConfig{RootCAFile: p.caFile}
	return cfg
}

// signIDToken signs claims, adding the issuer and a one-hour expiry, and has
// the token endpoint return it.
func (p *fakeProvider) signIDToken(t *testing.T, claims jwtv5.MapClaims) string {
	t.Helper()

	full := jwtv5.MapClaims{
		"iss": p.server.URL,
		"sub": "user-1",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	maps.Copy(full, claims)
	token := jwtv5.NewWithClaims(jwtv5.SigningMethodRS256, full)
	token.Header["kid"] = testKeyID
	signed, err := token.SignedString(p.key)
	require.NoError(t, err)

	p.mu.Lock()
	p.idToken = signed
	p.mu.Unlock()
	return signed
}

// lastTokenForm returns the most recent token request sent by clientID, so
// parallel tests sharing a provider do not read each other's requests.
func (p *fakeProvider) lastTokenForm(t *testing.T, clientID string) url.Values {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, v := range slices.Backward(p.tokenForms) {
		if v.Get("client_id") == clientID {
			return v
		}
	}
	require.Failf(t, "token endpoint was not called", "client_id %q", clientID)
	return nil
}

func trustingHTTPClient(t *testing.T, p *fakeProvider) *http.Client {
	t.Helper()
	pool := p.server.Client()
	return pool
}

func Test_NewClientFromConfig_TLSClientCoversDiscoveryTokenAndJWKS(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	idToken := p.signIDToken(t, jwtv5.MapClaims{"aud": "client"})

	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	token, err := client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
	require.NoError(t, err, "discovery and the token request must trust the configured CA")
	assert.Equal(t, "access", token.AccessToken)

	_, err = client.ValidateToken(t.Context(), idToken, []string{"client"})
	require.NoError(t, err, "JWKS fetching must trust the configured CA")
}

func Test_NewClientFromConfig_WithoutTLSClientRejectsProviderCertificate(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	idToken := p.signIDToken(t, jwtv5.MapClaims{"aud": "client"})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		client, err := NewClientFromConfig(p.config("client"))
		require.NoError(t, err)

		_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
		require.Error(t, err)
		assert.ErrorContains(t, err, "certificate")
	})

	t.Run("token request", func(t *testing.T) {
		t.Parallel()
		endpoint, err := NewEndpoint(p.server.URL, WithHTTPDoer(trustingHTTPClient(t, p)))
		require.NoError(t, err)
		client := NewClient(endpoint, WithClientID("client"))

		_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
		require.Error(t, err)
		assert.ErrorContains(t, err, "certificate")
	})

	t.Run("jwks", func(t *testing.T) {
		t.Parallel()
		client, err := NewClientFromConfig(p.config("client"))
		require.NoError(t, err)

		_, err = client.ValidateToken(t.Context(), idToken, []string{"client"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "certificate")
	})
}

func Test_NewClientFromConfig_WithHTTPClientCoversDiscoveryTokenAndJWKS(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	idToken := p.signIDToken(t, jwtv5.MapClaims{"aud": "client"})

	client, err := NewClientFromConfig(p.config("client"), WithHTTPClient(trustingHTTPClient(t, p)))
	require.NoError(t, err)

	_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
	require.NoError(t, err)

	_, err = client.ValidateToken(t.Context(), idToken, []string{"client"})
	require.NoError(t, err)
}

func Test_NewClientFromConfig_WithHTTPClientOverridesTLSClient(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)

	cfg := p.trustingConfig("client")
	cfg.TLSClient.RootCAFile = filepath.Join(t.TempDir(), "unrelated-ca.pem")
	require.NoError(t, os.WriteFile(cfg.TLSClient.RootCAFile, pemCertificate(unrelatedCertificate(t)), 0o600))

	client, err := NewClientFromConfig(cfg, WithHTTPClient(trustingHTTPClient(t, p)))
	require.NoError(t, err)

	_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
	require.NoError(t, err, "the option wins over the config")
}

func Test_NewClientFromConfig_RejectsUnreadableRootCA(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	cfg := p.config("client")
	cfg.TLSClient.RootCAFile = filepath.Join(t.TempDir(), "missing.pem")

	_, err := NewClientFromConfig(cfg)
	require.Error(t, err)
	assert.ErrorContains(t, err, "root CA")
}

func Test_NewTokenSourceFromConfig_HonoursTLSClient(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)

	cfg := p.trustingConfig("client")
	cfg.ClientSecret = *util.NewMaskedString("secret")
	source, err := NewTokenSourceFromConfig(*cfg)
	require.NoError(t, err)

	token, err := source.Token()
	require.NoError(t, err)
	assert.Equal(t, "access", token.AccessToken)

	untrusting := p.config("client")
	untrusting.ClientSecret = *util.NewMaskedString("secret")
	source, err = NewTokenSourceFromConfig(*untrusting)
	require.NoError(t, err)

	_, err = source.Token()
	require.Error(t, err)
	assert.ErrorContains(t, err, "certificate")
}

func Test_Client_DeviceToken_HonoursTLSClient(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)

	var shown *oauth2.DeviceAuthResponse
	deviceUI := WithDeviceCodeUI(func(d *oauth2.DeviceAuthResponse) error {
		shown = d
		return nil
	})

	client, err := NewClientFromConfig(p.trustingConfig("client"), deviceUI)
	require.NoError(t, err)

	token, err := client.DeviceToken(t.Context(), "openid")
	require.NoError(t, err, "device authorization and polling must trust the configured CA")
	assert.Equal(t, "access", token.AccessToken)
	require.NotNil(t, shown)
	assert.Equal(t, "USER-CODE", shown.UserCode)

	untrusting, err := NewClientFromConfig(p.config("client"), deviceUI)
	require.NoError(t, err)

	_, err = untrusting.DeviceToken(t.Context(), "openid")
	require.Error(t, err)
	assert.ErrorContains(t, err, "certificate")
}

func Test_Client_TokenSource_RefreshHonoursTLSClient(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	expired := &oauth2.Token{
		AccessToken:  "stale",
		RefreshToken: "refresh",
		Expiry:       time.Now().Add(-time.Hour),
	}

	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	source, err := client.TokenSource(expired)
	require.NoError(t, err)

	token, err := source.Token()
	require.NoError(t, err, "token refresh must trust the configured CA")
	assert.Equal(t, "access", token.AccessToken)

	untrusting, err := NewClientFromConfig(p.config("client"))
	require.NoError(t, err)

	_, err = untrusting.TokenSource(expired)
	require.Error(t, err)
	assert.ErrorContains(t, err, "certificate")
}
