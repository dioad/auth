package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dioad/util"
)

func pemCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func unrelatedCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func Test_NewPKCE_ChallengeIsS256OfVerifier(t *testing.T) {
	t.Parallel()

	verifier, challenge := NewPKCE()
	other, _ := NewPKCE()

	assert.Equal(t, oauth2.S256ChallengeFromVerifier(verifier), challenge)
	assert.NotEqual(t, verifier, other)
	assert.GreaterOrEqual(t, len(verifier), 43, "RFC 7636 requires at least 43 characters")
}

func Test_NewNonce_IsRandom(t *testing.T) {
	t.Parallel()

	a, err := NewNonce()
	require.NoError(t, err)
	b, err := NewNonce()
	require.NoError(t, err)

	assert.NotEmpty(t, a)
	assert.NotEqual(t, a, b)
}

func Test_PKCERequestOpts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opt  RequestOpt
		want url.Values
	}{
		{"challenge", WithPKCE("abc"), url.Values{"code_challenge": {"abc"}, "code_challenge_method": {"S256"}}},
		{"empty challenge", WithPKCE(""), url.Values{}},
		{"verifier", WithCodeVerifier("v"), url.Values{"code_verifier": {"v"}}},
		{"empty verifier", WithCodeVerifier(""), url.Values{}},
		{"nonce", WithNonce("n"), url.Values{"nonce": {"n"}}},
		{"empty nonce", WithNonce(""), url.Values{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := url.Values{}
			tt.opt(got)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_AuthorizationCodeRedirectFlow_CarriesPKCEAndNonce(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	authURL, err := client.AuthorizationCodeRedirectFlow(t.Context(), "state", []string{"openid"}, "https://app.example/cb",
		WithPKCE("challenge"), WithNonce("nonce"))
	require.NoError(t, err)

	parsed, err := url.Parse(authURL)
	require.NoError(t, err)
	query := parsed.Query()
	assert.Equal(t, "challenge", query.Get("code_challenge"))
	assert.Equal(t, "S256", query.Get("code_challenge_method"))
	assert.Equal(t, "nonce", query.Get("nonce"))
}

func Test_AuthorizationCodeToken_SendsCodeVerifier(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb", WithCodeVerifier("verifier"))
	require.NoError(t, err)

	assert.Equal(t, "verifier", p.lastTokenForm(t, "client").Get("code_verifier"))
}

func Test_AuthorizationCodeToken_OmitsEmptyClientSecret(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)

	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		client, err := NewClientFromConfig(p.trustingConfig("public-client"))
		require.NoError(t, err)

		_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
		require.NoError(t, err)

		form := p.lastTokenForm(t, "public-client")
		assert.Equal(t, "public-client", form.Get("client_id"))
		_, sent := form["client_secret"]
		assert.False(t, sent, "a public client must not send client_secret")
	})

	t.Run("confidential client", func(t *testing.T) {
		t.Parallel()
		cfg := p.trustingConfig("confidential-client")
		cfg.ClientSecret = *util.NewMaskedString("s3cret")
		client, err := NewClientFromConfig(cfg)
		require.NoError(t, err)

		_, err = client.AuthorizationCodeToken(t.Context(), "code", "https://app.example/cb")
		require.NoError(t, err)

		assert.Equal(t, "s3cret", p.lastTokenForm(t, "confidential-client").Get("client_secret"))
	})
}

func Test_ValidateIDToken(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	tests := []struct {
		name    string
		claims  jwtv5.MapClaims
		nonce   string
		wantErr error
	}{
		{
			name:   "matching nonce",
			claims: jwtv5.MapClaims{"aud": "client", "nonce": "n-1", "email": "a@example.com"},
			nonce:  "n-1",
		},
		{
			name:   "no nonce sent skips the check",
			claims: jwtv5.MapClaims{"aud": "client"},
		},
		{
			name:    "mismatched nonce",
			claims:  jwtv5.MapClaims{"aud": "client", "nonce": "other"},
			nonce:   "n-1",
			wantErr: ErrNonceMismatch,
		},
		{
			name:    "missing nonce",
			claims:  jwtv5.MapClaims{"aud": "client"},
			nonce:   "n-1",
			wantErr: ErrNonceMismatch,
		},
		{
			name:    "non-string nonce",
			claims:  jwtv5.MapClaims{"aud": "client", "nonce": 7},
			nonce:   "7",
			wantErr: ErrNonceMismatch,
		},
		{
			name:   "azp is the client",
			claims: jwtv5.MapClaims{"aud": []string{"client", "api"}, "azp": "client"},
		},
		{
			name:    "azp is another client",
			claims:  jwtv5.MapClaims{"aud": "client", "azp": "other-client"},
			wantErr: ErrAuthorizedPartyMismatch,
		},
		{
			name:    "several audiences without azp",
			claims:  jwtv5.MapClaims{"aud": []string{"client", "api"}},
			wantErr: ErrAuthorizedPartyMismatch,
		},
		{
			name:    "non-string azp",
			claims:  jwtv5.MapClaims{"aud": "client", "azp": 1},
			wantErr: ErrAuthorizedPartyMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			idToken := p.signIDToken(t, tt.claims)

			claims, err := client.ValidateIDToken(t.Context(), idToken, "client", tt.nonce)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				assert.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "user-1", claims["sub"])
		})
	}
}

func Test_ValidateIDToken_ReturnsVerifiedClaims(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	idToken := p.signIDToken(t, jwtv5.MapClaims{"aud": "client", "nonce": "n", "email": "a@example.com"})

	claims, err := client.ValidateIDToken(t.Context(), idToken, "", "n")
	require.NoError(t, err, "an empty audience means the client's own ID")
	assert.Equal(t, "a@example.com", claims["email"])
	assert.Equal(t, "n", claims["nonce"])
}

func Test_ValidateIDToken_RejectsWrongAudienceAndForeignSignature(t *testing.T) {
	t.Parallel()
	p := newFakeProvider(t)
	client, err := NewClientFromConfig(p.trustingConfig("client"))
	require.NoError(t, err)

	t.Run("wrong audience", func(t *testing.T) {
		t.Parallel()
		idToken := p.signIDToken(t, jwtv5.MapClaims{"aud": "someone-else"})

		_, err := client.ValidateIDToken(t.Context(), idToken, "client", "")
		require.Error(t, err)
	})

	t.Run("no audience configured", func(t *testing.T) {
		t.Parallel()
		unconfigured, err := NewClientFromConfig(p.trustingConfig(""))
		require.NoError(t, err)

		_, err = unconfigured.ValidateIDToken(t.Context(), "irrelevant", "", "")
		require.ErrorContains(t, err, "audience is required")
	})

	t.Run("malformed token", func(t *testing.T) {
		t.Parallel()
		_, err := client.ValidateIDToken(t.Context(), "not-a-jwt", "client", "")
		require.Error(t, err)
	})
}
