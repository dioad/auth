package jwt

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jwtvalidator "github.com/auth0/go-jwt-middleware/v3/validator"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	authcontext "github.com/dioad/auth/authctx"
)

type stubTokenValidator struct {
	claims any
	err    error
}

func (s *stubTokenValidator) ValidateToken(_ context.Context, _ string) (any, error) {
	return s.claims, s.err
}

func (s *stubTokenValidator) String() string { return "stubTokenValidator" }

type sourceCustomClaims struct {
	Source string `json:"source"`
}

func (s *sourceCustomClaims) Validate(_ context.Context) error { return nil }

func makeSignedToken(t *testing.T, claims gojwt.MapClaims) string {
	t.Helper()
	token := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte("test-secret"))
	require.NoError(t, err)
	return signed
}

func TestHandler_PopulatesAuthenticatedCustomClaimsFromTokenPayload(t *testing.T) {
	now := time.Now()
	token := makeSignedToken(t, gojwt.MapClaims{
		"sub": "alice",
		"aud": "account",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"realm_access": map[string]any{
			"roles": []string{"connect-admin"},
		},
	})

	h := NewHandler(&stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{
			RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"},
		},
	}, "auth_token")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := authcontext.AuthenticatedCustomClaimsFromContext(r.Context())
		assert.True(t, ok)
		assert.Equal(t, "alice", claims["sub"])

		realmAccess, ok := claims["realm_access"].(map[string]any)
		assert.True(t, ok)
		assert.Equal(t, []any{"connect-admin"}, realmAccess["roles"])
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
}

func TestHandler_PrefersValidatedCustomClaimsOverTokenPayloadFallback(t *testing.T) {
	token := makeSignedToken(t, gojwt.MapClaims{"source": "token"})

	h := NewHandler(&stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{
			RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"},
			CustomClaims:     &sourceCustomClaims{Source: "validated"},
		},
	}, "auth_token")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()

	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := authcontext.AuthenticatedCustomClaimsFromContext(r.Context())
		assert.True(t, ok)
		assert.Equal(t, "validated", claims["source"])
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
}

func TestHandler_RequireToken_RejectsRequestWithNoCredential(t *testing.T) {
	h := NewHandler(&stubTokenValidator{}, "auth_token").WithRequireToken(true)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()

	called := false
	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.False(t, called, "next handler must not run when no credential is presented and RequireToken is set")
	require.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestHandler_RequireTokenUnset_PreservesPassThroughForNoCredential(t *testing.T) {
	h := NewHandler(&stubTokenValidator{}, "auth_token")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()

	called := false
	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.True(t, called, "next handler must still run when RequireToken is unset, for backward compatibility")
	require.Equal(t, http.StatusOK, rr.Code)
}

// TestHandler_CookieToken covers where Wrap looks for a token: an empty
// cookie name means the Authorization header only, so a machine API does not
// accept a credential the browser attaches by itself.
func TestHandler_CookieToken(t *testing.T) {
	tests := []struct {
		name       string
		cookieName string
		wantStatus int
	}{
		{name: "no cookie name ignores the cookie", cookieName: "", wantStatus: http.StatusUnauthorized},
		{name: "another cookie name ignores the cookie", cookieName: "other", wantStatus: http.StatusUnauthorized},
		{name: "named cookie is accepted", cookieName: "auth_token", wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(&stubTokenValidator{
				claims: &jwtvalidator.ValidatedClaims{
					RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"},
				},
			}, tt.cookieName).WithRequireToken(true)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: "auth_token", Value: makeSignedToken(t, gojwt.MapClaims{"sub": "alice"})})
			rr := httptest.NewRecorder()

			h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rr, req)

			require.Equal(t, tt.wantStatus, rr.Code)
		})
	}
}

func TestHandler_Wrap_RejectsUnusableCredentials(t *testing.T) {
	tests := []struct {
		name          string
		authorization string
		validator     *stubTokenValidator
	}{
		{name: "token the validator rejects", authorization: "Bearer bad", validator: &stubTokenValidator{err: errors.New("signature invalid")}},
		{name: "malformed authorization header", authorization: "Bearer", validator: &stubTokenValidator{}},
		{name: "non-bearer scheme", authorization: "Basic YWxpY2U6cHc=", validator: &stubTokenValidator{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", tt.authorization)
			rr := httptest.NewRecorder()

			called := false
			NewHandler(tt.validator, "").Wrap(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				called = true
			})).ServeHTTP(rr, req)

			assert.False(t, called, "a presented but unusable credential is never passed through, even without RequireToken")
			assert.Equal(t, http.StatusUnauthorized, rr.Code)
		})
	}
}

func TestHandler_Wrap_SetsThePrincipalFromTheSubject(t *testing.T) {
	h := NewHandler(&stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice", Issuer: "https://issuer.example"}},
	}, "")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+makeSignedToken(t, gojwt.MapClaims{"sub": "alice"}))
	rr := httptest.NewRecorder()

	var principal string
	var registered jwtvalidator.RegisteredClaims
	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ = authcontext.AuthenticatedPrincipalFromContext(r.Context())
		registered, _ = authcontext.AuthenticatedRegisteredClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "alice", principal)
	assert.Equal(t, "https://issuer.example", registered.Issuer)
}

func TestHandler_Wrap_OpaqueTokenStillAuthenticates(t *testing.T) {
	// A validator may accept a token whose payload is not a decodable JWT;
	// failing to read custom claims from it must not fail the request.
	h := NewHandler(&stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"}},
	}, "")

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer opaque-token")
	rr := httptest.NewRecorder()

	var hasCustomClaims bool
	h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasCustomClaims = authcontext.AuthenticatedCustomClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.False(t, hasCustomClaims)
}

func TestHandler_ContextTokenExtractor(t *testing.T) {
	validator := &stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{
			RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"},
		},
	}
	token := makeSignedToken(t, gojwt.MapClaims{"sub": "alice"})

	tests := []struct {
		name          string
		ctxToken      string
		header        string
		wantStatus    int
		wantPrincipal string
	}{
		{name: "context token authenticates", ctxToken: token, wantStatus: http.StatusOK, wantPrincipal: "alice"},
		{name: "header is ignored", header: "Bearer " + token, wantStatus: http.StatusUnauthorized},
		{name: "no token is rejected", wantStatus: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(validator, "").
				WithTokenExtractor(ContextTokenExtractor).
				WithRequireToken(true)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.ctxToken != "" {
				req = req.WithContext(authcontext.ContextWithAccessToken(req.Context(), tt.ctxToken))
			}
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rr := httptest.NewRecorder()

			var principal string
			h.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				principal, _ = authcontext.AuthenticatedPrincipalFromContext(r.Context())
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rr, req)

			require.Equal(t, tt.wantStatus, rr.Code)
			assert.Equal(t, tt.wantPrincipal, principal)
		})
	}
}
