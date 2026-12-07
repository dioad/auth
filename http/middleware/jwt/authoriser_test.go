package jwt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	jwtvalidator "github.com/auth0/go-jwt-middleware/v3/validator"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/jwt"
)

func TestScopeMatch(t *testing.T) {
	t.Parallel()

	target := &Scope{Service: "tunnels", Resource: "config", Action: "write"}
	tests := []struct {
		name    string
		subject Scope
		want    bool
	}{
		{"exact", Scope{"tunnels", "config", "write"}, true},
		{"wildcard service", Scope{"*", "config", "write"}, true},
		{"wildcard resource", Scope{"tunnels", "*", "write"}, true},
		{"wildcard action", Scope{"tunnels", "config", "*"}, true},
		{"all wildcards", Scope{"*", "*", "*"}, true},
		{"other service", Scope{"billing", "config", "write"}, false},
		{"other resource", Scope{"tunnels", "status", "write"}, false},
		{"other action", Scope{"tunnels", "config", "read"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ScopeMatch(&tt.subject, target))
		})
	}
}

func TestScope_String(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "tunnels:config:write", (&Scope{"tunnels", "config", "write"}).String())
}

func TestResourceAuthoriser_RequireScope(t *testing.T) {
	t.Parallel()

	authoriser := &ResourceAuthoriser{Service: "tunnels"}
	tests := []struct {
		name   string
		scopes []*Scope
		attach bool
		want   int
	}{
		{name: "no scopes in context", want: http.StatusUnauthorized},
		{name: "granting scope", scopes: []*Scope{{"tunnels", "config", "read"}, {"tunnels", "config", "write"}}, attach: true, want: http.StatusNoContent},
		{name: "no granting scope", scopes: []*Scope{{"tunnels", "config", "read"}}, attach: true, want: http.StatusForbidden},
		{name: "empty scopes", scopes: []*Scope{}, attach: true, want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if tt.attach {
				req = req.WithContext(NewContextWithScopes(context.Background(), tt.scopes))
			}
			rr := httptest.NewRecorder()
			authoriser.RequireScope("config", "write")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(rr, req)
			assert.Equal(t, tt.want, rr.Code)
		})
	}
}

// TestClaimsAuthoriser_EnforcesThePredicate is the regression test for Wrap
// once being a placeholder that admitted every request.
func TestClaimsAuthoriser_EnforcesThePredicate(t *testing.T) {
	t.Parallel()

	adminInProd := jwt.ParseClaimPredicates(map[string]any{"env": "prod", "role": "admin"})
	tests := []struct {
		name      string
		predicate jwt.ClaimPredicate
		principal bool
		claims    map[string]any
		want      int
	}{
		{name: "claims satisfy the predicate", predicate: adminInProd, principal: true, claims: map[string]any{"env": "prod", "role": "admin"}, want: http.StatusNoContent},
		{name: "claims do not satisfy it", predicate: adminInProd, principal: true, claims: map[string]any{"env": "prod", "role": "viewer"}, want: http.StatusForbidden},
		{name: "claims could not be read", predicate: adminInProd, principal: true, want: http.StatusForbidden},
		{name: "no predicate fails closed", principal: true, claims: map[string]any{"env": "prod", "role": "admin"}, want: http.StatusForbidden},
		{name: "unauthenticated request", predicate: adminInProd, claims: map[string]any{"env": "prod", "role": "admin"}, want: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			if tt.principal {
				ctx = authctx.ContextWithAuthenticatedPrincipal(ctx, "alice")
			}
			if tt.claims != nil {
				ctx = authctx.ContextWithAuthenticatedCustomClaims(ctx, tt.claims)
			}
			rr := httptest.NewRecorder()
			(&ClaimsAuthoriser{Predicate: tt.predicate}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(rr, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
			assert.Equal(t, tt.want, rr.Code)
		})
	}
}

// TestClaimsAuthoriser_BehindHandler checks the authoriser against the claims
// Handler records from a real token payload.
func TestClaimsAuthoriser_BehindHandler(t *testing.T) {
	t.Parallel()

	handler := NewHandler(&stubTokenValidator{
		claims: &jwtvalidator.ValidatedClaims{RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"}},
	}, "")
	authoriser := &ClaimsAuthoriser{Predicate: jwt.ParseClaimPredicates(map[string]any{"role": "admin"})}
	chain := handler.Wrap(authoriser.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))

	for role, want := range map[string]int{"admin": http.StatusNoContent, "viewer": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+makeSignedToken(t, gojwt.MapClaims{"sub": "alice", "role": role}))
		rr := httptest.NewRecorder()
		chain.ServeHTTP(rr, req)
		assert.Equal(t, want, rr.Code, role)
	}
}

func TestClaimsAuthoriser_String(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "<none>", (&ClaimsAuthoriser{}).String())
	assert.NotEmpty(t, (&ClaimsAuthoriser{Predicate: jwt.ParseClaimPredicates(map[string]any{"role": "admin"})}).String())
}
