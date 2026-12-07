// Package jwt provides HTTP middleware for authenticating requests with a
// bearer JWT and authorizing them against a claim predicate.
package jwt

import (
	"context"
	"net/http"
	"strings"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/jwt"
)

// ClaimsAuthoriser admits a request only when the claims of its validated
// token satisfy Predicate. It runs after Handler, which records the
// authenticated principal and the token's claims in the request context.
type ClaimsAuthoriser struct {
	Predicate jwt.ClaimPredicate
}

// Wrap returns middleware that answers 401 when the request has no
// authenticated principal, 403 when its claims do not satisfy a.Predicate or
// a.Predicate is nil, and otherwise calls next. A token whose claims could not
// be read is judged on no claims at all.
func (a *ClaimsAuthoriser) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authctx.AuthenticatedPrincipalFromContext(r.Context()); !ok {
			http.Error(w, "Unauthorized: no authenticated principal", http.StatusUnauthorized)
			return
		}

		claims, _ := authctx.AuthenticatedCustomClaimsFromContext(r.Context())
		if a.Predicate == nil || !a.Predicate.Validate(gojwt.MapClaims(claims)) {
			zerolog.Ctx(r.Context()).Warn().Stringer("claim_predicate", a).Msg("token claims do not satisfy the required predicate")
			http.Error(w, "Forbidden: insufficient permissions", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// String describes the predicate a enforces.
func (a *ClaimsAuthoriser) String() string {
	if a.Predicate == nil {
		return "<none>"
	}
	return a.Predicate.String()
}

// ResourceAuthoriser handles resource-level permissions (scopes).
type ResourceAuthoriser struct {
	Service       string
	DefaultAction string
}

// Scope identifies a service/resource/action permission grant or requirement.
type Scope struct {
	Service  string
	Resource string
	Action   string
}

func (s *Scope) String() string {
	return strings.Join([]string{s.Service, s.Resource, s.Action}, ":")
}

// RequireScope returns middleware that rejects requests whose context scopes
// (see ScopesFromContext) don't grant resource/action on a's Service.
func (a *ResourceAuthoriser) RequireScope(resource, action string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scopes, ok := ScopesFromContext(r.Context())
			if !ok {
				http.Error(w, "Unauthorized: no scopes found", http.StatusUnauthorized)
				return
			}

			targetScope := &Scope{
				Service:  a.Service,
				Resource: resource,
				Action:   action,
			}

			if !ScopesMatch(scopes, targetScope) {
				http.Error(w, "Forbidden: insufficient permissions", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// ScopesMatch reports whether any of subjects grants target (see ScopeMatch).
func ScopesMatch(subjects []*Scope, target *Scope) bool {
	for _, subject := range subjects {
		if ScopeMatch(subject, target) {
			return true
		}
	}
	return false
}

// ScopeMatch reports whether subject grants target, treating "*" in any
// field of subject as a wildcard for that field.
func ScopeMatch(subject, target *Scope) bool {
	if subject.Service != "*" && subject.Service != target.Service {
		return false
	}
	if subject.Resource != "*" && subject.Resource != target.Resource {
		return false
	}
	if subject.Action != "*" && subject.Action != target.Action {
		return false
	}
	return true
}

// Helper types/functions for context management.
type contextServiceScopesKey struct{}

// ScopesFromContext returns the scopes previously attached to ctx via
// NewContextWithScopes, and whether any were found.
func ScopesFromContext(ctx context.Context) ([]*Scope, bool) {
	s, ok := ctx.Value(contextServiceScopesKey{}).([]*Scope)
	return s, ok
}

// NewContextWithScopes returns a new context carrying scopes, retrievable via ScopesFromContext.
func NewContextWithScopes(ctx context.Context, scopes []*Scope) context.Context {
	return context.WithValue(ctx, contextServiceScopesKey{}, scopes)
}
