package jwt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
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
