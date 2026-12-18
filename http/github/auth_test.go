package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-github/v93/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/util"
)

const (
	testClientID    = "test-client-id"
	testValidToken  = "valid-token-0123456789"
	testOtherToken  = "other-token-0123456789"
	testUserLogin   = "octocat"
	testPrimaryMail = "octocat@example.com"
)

// githubAPIStub serves the GitHub API calls the authenticator makes: the
// OAuth app's token check, and the token owner's profile and emails.
type githubAPIStub struct {
	validToken string
	emails     []map[string]any
}

func (s githubAPIStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/applications/"+testClientID+"/token":
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AccessToken != s.validToken {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{"token": body.AccessToken})
	case r.URL.Path == "/user" && r.Header.Get("Authorization") == "Bearer "+s.validToken:
		writeJSON(w, map[string]any{"login": testUserLogin, "name": "The Octocat", "company": "GitHub"})
	case r.URL.Path == "/user/emails" && r.Header.Get("Authorization") == "Bearer "+s.validToken:
		writeJSON(w, s.emails)
	default:
		http.Error(w, "unexpected request", http.StatusUnauthorized)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func newStubbedAuthenticator(t *testing.T, stub githubAPIStub) *Authenticator {
	t.Helper()
	server := httptest.NewServer(stub)
	t.Cleanup(server.Close)

	cfg := ServerConfig{ClientID: testClientID, ClientSecret: *util.NewMaskedString("test-client-secret")}
	authenticator := NewGitHubAuthenticator(cfg)
	baseURL := server.URL + "/"
	client, err := github.NewClient(github.WithHTTPClient(server.Client()), github.WithURLs(&baseURL, nil))
	require.NoError(t, err)
	authenticator.Client = client
	return authenticator
}

var primaryEmail = []map[string]any{
	{"email": "other@example.com", "primary": false, "verified": true},
	{"email": testPrimaryMail, "primary": true, "verified": true},
}

func TestAuthenticator_AuthenticateToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		token   string
		emails  []map[string]any
		want    *authctx.GitHubUserInfo
		wantErr bool
	}{
		{
			name:   "valid token",
			token:  testValidToken,
			emails: primaryEmail,
			want: &authctx.GitHubUserInfo{
				Login: testUserLogin, Name: "The Octocat", Company: "GitHub",
				PrimaryEmail: testPrimaryMail, PrimaryEmailVerified: true,
			},
		},
		{name: "token the app does not recognise", token: testOtherToken, emails: primaryEmail, wantErr: true},
		{name: "account without a primary email", token: testValidToken, emails: []map[string]any{}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			authenticator := newStubbedAuthenticator(t, githubAPIStub{validToken: testValidToken, emails: tt.emails})

			user, err := authenticator.AuthenticateToken(tt.token)
			if tt.wantErr {
				require.Error(t, err)
				assert.Nil(t, user)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, user)
		})
	}
}

func TestHandler_WithGitHubAuthenticator_SetsThePrincipal(t *testing.T) {
	t.Parallel()
	handler := NewHandlerWithAuthenticator(newStubbedAuthenticator(t, githubAPIStub{validToken: testValidToken, emails: primaryEmail}))

	var principal string
	wrapped := handler.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ = authctx.AuthenticatedPrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	for token, wantCode := range map[string]int{testValidToken: http.StatusNoContent, testOtherToken: http.StatusUnauthorized} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "token "+token)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		assert.Equal(t, wantCode, rec.Code, token)
	}
	assert.Equal(t, testUserLogin, principal)
}
