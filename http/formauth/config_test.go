package formauth_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/http/formauth"
)

func TestConfig_DefaultsNameCookiesAndPaths(t *testing.T) {
	t.Parallel()
	h := formauth.New(nil, formauth.Config{})

	assert.Equal(t, "__Host-auth_session", h.SessionCookieName())
	assert.Equal(t, "__Host-auth_csrf", h.CSRFCookieName())
	assert.Equal(t, "X-Csrf-Token", h.CSRFHeaderName())
	assert.Equal(t, "/login", h.LoginPath())
	assert.Equal(t, "/logout", h.LogoutPath())
	assert.Equal(t, "/", h.HomePath())
}

func TestConfig_PlainHTTPDropsThePrefix(t *testing.T) {
	t.Parallel()
	h := formauth.New(nil, formauth.Config{Namespace: "acme", PlainHTTP: true})

	assert.Equal(t, "acme_session", h.SessionCookieName())
	assert.Equal(t, "acme_csrf", h.CSRFCookieName())
}

func TestConfig_ASetOfOptionsIsHonouredEndToEnd(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{
		Title:      "Acme Console",
		Namespace:  "acme",
		HomePath:   "/console/",
		CSRFHeader: "X-Acme-Csrf",
	})

	page := f.do(request(http.MethodGet, "/login/", ""))
	require.Equal(t, http.StatusOK, page.Code)
	assert.Contains(t, page.Body.String(), "<title>Acme Console - Sign in</title>")
	assert.Contains(t, page.Body.String(), "<h1>Sign in to Acme Console</h1>")
	assert.Contains(t, page.Body.String(), `action="/login"`)
	loginCookie := cookieNamed(page, "__Host-acme_login")
	require.NotNil(t, loginCookie)

	form := url.Values{"username": {testUser}, "password": {password}, "csrf_token": {loginCookie.Value}}
	rec := f.do(request(http.MethodPost, "/login/", form.Encode()), loginCookie)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, "/console/", rec.Header().Get("Location"), "login lands on the configured home path")
	session, csrf := cookieNamed(rec, "__Host-acme_session"), cookieNamed(rec, "__Host-acme_csrf")
	require.NotNil(t, session)
	require.NotNil(t, csrf)

	change := request(http.MethodPost, "/api/things", "")
	change.Header.Set("X-Acme-Csrf", csrf.Value)
	assert.Equal(t, http.StatusNoContent, f.do(change, session, csrf).Code, "the configured header carries the token")

	wrong := request(http.MethodPost, "/api/things", "")
	wrong.Header.Set(formauth.DefaultCSRFHeader, csrf.Value)
	assert.Equal(t, http.StatusForbidden, f.do(wrong, session, csrf).Code, "the default header is no longer the one that counts")
}

func TestConfig_ATitlelessPageJustSaysSignIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})

	page := f.do(request(http.MethodGet, "/login/", ""))

	assert.Contains(t, page.Body.String(), "<h1>Sign in</h1>")
}
