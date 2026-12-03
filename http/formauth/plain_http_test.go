package formauth_test

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/http/formauth"
)

// plainLogin signs in through a PlainHTTP handler and returns the response.
func plainLogin(t *testing.T, f *fixture, secure bool) (*http.Cookie, *http.Cookie) {
	t.Helper()

	get := request(http.MethodGet, "/login/", "")
	if secure {
		get.TLS = &tls.ConnectionState{}
	}
	page := f.do(get)
	require.Equal(t, http.StatusOK, page.Code)
	loginCookie := cookieNamed(page, "auth_login")
	require.NotNil(t, loginCookie, "a plain-HTTP handler names the login cookie without the __Host- prefix")
	assert.Nil(t, cookieNamed(page, "__Host-auth_login"))

	form := url.Values{"username": {testUser}, "password": {password}, "csrf_token": {loginCookie.Value}}
	post := request(http.MethodPost, "/login/", form.Encode())
	if secure {
		post.TLS = &tls.ConnectionState{}
	}
	rec := f.do(post, loginCookie)
	require.Equal(t, http.StatusSeeOther, rec.Code)

	session, csrf := cookieNamed(rec, f.forms.SessionCookieName()), cookieNamed(rec, f.forms.CSRFCookieName())
	require.NotNil(t, session)
	require.NotNil(t, csrf)
	assert.Nil(t, cookieNamed(rec, "__Host-auth_session"))
	assert.Nil(t, cookieNamed(rec, "__Host-auth_csrf"))
	return session, csrf
}

func TestPlainHTTP_CookiesAreStorableOverPlainHTTP(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{PlainHTTP: true})

	session, csrf := plainLogin(t, f, false)

	assert.False(t, session.Secure, "Safari refuses to store a Secure cookie from a plain-HTTP origin")
	assert.False(t, csrf.Secure)
	assert.True(t, session.HttpOnly)
	assert.False(t, csrf.HttpOnly, "the UI must be able to read the CSRF token to echo it")
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)
	assert.Equal(t, "/", session.Path)
	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), session).Code)
}

func TestPlainHTTP_CookiesAreSecureOverTLS(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{PlainHTTP: true})

	session, csrf := plainLogin(t, f, true)

	assert.True(t, session.Secure)
	assert.True(t, csrf.Secure)
}

func TestPlainHTTP_StateChangesStillNeedTheCSRFToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{PlainHTTP: true})
	session, csrf := plainLogin(t, f, false)

	without := f.do(request(http.MethodPost, "/api/tunnels", ""), session)
	assert.Equal(t, http.StatusForbidden, without.Code)

	ok := request(http.MethodPost, "/api/tunnels", "")
	ok.Header.Set(f.forms.CSRFHeaderName(), csrf.Value)
	assert.Equal(t, http.StatusNoContent, f.do(ok, session, &http.Cookie{Name: f.forms.CSRFCookieName(), Value: csrf.Value}).Code)
}

func TestPlainHTTP_IgnoresTheRemoteCookieNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{PlainHTTP: true})
	session, _ := plainLogin(t, f, false)

	renamed := &http.Cookie{Name: "__Host-auth_session", Value: session.Value}

	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/tunnels", ""), renamed).Code)
}
