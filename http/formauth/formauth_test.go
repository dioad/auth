package formauth_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/http/basic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/auth/http/basic/htpasswd"
	"github.com/dioad/auth/http/formauth"
)

const (
	password = "correct-horse-battery"
	testUser = "admin"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fixture struct {
	t      *testing.T
	path   string
	store  *htpasswd.Store
	forms  *formauth.Handler
	clock  *clock
	server http.Handler
}

func newFixture(t *testing.T, cfg formauth.Config) *fixture {
	t.Helper()

	path := filepath.Join(t.TempDir(), "htpasswd")
	store, err := htpasswd.NewStore(path, basic.ServerConfig{})
	require.NoError(t, err)
	require.NoError(t, store.SetPassword(testUser, password))

	clk := &clock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	cfg.Now = clk.Now
	if cfg.HomePath == "" {
		cfg.HomePath = "/ui/"
	}
	forms := formauth.New(store, cfg)

	mux := http.NewServeMux()
	mux.Handle("/login/", http.StripPrefix("/login", forms.LoginResource().Handler()))
	mux.Handle("/logout/", http.StripPrefix("/logout", forms.LogoutResource().Handler()))
	protected := forms.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	mux.Handle("/api/", protected)
	mux.Handle("/ui/", protected)

	return &fixture{t: t, path: path, store: store, forms: forms, clock: clk, server: mux}
}

func (f *fixture) do(req *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	f.t.Helper()
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func request(method, target string, body string) *http.Request {
	req := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return req
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// loginPage fetches the login form and returns its CSRF cookie and token.
func (f *fixture) loginPage() (*http.Cookie, string) {
	f.t.Helper()
	rec := f.do(request(http.MethodGet, "/login/", ""))
	require.Equal(f.t, http.StatusOK, rec.Code)
	cookie := cookieNamed(rec, "__Host-auth_login")
	require.NotNil(f.t, cookie)
	return cookie, cookie.Value
}

func (f *fixture) login(user, pass string, extra ...*http.Cookie) *httptest.ResponseRecorder {
	f.t.Helper()
	loginCookie, token := f.loginPage()
	form := url.Values{"username": {user}, "password": {pass}, "csrf_token": {token}}
	return f.do(request(http.MethodPost, "/login/", form.Encode()), append([]*http.Cookie{loginCookie}, extra...)...)
}

// session logs in and returns the session cookie and the CSRF token.
func (f *fixture) session() (*http.Cookie, string) {
	f.t.Helper()
	rec := f.login(testUser, password)
	require.Equal(f.t, http.StatusSeeOther, rec.Code)
	session, csrf := cookieNamed(rec, f.forms.SessionCookieName()), cookieNamed(rec, f.forms.CSRFCookieName())
	require.NotNil(f.t, session)
	require.NotNil(f.t, csrf)
	return session, csrf.Value
}

// A no-referrer policy makes browsers send "Origin: null" on the sign-in POST,
// which the remote guard refuses, so the page must keep its origin.
func TestLoginPage_KeepsTheOriginOnSameOriginPosts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})

	rec := f.do(request(http.MethodGet, "/login/", ""))

	assert.Equal(t, "same-origin", rec.Header().Get("Referrer-Policy"))
}

func TestLogin_StartsASessionThatReachesTheUI(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})

	rec := f.login(testUser, password)

	require.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, f.forms.HomePath(), rec.Header().Get("Location"), "login must land on a fixed page")
	session := cookieNamed(rec, f.forms.SessionCookieName())
	require.NotNil(t, session)
	assert.True(t, session.Secure, "the session cookie must be Secure even though the agent itself serves plain HTTP behind its TLS proxy")
	assert.True(t, session.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, session.SameSite)
	assert.Equal(t, "/", session.Path)
	assert.Empty(t, session.Domain, "a __Host- cookie must be host-only")
	csrf := cookieNamed(rec, f.forms.CSRFCookieName())
	require.NotNil(t, csrf)
	assert.False(t, csrf.HttpOnly, "the UI must be able to read the CSRF token to echo it")
	assert.True(t, csrf.Secure)

	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), session).Code)
}

func TestMiddleware_RefusesWithoutASessionAndDoesNotChallenge(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})

	api := f.do(request(http.MethodGet, "/api/tunnels", ""))
	assert.Equal(t, http.StatusUnauthorized, api.Code)
	assert.Empty(t, api.Header().Get("WWW-Authenticate"), "a challenge would make the browser open its own credential dialog")
	assert.JSONEq(t, `{"error":"authentication required"}`, api.Body.String())

	page := request(http.MethodGet, "/ui/", "")
	page.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec := f.do(page)
	assert.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, f.forms.LoginPath(), rec.Header().Get("Location"))
}

func TestMiddleware_RequiresACSRFTokenToChangeState(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	session, csrf := f.session()
	csrfCookie := &http.Cookie{Name: f.forms.CSRFCookieName(), Value: csrf}

	cases := map[string]*http.Request{
		"no token":    request(http.MethodPost, "/api/tunnels", ""),
		"wrong token": request(http.MethodPost, "/api/tunnels", ""),
	}
	cases["wrong token"].Header.Set(f.forms.CSRFHeaderName(), "not-the-token")
	for name, req := range cases {
		assert.Equal(t, http.StatusForbidden, f.do(req, session, csrfCookie).Code, name)
	}

	ok := request(http.MethodPost, "/api/tunnels", "")
	ok.Header.Set(f.forms.CSRFHeaderName(), csrf)
	assert.Equal(t, http.StatusNoContent, f.do(ok, session, csrfCookie).Code)

	headerOnly := request(http.MethodPost, "/api/tunnels", "")
	headerOnly.Header.Set(f.forms.CSRFHeaderName(), csrf)
	assert.Equal(t, http.StatusForbidden, f.do(headerOnly, session).Code, "the header must also match the cookie")
}

func TestLogin_RefusesAFormWithoutItsCSRFToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	loginCookie, _ := f.loginPage()

	form := url.Values{"username": {testUser}, "password": {password}, "csrf_token": {"forged"}}
	rec := f.do(request(http.MethodPost, "/login/", form.Encode()), loginCookie)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Nil(t, cookieNamed(rec, f.forms.SessionCookieName()))
}

func TestLogin_RotatesAnExistingSessionID(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	old, _ := f.session()

	rec := f.login(testUser, password, old)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	fresh := cookieNamed(rec, f.forms.SessionCookieName())
	require.NotNil(t, fresh)

	assert.NotEqual(t, old.Value, fresh.Value)
	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), old).Code, "the earlier session ID must stop working")
}

func TestLogin_ThrottlesRepeatedFailuresPerUsername(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxPerUser: 3}})

	for range 3 {
		assert.Equal(t, http.StatusUnauthorized, f.login(testUser, "wrong").Code)
	}

	locked := f.login(testUser, password)
	assert.Equal(t, http.StatusTooManyRequests, locked.Code, "even the right password is refused during a lockout")
	assert.NotEmpty(t, locked.Header().Get("Retry-After"))
	assert.Nil(t, cookieNamed(locked, f.forms.SessionCookieName()))

	f.clock.Advance(6 * time.Minute)
	assert.Equal(t, http.StatusSeeOther, f.login(testUser, password).Code, "the lockout ends with its window")
}

func TestLogin_ThrottlesAcrossUsernamesGlobally(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxGlobal: 3, MaxPerUser: 100}})

	for _, name := range []string{"a", "b", "c"} {
		assert.Equal(t, http.StatusUnauthorized, f.login(name, "wrong").Code)
	}

	assert.Equal(t, http.StatusTooManyRequests, f.login("someone-else", "wrong").Code)
}

func TestSession_EndsAtLogout(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	session, csrf := f.session()
	csrfCookie := &http.Cookie{Name: f.forms.CSRFCookieName(), Value: csrf}

	withoutToken := f.do(request(http.MethodPost, "/logout/", ""), session, csrfCookie)
	assert.Equal(t, http.StatusForbidden, withoutToken.Code, "logout is a state change and needs the token")
	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), session).Code)

	out := request(http.MethodPost, "/logout/", "")
	out.Header.Set(f.forms.CSRFHeaderName(), csrf)
	rec := f.do(out, session, csrfCookie)
	assert.Equal(t, http.StatusSeeOther, rec.Code)
	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), session).Code)
}

func TestSession_ExpiresWhenIdleAndAtTheAbsoluteLimit(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{IdleTimeout: 10 * time.Minute, AbsoluteTimeout: time.Hour})
	session, _ := f.session()

	f.clock.Advance(9 * time.Minute)
	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), session).Code, "use keeps the session alive")
	f.clock.Advance(11 * time.Minute)
	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), session).Code, "idle expiry")

	busy, _ := f.session()
	for range 7 {
		f.clock.Advance(9 * time.Minute)
		f.do(request(http.MethodGet, "/ui/", ""), busy)
	}
	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), busy).Code, "absolute expiry")
}

func TestSession_EndsWhenThePasswordChangesElsewhere(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	session, _ := f.session()
	require.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), session).Code)

	// another writer, such as a command-line tool, changes the file directly.
	require.NoError(t, htpasswd.SetPassword(f.path, testUser, "a-brand-new-password"))

	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), session).Code)
	assert.Equal(t, http.StatusUnauthorized, f.login(testUser, password).Code, "the old password no longer works")
	assert.Equal(t, http.StatusSeeOther, f.login(testUser, "a-brand-new-password").Code)
}

func TestMiddleware_FailsClosedWhenCredentialsAreUnreadable(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	session, _ := f.session()

	require.NoError(t, writeFile(f.path, "not a valid entry\n"))

	assert.Equal(t, http.StatusServiceUnavailable, f.do(request(http.MethodGet, "/ui/", ""), session).Code)
}

func TestSessions_AreBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{MaxSessions: 2})
	first, _ := f.session()
	f.clock.Advance(time.Second)
	second, _ := f.session()
	f.clock.Advance(time.Second)
	third, _ := f.session()

	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), first).Code, "the least recently used session is evicted")
	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), second).Code)
	assert.Equal(t, http.StatusNoContent, f.do(request(http.MethodGet, "/ui/", ""), third).Code)
}

func TestConcurrentLoginAndPasswordChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	session, _ := f.session()

	var wg sync.WaitGroup
	wg.Go(func() { _ = htpasswd.SetPassword(f.path, testUser, "another-password-entirely") })
	wg.Go(func() { f.do(request(http.MethodGet, "/ui/", ""), session) })
	wg.Go(func() { f.login(testUser, password) })
	wg.Wait()

	assert.Equal(t, http.StatusUnauthorized, f.do(request(http.MethodGet, "/api/x", ""), session).Code)
}

// TestMiddleware_RecordsTheSignedInUserAsThePrincipal checks that a handler
// behind the middleware can tell which user signed in, so principal-keyed
// authorization, rate limiting and audit logging work behind form sessions.
func TestMiddleware_RecordsTheSignedInUserAsThePrincipal(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{})
	require.NoError(t, f.store.SetPassword("operator", password))

	rec := f.login("operator", password)
	require.Equal(t, http.StatusSeeOther, rec.Code)
	session := cookieNamed(rec, f.forms.SessionCookieName())
	require.NotNil(t, session)

	var principal string
	var found bool
	handler := f.forms.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, found = authctx.AuthenticatedPrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	req := request(http.MethodGet, "/api/whoami", "")
	req.AddCookie(session)
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)

	require.Equal(t, http.StatusNoContent, out.Code)
	require.True(t, found)
	assert.Equal(t, "operator", principal)
}

// TestLogin_ConcurrentAttemptsCannotExceedThePerUserLimit is the regression
// test for checking the throttle before bcrypt and recording the failure
// after it: every attempt sent at once used to pass the check.
func TestLogin_ConcurrentAttemptsCannotExceedThePerUserLimit(t *testing.T) {
	t.Parallel()
	const maxPerUser = 3
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxPerUser: maxPerUser}})

	requests := make([]*http.Request, 3*maxPerUser)
	for i := range requests {
		loginCookie, token := f.loginPage()
		form := url.Values{"username": {testUser}, "password": {"wrong"}, "csrf_token": {token}}
		requests[i] = request(http.MethodPost, "/login/", form.Encode())
		requests[i].AddCookie(loginCookie)
	}

	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for _, req := range requests {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			f.server.ServeHTTP(rec, req)
			mu.Lock()
			codes[rec.Code]++
			mu.Unlock()
		})
	}
	wg.Wait()

	assert.Equal(t, maxPerUser, codes[http.StatusUnauthorized], "only MaxPerUser passwords may be checked")
	assert.Equal(t, len(requests)-maxPerUser, codes[http.StatusTooManyRequests])
}

// TestLogin_SuccessfulLoginsDoNotTripTheGlobalLimit checks that an attempt
// counted while its password is checked is uncounted again when it succeeds.
func TestLogin_SuccessfulLoginsDoNotTripTheGlobalLimit(t *testing.T) {
	t.Parallel()
	const maxGlobal = 3
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxGlobal: maxGlobal}})

	for range maxGlobal + 1 {
		require.Equal(t, http.StatusSeeOther, f.login(testUser, password).Code)
	}

	assert.Equal(t, http.StatusUnauthorized, f.login("someone-else", "wrong").Code)
}

// TestLogin_UncheckableAttemptsDoNotCount checks that an attempt the
// credentials store could not check is not held against the user.
func TestLogin_UncheckableAttemptsDoNotCount(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxPerUser: 1}})
	good, err := os.ReadFile(f.path)
	require.NoError(t, err)
	require.NoError(t, writeFile(f.path, "malformed\n"))

	assert.Equal(t, http.StatusServiceUnavailable, f.login(testUser, password).Code)

	require.NoError(t, writeFile(f.path, string(good)))
	assert.Equal(t, http.StatusSeeOther, f.login(testUser, password).Code)
}

func TestResetThrottle_LiftsALockout(t *testing.T) {
	t.Parallel()
	f := newFixture(t, formauth.Config{Throttle: formauth.ThrottleConfig{MaxGlobal: 2, MaxPerUser: 100}})

	for _, name := range []string{"a", "b"} {
		require.Equal(t, http.StatusUnauthorized, f.login(name, "wrong").Code)
	}
	require.Equal(t, http.StatusTooManyRequests, f.login(testUser, password).Code)

	f.forms.ResetThrottle()

	assert.Equal(t, http.StatusSeeOther, f.login(testUser, password).Code)
}

// TestLogin_LogsWhichLimitRefusedIt lets an operator tell a targeted lockout
// from one that has shut everybody out.
func TestLogin_LogsWhichLimitRefusedIt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		throttle  formauth.ThrottleConfig
		usernames []string
		wantScope string
	}{
		{"per user", formauth.ThrottleConfig{MaxPerUser: 1, MaxGlobal: 100}, []string{testUser, testUser}, "user"},
		{"global", formauth.ThrottleConfig{MaxPerUser: 100, MaxGlobal: 1}, []string{"a", "b"}, "global"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, formauth.Config{Throttle: tt.throttle})
			require.Equal(t, http.StatusUnauthorized, f.login(tt.usernames[0], "wrong").Code)

			loginCookie, token := f.loginPage()
			form := url.Values{"username": {tt.usernames[1]}, "password": {"wrong"}, "csrf_token": {token}}
			var logs bytes.Buffer
			req := request(http.MethodPost, "/login/", form.Encode())
			req = req.WithContext(zerolog.New(&logs).WithContext(req.Context()))

			require.Equal(t, http.StatusTooManyRequests, f.do(req, loginCookie).Code)
			assert.Contains(t, logs.String(), `"throttle_scope":"`+tt.wantScope+`"`)
		})
	}
}
