// Package formauth authenticates a browser with a login form and server-side
// sessions, as an alternative to an HTTP Basic challenge. It suits a service
// that checks a local username and password, such as one held in an htpasswd
// file (see github.com/dioad/auth/http/basic/htpasswd), and that wants a browser
// to sign in once and keep a session rather than answer a credential dialog.
//
// Sessions live in the server and are named by an opaque cookie. They end after
// an idle and an absolute timeout, and all of them end when the credentials
// change. State-changing requests need a CSRF token that matches a second,
// script-readable cookie, and failed logins are throttled per username and
// across all usernames, because a service behind a tunnel or proxy cannot tell
// browsers apart by address.
//
// A Handler does not trust forwarding headers. Its cookies are host-only,
// SameSite=Strict and Secure, and carry the __Host- prefix that makes browsers
// enforce that. A Handler built for a listener that may serve plain HTTP
// (Config.PlainHTTP) drops the prefix and sets Secure only when a request
// arrived over TLS, because a browser such as Safari does not store a Secure
// cookie from a plain-HTTP origin, not even for localhost.
package formauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultCSRFHeader is the request header that must repeat the CSRF cookie
	// on every state-changing request.
	DefaultCSRFHeader = "X-Csrf-Token"

	// DefaultNamespace is the cookie-name namespace used when Config.Namespace
	// is empty.
	DefaultNamespace = "auth"

	// DefaultLoginPath is the login path used when Config.LoginPath is empty.
	DefaultLoginPath = "/login"

	// DefaultLogoutPath is the logout path used when Config.LogoutPath is empty.
	DefaultLogoutPath = "/logout"

	// DefaultHomePath is the landing path used when Config.HomePath is empty.
	DefaultHomePath = "/"

	defaultIdleTimeout     = 30 * time.Minute
	defaultAbsoluteTimeout = 12 * time.Hour
	defaultMaxSessions     = 64
)

// Authenticator checks passwords and reports when they changed. A
// *htpasswd.Store satisfies it.
type Authenticator interface {
	// Authenticate reports whether the password is right for the account. It
	// returns an error, not false, when it cannot tell.
	Authenticate(username, password string) (bool, error)

	// Generation changes whenever the credentials do.
	Generation() uint64

	// Refresh makes Generation current, and errors when it cannot.
	Refresh() error
}

// Config tunes the handler. The zero value is usable.
type Config struct {
	// Title names the service on the sign-in page, as in "Sign in to Title".
	// When empty the page says only "Sign in".
	Title string

	// Namespace distinguishes this handler's cookies from those of another
	// service on the same host, which browsers do not scope by port. The
	// cookies are named <namespace>_session, <namespace>_csrf and
	// <namespace>_login, each with a __Host- prefix unless PlainHTTP is set.
	// Defaults to DefaultNamespace.
	Namespace string

	// LoginPath and LogoutPath are where the login and logout resources are
	// mounted. They default to DefaultLoginPath and DefaultLogoutPath.
	LoginPath  string
	LogoutPath string

	// HomePath is where a successful login lands and where a signed-in browser
	// that asks for the login page is sent. It is fixed, so a login link cannot
	// carry the user to an attacker-chosen location. Defaults to DefaultHomePath.
	HomePath string

	// CSRFHeader is the request header that must repeat the CSRF cookie on
	// every state-changing request. Defaults to DefaultCSRFHeader.
	CSRFHeader string

	// IdleTimeout ends a session that has not been used for this long.
	IdleTimeout time.Duration

	// AbsoluteTimeout ends a session this long after login however active it is.
	AbsoluteTimeout time.Duration

	// MaxSessions bounds the sessions kept; the least recently used goes first.
	MaxSessions int

	// Throttle limits failed logins. See ThrottleConfig for the defaults.
	Throttle ThrottleConfig

	// PlainHTTP makes the handler usable on a listener that serves plain HTTP,
	// such as a loopback management interface. Its cookies then drop the
	// __Host- prefix and are Secure only when the request arrived over TLS,
	// because a browser may not store a Secure cookie from a plain-HTTP origin.
	// Leave it false for an origin that is only ever served over TLS.
	PlainHTTP bool

	// Now supplies the time, for tests.
	Now func() time.Time
}

// Handler issues and checks form sessions.
type Handler struct {
	auth     Authenticator
	cfg      Config
	throttle *throttle

	sessionCookie, csrfCookie, loginCookie string

	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	user       string
	csrf       string
	created    time.Time
	lastSeen   time.Time
	generation uint64
}

// New returns a Handler that authenticates against auth.
func New(auth Authenticator, cfg Config) *Handler {
	cfg = withDefaults(cfg)
	prefix := "__Host-"
	if cfg.PlainHTTP {
		prefix = ""
	}
	return &Handler{
		auth:          auth,
		cfg:           cfg,
		throttle:      newThrottle(cfg.Throttle, cfg.Now),
		sessions:      make(map[string]*session),
		sessionCookie: prefix + cfg.Namespace + "_session",
		csrfCookie:    prefix + cfg.Namespace + "_csrf",
		loginCookie:   prefix + cfg.Namespace + "_login",
	}
}

func withDefaults(cfg Config) Config {
	defaults := []struct {
		value *string
		def   string
	}{
		{&cfg.Namespace, DefaultNamespace},
		{&cfg.LoginPath, DefaultLoginPath},
		{&cfg.LogoutPath, DefaultLogoutPath},
		{&cfg.HomePath, DefaultHomePath},
		{&cfg.CSRFHeader, DefaultCSRFHeader},
	}
	for _, d := range defaults {
		if *d.value == "" {
			*d.value = d.def
		}
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.AbsoluteTimeout <= 0 {
		cfg.AbsoluteTimeout = defaultAbsoluteTimeout
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg
}

// SessionCookieName is the name of the cookie that holds the session ID.
func (h *Handler) SessionCookieName() string { return h.sessionCookie }

// CSRFCookieName is the name of the script-readable cookie that carries the
// session's CSRF token, for a page to echo back in CSRFHeaderName.
func (h *Handler) CSRFCookieName() string { return h.csrfCookie }

// CSRFHeaderName is the request header that must repeat the CSRF cookie on
// every state-changing request.
func (h *Handler) CSRFHeaderName() string { return h.cfg.CSRFHeader }

// LoginPath is where the login resource is mounted.
func (h *Handler) LoginPath() string { return h.cfg.LoginPath }

// LogoutPath is where the logout resource is mounted.
func (h *Handler) LogoutPath() string { return h.cfg.LogoutPath }

// HomePath is where a successful login lands.
func (h *Handler) HomePath() string { return h.cfg.HomePath }

// Establish starts a session for user and sets its cookies on w, replacing any
// session the request already carried. It is how a setup flow that has just
// created the first account continues straight into the service, and how login
// itself finishes.
func (h *Handler) Establish(w http.ResponseWriter, r *http.Request, user string) error {
	if err := h.auth.Refresh(); err != nil {
		return err
	}
	id, err := randomToken()
	if err != nil {
		return err
	}
	csrf, err := randomToken()
	if err != nil {
		return err
	}

	now := h.cfg.Now()
	h.mu.Lock()
	if old, err := r.Cookie(h.sessionCookie); err == nil {
		delete(h.sessions, old.Value)
	}
	h.evictLocked(now)
	h.sessions[id] = &session{user: user, csrf: csrf, created: now, lastSeen: now, generation: h.auth.Generation()}
	h.mu.Unlock()

	h.setCookie(w, r, h.sessionCookie, id, true, int(h.cfg.AbsoluteTimeout.Seconds()))
	h.setCookie(w, r, h.csrfCookie, csrf, false, int(h.cfg.AbsoluteTimeout.Seconds()))
	return nil
}

// Revoke ends the session r carries, if any, and clears its cookies.
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(h.sessionCookie); err == nil {
		h.mu.Lock()
		delete(h.sessions, c.Value)
		h.mu.Unlock()
	}
	h.clearCookie(w, r, h.sessionCookie, true)
	h.clearCookie(w, r, h.csrfCookie, false)
}

// ResetThrottle forgets every failed login, lifting any lockout at once. It is
// the way out when failed logins, perhaps an attacker's, have locked out a
// user or everyone; see ThrottleConfig. It does not end any session.
func (h *Handler) ResetThrottle() {
	h.throttle.reset()
}

// errNoSession reports that a request carries no usable session.
var errNoSession = errors.New("no valid session")

// lookup returns the live session for r and marks it used. It refuses a
// session from before a credential change, and refuses everything when the
// credentials cannot be checked.
func (h *Handler) lookup(r *http.Request) (*session, error) {
	if err := h.auth.Refresh(); err != nil {
		return nil, err
	}
	c, err := r.Cookie(h.sessionCookie)
	if err != nil || c.Value == "" {
		return nil, errNoSession
	}

	now := h.cfg.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[c.Value]
	if !ok {
		return nil, errNoSession
	}
	if now.Sub(s.created) >= h.cfg.AbsoluteTimeout || now.Sub(s.lastSeen) >= h.cfg.IdleTimeout || s.generation != h.auth.Generation() {
		delete(h.sessions, c.Value)
		return nil, errNoSession
	}
	s.lastSeen = now
	return s, nil
}

// evictLocked drops expired sessions and, if still full, the least recently used.
func (h *Handler) evictLocked(now time.Time) {
	for id, s := range h.sessions {
		if now.Sub(s.created) >= h.cfg.AbsoluteTimeout || now.Sub(s.lastSeen) >= h.cfg.IdleTimeout || s.generation != h.auth.Generation() {
			delete(h.sessions, id)
		}
	}
	for len(h.sessions) >= h.cfg.MaxSessions {
		oldestID := ""
		var oldest time.Time
		for id, s := range h.sessions {
			if oldestID == "" || s.lastSeen.Before(oldest) {
				oldestID, oldest = id, s.lastSeen
			}
		}
		delete(h.sessions, oldestID)
	}
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func equalTokens(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// setCookie sets a host-only, SameSite=Strict cookie. It is Secure unless the
// handler serves plain HTTP and this request did not arrive over TLS.
func (h *Handler) setCookie(w http.ResponseWriter, r *http.Request, name, value string, httpOnly bool, maxAge int) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- SameSite is literal; Secure is true except for a PlainHTTP handler's plain-HTTP requests, where browsers refuse a Secure cookie; HttpOnly is false only for the CSRF cookie, which the page must read to echo it
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   !h.cfg.PlainHTTP || r.TLS != nil,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) clearCookie(w http.ResponseWriter, r *http.Request, name string, httpOnly bool) {
	h.setCookie(w, r, name, "", httpOnly, -1)
}
