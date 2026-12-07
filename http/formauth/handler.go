package formauth

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/rs/zerolog"

	"github.com/dioad/auth/authctx"
)

// maxFormBytes bounds a login or logout form body.
const maxFormBytes = 1 << 13

var loginTemplate = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{{.PageTitle}}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style nonce="{{.Nonce}}">
:root { color-scheme: dark; }
body { background: #232323; color: #fff; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; }
form { background: #2e2e2e; border: 1px solid #4a4a4a; border-radius: 8px; box-sizing: border-box; width: 380px; max-width: calc(100vw - 32px); padding: 32px; }
h1 { font-size: 1.1rem; margin: 0 0 8px; }
label { display: block; font-size: .8rem; color: #ccc; margin: 16px 0 4px; }
input { box-sizing: border-box; width: 100%; padding: 8px; background: #232323; color: #fff; border: 1px solid #4a4a4a; border-radius: 4px; }
button { margin-top: 24px; width: 100%; padding: 10px; background: #ffac00; color: #232323; border: 0; border-radius: 4px; font-weight: 600; cursor: pointer; }
.error { color: #ff8080; font-size: .85rem; margin-top: 12px; }
</style>
</head>
<body>
<form method="post" action="{{.Action}}">
<h1>{{.Heading}}</h1>
<input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" required autofocus value="{{.Username}}">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<button type="submit">Sign in</button>
</form>
</body>
</html>
`))

type loginPage struct {
	PageTitle string
	Heading   string
	Action    string
	Nonce     string
	CSRFToken string
	Username  string
	Error     string
}

// Middleware admits requests that carry a live session and, for requests that
// change state, a CSRF token matching the session's, and records the session's
// user as the request's authenticated principal (see
// authctx.AuthenticatedPrincipalFromContext). Everything else gets a
// redirect to the login page (for a browser navigating) or a plain 401 with no
// WWW-Authenticate challenge, so the browser never opens its own credential
// dialog.
func (h *Handler) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := h.lookup(r)
		switch {
		case errors.Is(err, errNoSession):
			h.unauthenticated(w, r)
			return
		case err != nil:
			zerolog.Ctx(r.Context()).Error().Err(err).Msg("failed to check local credentials")
			http.Error(w, "local credentials are unavailable", http.StatusServiceUnavailable)
			return
		}

		if !safeMethod(r.Method) && !h.validCSRF(r, s, r.Header.Get(h.cfg.CSRFHeader)) {
			zerolog.Ctx(r.Context()).Warn().Msg("rejected a state-changing request without a valid CSRF token")
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}

		zerolog.Ctx(r.Context()).UpdateContext(func(c zerolog.Context) zerolog.Context {
			return c.Str("auth_source", "form_session").Str("principal", s.user)
		})
		next.ServeHTTP(w, r.WithContext(authctx.ContextWithAuthenticatedPrincipal(r.Context(), s.user)))
	})
}

// validCSRF reports whether token is the one this session was issued, and the
// request's CSRF cookie agrees.
func (h *Handler) validCSRF(r *http.Request, s *session, token string) bool {
	cookie, err := r.Cookie(h.csrfCookie)
	if err != nil {
		return false
	}
	h.mu.Lock()
	expected := s.csrf
	h.mu.Unlock()
	return equalTokens(expected, token) && equalTokens(cookie.Value, token)
}

// LoginResource returns the resource to mount at the configured login path.
func (h *Handler) LoginResource() *Resource { return &Resource{handler: h, login: true} }

// LogoutResource returns the resource to mount at the configured logout path.
func (h *Handler) LogoutResource() *Resource { return &Resource{handler: h} }

// Resource serves the login or logout route.
type Resource struct {
	handler *Handler
	login   bool
}

// Handler returns the routes relative to the mount point.
func (res *Resource) Handler() http.Handler {
	mux := http.NewServeMux()
	if res.login {
		mux.HandleFunc("GET /{$}", res.handler.getLogin)
		mux.HandleFunc("POST /{$}", res.handler.postLogin)
		return mux
	}
	mux.HandleFunc("POST /{$}", res.handler.postLogout)
	return mux
}

func (h *Handler) getLogin(w http.ResponseWriter, r *http.Request) {
	if _, err := h.lookup(r); err == nil {
		http.Redirect(w, r, h.cfg.HomePath, http.StatusSeeOther)
		return
	}
	h.renderLogin(w, r, "", "", http.StatusOK)
}

func (h *Handler) postLogin(w http.ResponseWriter, r *http.Request) {
	log := zerolog.Ctx(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderLogin(w, r, "", "Invalid form submission.", http.StatusBadRequest)
		return
	}
	username, password := r.PostForm.Get("username"), r.PostForm.Get("password")

	cookie, err := r.Cookie(h.loginCookie)
	if err != nil || !equalTokens(cookie.Value, r.PostForm.Get("csrf_token")) {
		log.Warn().Msg("login submitted without a valid CSRF token")
		h.renderLogin(w, r, username, "Your session expired. Please try again.", http.StatusForbidden)
		return
	}

	attempt, refused := h.throttle.reserve(username)
	if refused != nil {
		log.Warn().Str("throttle_scope", refused.scope).Dur("retry_after", refused.wait).Msg("login refused by throttle")
		w.Header().Set("Retry-After", strconv.Itoa(int(refused.wait.Seconds())+1))
		h.renderLogin(w, r, username, "Too many failed attempts. Try again later.", http.StatusTooManyRequests)
		return
	}

	ok, err := h.auth.Authenticate(username, password)
	if err != nil {
		attempt.withdrawn()
		log.Error().Err(err).Msg("failed to check local credentials")
		h.renderLogin(w, r, username, "Sign-in is unavailable right now.", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		log.Warn().Msg("login failed")
		h.renderLogin(w, r, username, "Incorrect username or password.", http.StatusUnauthorized)
		return
	}

	attempt.succeeded()
	if err := h.Establish(w, r, username); err != nil {
		log.Error().Err(err).Msg("failed to start session")
		h.renderLogin(w, r, username, "Sign-in is unavailable right now.", http.StatusServiceUnavailable)
		return
	}
	h.clearCookie(w, r, h.loginCookie, true)
	http.Redirect(w, r, h.cfg.HomePath, http.StatusSeeOther)
}

func (h *Handler) postLogout(w http.ResponseWriter, r *http.Request) {
	s, err := h.lookup(r)
	if err != nil {
		http.Redirect(w, r, h.cfg.LoginPath, http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	token := r.Header.Get(h.cfg.CSRFHeader)
	if token == "" && r.ParseForm() == nil {
		token = r.PostForm.Get("csrf_token")
	}
	if !h.validCSRF(r, s, token) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return
	}
	h.Revoke(w, r)
	http.Redirect(w, r, h.cfg.LoginPath, http.StatusSeeOther)
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, username, message string, status int) {
	log := zerolog.Ctx(r.Context())
	nonce, err := randomToken()
	if err != nil {
		log.Error().Err(err).Msg("failed to generate nonce")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	token, err := randomToken()
	if err != nil {
		log.Error().Err(err).Msg("failed to generate login CSRF token")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	var buf bytes.Buffer
	if err := loginTemplate.Execute(&buf, h.pageFor(nonce, token, username, message)); err != nil {
		log.Error().Err(err).Msg("failed to render login page")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	h.setCookie(w, r, h.loginCookie, token, true, 600)
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", nonce))
	// same-origin, not no-referrer: no-referrer makes browsers send "Origin: null"
	// on the sign-in POST, which an origin check rightly refuses.
	hdr.Set("Referrer-Policy", "same-origin")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// pageFor returns the sign-in page's contents.
func (h *Handler) pageFor(nonce, csrfToken, username, message string) loginPage {
	page := loginPage{PageTitle: "Sign in", Heading: "Sign in", Action: h.cfg.LoginPath, Nonce: nonce, CSRFToken: csrfToken, Username: username, Error: message}
	if h.cfg.Title != "" {
		page.PageTitle = h.cfg.Title + " - Sign in"
		page.Heading = "Sign in to " + h.cfg.Title
	}
	return page
}

// unauthenticated answers a request with no valid session.
func (h *Handler) unauthenticated(w http.ResponseWriter, r *http.Request) {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, h.cfg.LoginPath, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"authentication required"}`))
}
