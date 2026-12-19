package oidc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/oauth2"

	"github.com/dioad/auth/authctx"
	authjwt "github.com/dioad/auth/jwt"
	"github.com/dioad/auth/oidc"
)

// Default cookie names, paths, and max-ages used when OIDCConfig or
// CookieConfig leave the corresponding field unset.
var (
	DefaultCookiePath            = "/"
	DefaultTokenCookieName       = "oidc_token"
	DefaultTokenCookieMaxAge     = time.Hour
	DefaultStateCookieName       = "oidc_state"
	DefaultStateCookieMaxAge     = 5 * time.Minute
	DefaultRefreshCookieName     = "oidc_refresh"
	DefaultRefreshCookieMaxAge   = 24 * time.Hour
	DefaultTokenExpiryCookieName = "oidc_expires_in" // #nosec G101
	DefaultIDTokenCookieName     = "oidc_id_token"   // #nosec G101
)

// CookieConfig configures a single session cookie's name, scope, and lifetime.
type CookieConfig struct {
	Name   string        `desc:"cookie name"                     json:"name"             mapstructure:"name"`
	Domain string        `desc:"cookie domain attribute"         json:"domain,omitzero"  mapstructure:"domain,omitzero"`
	Secure bool          `desc:"set the cookie Secure attribute" json:"secure,omitzero"  mapstructure:"secure,omitzero"`
	Path   string        `desc:"cookie path attribute"           json:"path,omitzero"    mapstructure:"path,omitzero"`
	MaxAge time.Duration `desc:"cookie lifetime"                 json:"max_age,omitzero" mapstructure:"max-age,omitzero"`
}

// Cookie builds an *http.Cookie carrying value, using c's configured name, domain, path, and max-age.
func (c CookieConfig) Cookie(value string) *http.Cookie {
	// #nosec G124 -- Secure is deliberately configurable (CookieConfig.Secure) so
	// deployments can run over plain HTTP in local development; HttpOnly and
	// SameSite are always set.
	return &http.Cookie{
		Name:     c.Name,
		Domain:   c.Domain,
		HttpOnly: true,
		Secure:   c.Secure,
		Path:     c.Path,
		SameSite: http.SameSiteLaxMode,
		Value:    url.QueryEscape(value),
		MaxAge:   int(c.MaxAge.Seconds()),
	}
}

// Set writes value to w as a cookie configured by c.
func (c CookieConfig) Set(w http.ResponseWriter, value string) {
	http.SetCookie(w, c.Cookie(value))
}

// Delete expires c's cookie on w.
func (c CookieConfig) Delete(w http.ResponseWriter) {
	cookie := c.Cookie("") // #nosec G124 -- see justification in Cookie above
	// A negative MaxAge sends Max-Age=0, which expires the cookie. Zero means
	// "no Max-Age" in net/http, which only blanks the value and leaves the
	// cookie in the browser.
	cookie.MaxAge = -1
	http.SetCookie(w, cookie)
}

// OIDCConfig configures browser-based OIDC login: scopes, redirect URI,
// session cookies, refresh behavior, and login/logout paths.
//
//nolint:revive // stutters, but is used externally (e.g. dioad/connect-control) as oidc.OIDCConfig; renaming is a breaking change
type OIDCConfig struct {
	Scopes      []string `desc:"OAuth 2.0 scopes to request"                             json:"scopes,omitzero"       mapstructure:"scopes,omitzero"`
	RedirectURI string   `desc:"absolute callback URL registered with the OIDC provider" json:"redirect_uri,omitzero" mapstructure:"redirect-uri,omitzero"`

	TokenCookie       CookieConfig `json:"token_cookie,omitzero"    mapstructure:"token-cookie,omitzero"`
	StateCookie       CookieConfig `json:"state_cookie,omitzero"    mapstructure:"state-cookie,omitzero"`
	RefreshCookie     CookieConfig `json:"refresh_cookie,omitzero"  mapstructure:"refresh-cookie,omitzero"`
	TokenExpiryCookie CookieConfig `json:"token_expiry,omitzero"    mapstructure:"token-expiry,omitzero"`
	RedirectCookie    CookieConfig `json:"redirect_cookie,omitzero" mapstructure:"redirect-cookie,omitzero"`
	IDTokenCookie     CookieConfig `json:"id_token_cookie,omitzero" mapstructure:"id-token-cookie,omitzero"`

	RefreshWindow time.Duration    `desc:"how long before token expiry the session is refreshed" json:"refresh_window,omitzero" mapstructure:"refresh-window,omitzero"`
	Now           func() time.Time `flag:"-"                                                     json:"-"                       mapstructure:"-"`
	LoginPath     string           `desc:"local path that starts a login"                        json:"login_path,omitzero"     mapstructure:"login-path,omitzero"`
	LogoutPath    string           `desc:"local path that ends the session"                      json:"logout_path,omitzero"    mapstructure:"logout-path,omitzero"`

	// AllowInsecureCookies disables the default Secure attribute on session
	// cookies, allowing them to be sent over plain HTTP. Session cookies
	// carry live OAuth access and refresh tokens, so this must only be set
	// for local HTTP development — never in production. Mirrors
	// oidc.ValidatorConfig.AllowInsecureHMAC's explicit-opt-in shape.
	AllowInsecureCookies bool `desc:"allow session cookies over plain HTTP, for local development only; cookies carry live access and refresh tokens" json:"allow_insecure_cookies,omitzero" mapstructure:"allow-insecure-cookies,omitzero"`
}

// Handler provides browser-based OIDC login middleware: the
// login/callback/logout flow, session cookie management, and transparent
// token refresh.
type Handler struct {
	Client *oidc.Client
	Config OIDCConfig

	// callbackPath is the URL path component of Config.RedirectURI, precomputed
	// once so Wrap doesn't need to reparse it on every request.
	callbackPath string

	// clientID is Client.ClientID(), precomputed once so Wrap doesn't need to
	// call it on every request. Used as the expected audience when validating
	// the ID token cookie in populatePrincipal.
	clientID string

	// bearerPassthrough configures whether Wrap forwards requests carrying a
	// non-empty Authorization header straight to next without validating the
	// OIDC session cookie. See WithBearerPassthrough.
	bearerPassthrough bool
}

// NewHandler creates a new OIDC login Handler, filling in cfg's defaults
// (login/logout paths, cookie names/paths/max-ages).
func NewHandler(client *oidc.Client, cfg OIDCConfig) *Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.LoginPath == "" {
		cfg.LoginPath = "/login"
	}
	if cfg.LogoutPath == "" {
		cfg.LogoutPath = "/logout"
	}

	cfg.TokenCookie = applyCookieDefaults(cfg.TokenCookie, DefaultTokenCookieName, DefaultTokenCookieMaxAge, cfg.AllowInsecureCookies)
	cfg.StateCookie = applyCookieDefaults(cfg.StateCookie, DefaultStateCookieName, DefaultStateCookieMaxAge, cfg.AllowInsecureCookies)
	cfg.RefreshCookie = applyCookieDefaults(cfg.RefreshCookie, DefaultRefreshCookieName, DefaultRefreshCookieMaxAge, cfg.AllowInsecureCookies)
	cfg.TokenExpiryCookie = applyCookieDefaults(cfg.TokenExpiryCookie, DefaultTokenExpiryCookieName, DefaultTokenCookieMaxAge, cfg.AllowInsecureCookies)
	cfg.IDTokenCookie = applyCookieDefaults(cfg.IDTokenCookie, DefaultIDTokenCookieName, DefaultTokenCookieMaxAge, cfg.AllowInsecureCookies)

	var callbackPath string
	if u, err := url.Parse(cfg.RedirectURI); err == nil {
		callbackPath = u.Path
	}

	var clientID string
	if client != nil {
		clientID = client.ClientID()
	}

	return &Handler{
		Client:       client,
		Config:       cfg,
		callbackPath: callbackPath,
		clientID:     clientID,
	}
}

// WithBearerPassthrough configures whether Wrap forwards a request carrying a
// non-empty Authorization header to next without checking the OIDC session
// cookie, on the assumption a separately chained bearer-token validator
// (e.g. jwt.Handler) will authenticate that header itself. Defaults to false.
//
// Only enable this when this Handler is explicitly chained ahead of another
// auth middleware that validates the Authorization header — never when it is
// used as a sole auth gate (e.g. via resolveOIDCHandler/WithServerAuth),
// since an unvalidated header would then let any request bypass
// authentication entirely.
func (h *Handler) WithBearerPassthrough(v bool) *Handler {
	h.bearerPassthrough = v
	return h
}

// applyCookieDefaults fills in Name, Path, and MaxAge when unset, using the
// package-level Default* values. Domain is deliberately left untouched: an
// empty Domain is the correct, safe default (the browser scopes the cookie to
// the current host), whereas defaulting it to a fixed value like "localhost"
// would break every real deployment using a custom domain.
//
// Secure is forced true unless allowInsecure is set: these cookies carry live
// OAuth access and refresh tokens, so — unlike Domain — there is no safe
// implicit default other than "always sent over HTTPS." A bool field can't
// distinguish "unset" from "explicitly false", so making that distinction
// configurable goes through OIDCConfig.AllowInsecureCookies instead of a
// per-cookie zero-value check.
func applyCookieDefaults(c CookieConfig, name string, maxAge time.Duration, allowInsecure bool) CookieConfig {
	if c.Name == "" {
		c.Name = name
	}
	if c.Path == "" {
		c.Path = DefaultCookiePath
	}
	if c.MaxAge == 0 {
		c.MaxAge = maxAge
	}
	if !allowInsecure {
		c.Secure = true
	}
	return c
}

// LoginPath returns the path AuthStart should be registered at.
func (h *Handler) LoginPath() string {
	return h.Config.LoginPath
}

// CallbackPath returns the URL path component of Config.RedirectURI that
// Callback should be registered at, or "" if RedirectURI is unset or
// unparseable.
func (h *Handler) CallbackPath() string {
	return h.callbackPath
}

// LogoutPath returns the path Logout should be registered at.
func (h *Handler) LogoutPath() string {
	return h.Config.LogoutPath
}

// Wrap wraps next with session-cookie-based OIDC authentication, redirecting
// unauthenticated requests to login and refreshing the token when needed.
func (h *Handler) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.isPublicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		if h.bearerPassthrough && r.Header.Get("Authorization") != "" {
			next.ServeHTTP(w, r)
			return
		}

		token, err := h.extractTokenFromCookies(r)
		if err != nil {
			h.redirectToLogin(w, r)
			return
		}

		token, err = h.refreshIfNeeded(w, r, token)
		if err != nil {
			h.redirectToLogin(w, r)
			return
		}

		// Enrich the request-scoped logger so auth_source propagates to child
		// handlers and the deferred access log entry.
		zerolog.Ctx(r.Context()).UpdateContext(func(c zerolog.Context) zerolog.Context {
			return c.Str("auth_source", "oidc_session")
		})
		ctx := authctx.ContextWithAccessToken(r.Context(), token.AccessToken)
		ctx = h.populatePrincipal(ctx, r)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// promptCreate is the only prompt AuthStart passes on: it opens the
// provider's registration form, so a "sign up" link can start the same flow
// as sign-in. Other prompt values change how the provider authenticates the
// user, which a link should not choose.
const promptCreate = "create"

// AuthStart initiates the OIDC authentication flow. A request with
// ?prompt=create asks the provider for its registration form instead of
// sign-in; any other prompt value is ignored.
func (h *Handler) AuthStart() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := generateState()
		if err != nil {
			zerolog.Ctx(r.Context()).Error().Err(err).Msg("Failed to generate auth state")
			http.Error(w, "Failed to start authentication", http.StatusInternalServerError)
			return
		}
		var opts []oidc.RequestOpt
		if r.URL.Query().Get("prompt") == promptCreate {
			opts = append(opts, oidc.WithPrompt(promptCreate))
		}
		authURL, err := h.Client.AuthorizationCodeRedirectFlow(r.Context(), state, h.Config.Scopes, h.Config.RedirectURI, opts...)
		if err != nil {
			zerolog.Ctx(r.Context()).Error().Err(err).Msg("Failed to create authorization URL")
			http.Error(w, "Failed to create authorization URL", http.StatusInternalServerError)
			return
		}
		h.Config.StateCookie.Set(w, state)
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

// Logout clears all authentication cookies and redirects to root.
func (h *Handler) Logout() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.clearAllCookies(w)
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

// Callback handles the OIDC provider callback and sets cookies.
func (h *Handler) Callback() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log := zerolog.Ctx(r.Context())
		code := r.URL.Query().Get("code")
		state := r.URL.Query().Get("state")
		if code == "" {
			log.Error().Msg("Missing code in callback")
			http.Error(w, "Missing code", http.StatusBadRequest)
			return
		}
		if state == "" {
			log.Error().Msg("Missing state in callback")
			http.Error(w, "Missing state", http.StatusBadRequest)
			return
		}
		stateFromCookie, err := extractValueFromCookie(r, h.Config.StateCookie.Name)
		if stateFromCookie == "" || err != nil {
			log.Error().Err(err).Msg("Missing or invalid state cookie")
			http.Error(w, "Invalid state cookie", http.StatusBadRequest)
			return
		}
		if stateFromCookie != state {
			log.Error().Msg("Invalid state in callback")
			http.Error(w, "Invalid state", http.StatusBadRequest)
			return
		}
		h.Config.StateCookie.Delete(w)
		token, err := h.Client.AuthorizationCodeToken(r.Context(), code, h.Config.RedirectURI)
		if err != nil {
			log.Error().Err(err).Msg("Token exchange failed")
			http.Error(w, "Token exchange failed", http.StatusInternalServerError)
			return
		}
		h.saveTokenToCookies(w, token)
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

// isPublicPath reports whether path is one of this handler's own
// login/callback/logout routes, which must never be gated by Wrap — otherwise
// an unauthenticated request to them would be redirected right back to
// LoginPath, looping forever and preventing login from ever completing.
func (h *Handler) isPublicPath(path string) bool {
	if path == h.Config.LoginPath {
		return true
	}
	if h.callbackPath != "" && path == h.callbackPath {
		return true
	}
	if h.Config.LogoutPath != "" && path == h.Config.LogoutPath {
		return true
	}
	return false
}

// populatePrincipal reads the ID token cookie, verifies it against this
// client's JWKS, and — on success — attaches the authenticated principal and
// custom claims to ctx, mirroring what the jwt middleware does with a
// validated bearer token. On any failure (cookie absent, ID token expired or
// invalid) it logs at debug and returns ctx unchanged: the ID token is
// enrichment for callers like X-Forwarded-User header forwarding, not the
// session's auth gate, so a stale or missing ID token degrades that
// enrichment rather than the request.
func (h *Handler) populatePrincipal(ctx context.Context, r *http.Request) context.Context {
	idToken, err := extractValueFromCookie(r, h.Config.IDTokenCookie.Name)
	if err != nil || idToken == "" {
		return ctx
	}

	claims, err := h.Client.ValidateToken(ctx, idToken, []string{h.clientID})
	if err != nil {
		zerolog.Ctx(ctx).Debug().Err(err).Msg("unable to validate oidc id token for principal extraction")
		return ctx
	}

	if claims.RegisteredClaims.Subject != "" {
		ctx = authctx.ContextWithAuthenticatedPrincipal(ctx, claims.RegisteredClaims.Subject)
		ctx = authctx.ContextWithAuthenticatedRegisteredClaims(ctx, claims.RegisteredClaims)
	}
	if customClaims, err := authjwt.ResolveCustomClaimsMap(claims, idToken); err == nil && len(customClaims) > 0 {
		ctx = authctx.ContextWithAuthenticatedCustomClaims(ctx, customClaims)
	}

	return ctx
}

// redirectToLogin clears any stale session cookies and sends the browser to
// the configured login path.
func (h *Handler) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	h.clearAllCookies(w)
	http.Redirect(w, r, h.Config.LoginPath, http.StatusSeeOther)
}

// refreshIfNeeded refreshes token via the OIDC provider when it falls inside
// the configured refresh window, persisting the refreshed token to cookies.
// It returns token unchanged when no refresh is needed.
func (h *Handler) refreshIfNeeded(w http.ResponseWriter, r *http.Request, token *oauth2.Token) (*oauth2.Token, error) {
	if !shouldRefreshTokenBasedOnExpiry(token.Expiry, h.Config.RefreshWindow, h.Config.Now()) {
		return token, nil
	}

	refreshedToken, err := h.Client.RefreshToken(r.Context(), token.RefreshToken)
	if err != nil {
		zerolog.Ctx(r.Context()).Error().Err(err).Msg("Failed to refresh token")
		return nil, err
	}

	h.saveTokenToCookies(w, refreshedToken)
	zerolog.Ctx(r.Context()).UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Bool("token_refreshed", true)
	})
	return refreshedToken, nil
}

func (h *Handler) extractTokenFromCookies(r *http.Request) (*oauth2.Token, error) {
	accessToken, err := extractValueFromCookie(r, h.Config.TokenCookie.Name)
	if err != nil {
		return nil, err
	}
	refreshToken, err := extractValueFromCookie(r, h.Config.RefreshCookie.Name)
	if err != nil {
		return nil, err
	}
	expiryValue, err := extractValueFromCookie(r, h.Config.TokenExpiryCookie.Name)
	if err != nil {
		return nil, err
	}
	expiry, err := time.Parse(time.RFC3339, expiryValue)
	if err != nil {
		return nil, err
	}

	return &oauth2.Token{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		Expiry:       expiry,
	}, nil
}

func (h *Handler) saveTokenToCookies(w http.ResponseWriter, token *oauth2.Token) {
	h.Config.TokenCookie.Set(w, token.AccessToken)
	h.Config.RefreshCookie.Set(w, token.RefreshToken)
	h.Config.TokenExpiryCookie.Set(w, token.Expiry.Format(time.RFC3339))

	// Only overwrite the ID token cookie when this token actually carries one.
	// A refresh grant is not guaranteed to re-issue an id_token (provider-
	// dependent) — leaving the existing cookie in place on those responses
	// avoids losing the authenticated principal on every token refresh.
	if idToken, ok := token.Extra("id_token").(string); ok && idToken != "" {
		h.Config.IDTokenCookie.Set(w, idToken)
	}
}

func (h *Handler) clearAllCookies(w http.ResponseWriter) {
	h.Config.TokenCookie.Delete(w)
	h.Config.RefreshCookie.Delete(w)
	h.Config.TokenExpiryCookie.Delete(w)
	h.Config.IDTokenCookie.Delete(w)
}

func extractValueFromCookie(r *http.Request, name string) (string, error) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", err
	}
	return url.QueryUnescape(cookie.Value)
}

func shouldRefreshTokenBasedOnExpiry(expiry time.Time, window time.Duration, now time.Time) bool {
	return expiry.Sub(now) <= window
}

func generateState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
