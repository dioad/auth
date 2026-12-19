package jwt

import (
	"errors"
	"net/http"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v3"
	jwtvalidator "github.com/auth0/go-jwt-middleware/v3/validator"
	"github.com/rs/zerolog"

	"github.com/auth0/go-jwt-middleware/v3/core"
	"github.com/dioad/net/http/json"

	authhttp "github.com/dioad/auth/authctx"
	"github.com/dioad/auth/jwt"
)

// Handler handles JWT authentication and sets the authenticated principal in the context.
type Handler struct {
	validator    jwt.TokenValidator
	opts         []jwtmiddleware.Option
	cookieName   string
	requireToken bool
	extractor    jwtmiddleware.TokenExtractor
}

// ContextTokenExtractor reads the access token that browsersession's
// CookieAuthMiddleware and RefreshMiddleware store in the request context
// (see authctx.ContextWithAccessToken). It ignores request headers and
// cookies, so a caller cannot choose which credential is validated.
func ContextTokenExtractor(r *http.Request) (jwtmiddleware.ExtractedToken, error) {
	token, _ := authhttp.AccessTokenFromContext(r.Context())
	return jwtmiddleware.ExtractedToken{Token: token}, nil
}

// NewHandler creates a JWT authentication handler. The bearer token is read
// from the Authorization header. A non-empty cookieName also accepts a token
// from the cookie of that name; an empty cookieName means header only. Only
// name a cookie for a browser-facing route: on a machine-to-machine API that
// browsers can reach, a cookie credential is a CSRF risk.
//
// All log output uses the request-scoped zerolog context logger so entries
// automatically carry request_id, principal, and other fields injected by
// upstream middleware.
func NewHandler(validator jwt.TokenValidator, cookieName string, opts ...jwtmiddleware.Option) *Handler {
	return &Handler{
		validator:  validator,
		cookieName: cookieName,
		opts:       opts,
	}
}

// WithRequireToken configures whether Wrap rejects a request with 401 when no
// bearer token or cookie is presented at all, instead of passing it through
// unauthenticated. Defaults to false, preserving this handler's pass-through
// behavior for chained/optional use (e.g. as one of several providers).
// Callers that use this handler as a server's sole auth gate should opt in.
func (h *Handler) WithRequireToken(v bool) *Handler {
	h.requireToken = v
	return h
}

// WithTokenExtractor replaces how Wrap finds the token, overriding the header
// and cookie sources. Use ContextTokenExtractor for a route protected by
// browsersession middleware.
func (h *Handler) WithTokenExtractor(e jwtmiddleware.TokenExtractor) *Handler {
	h.extractor = e
	return h
}

// Wrap wraps next with bearer JWT authentication middleware.
func (h *Handler) Wrap(next http.Handler) http.Handler {
	errorHandler := func(w http.ResponseWriter, r *http.Request, err error) {
		jsr := json.NewResponseFromRequest(w, r)
		jsr.Unauthorized(json.LogErr(err))
	}

	extractor := jwtmiddleware.AuthHeaderTokenExtractor
	if h.cookieName != "" {
		extractor = jwtmiddleware.MultiTokenExtractor(
			jwtmiddleware.AuthHeaderTokenExtractor,
			jwtmiddleware.CookieTokenExtractor(h.cookieName),
		)
	}
	if h.extractor != nil {
		extractor = h.extractor
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extracted, err := extractor(r)
		if err != nil {
			errorHandler(w, r, err)
			return
		}

		if extracted.Token == "" {
			if h.requireToken {
				errorHandler(w, r, errors.New("no token provided"))
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		validatedClaims, err := h.validator.ValidateToken(r.Context(), extracted.Token)
		if err != nil {
			errorHandler(w, r, err)
			return
		}

		ctx := core.SetClaims(r.Context(), validatedClaims)

		if claims, ok := validatedClaims.(*jwtvalidator.ValidatedClaims); ok {
			if claims.RegisteredClaims.Subject != "" {
				ctx = authhttp.ContextWithAuthenticatedPrincipal(ctx, claims.RegisteredClaims.Subject)
				ctx = authhttp.ContextWithAuthenticatedRegisteredClaims(ctx, claims.RegisteredClaims)
			}
			customClaims, err := jwt.ResolveCustomClaimsMap(claims, extracted.Token)
			if err != nil {
				zerolog.Ctx(r.Context()).Debug().Err(err).Msg("unable to resolve authenticated custom claims")
			} else if len(customClaims) > 0 {
				ctx = authhttp.ContextWithAuthenticatedCustomClaims(ctx, customClaims)
			}
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
