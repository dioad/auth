package browsersession_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	jwtvalidator "github.com/auth0/go-jwt-middleware/v3/validator"
	"golang.org/x/oauth2"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/http/browsersession"
	jwtmw "github.com/dioad/auth/http/middleware/jwt"
)

// exampleValidator accepts the token "session-access-token".
type exampleValidator struct{}

func (exampleValidator) ValidateToken(_ context.Context, token string) (any, error) {
	if token != "session-access-token" {
		return nil, errors.New("unexpected token")
	}
	return &jwtvalidator.ValidatedClaims{RegisteredClaims: jwtvalidator.RegisteredClaims{Subject: "alice"}}, nil
}

func (exampleValidator) String() string { return "exampleValidator" }

// Example_sessionProtectedAPI protects an API with a browser session:
// CookieAuthMiddleware reads the session, RefreshMiddleware renews it when it
// is due, and a jwt.Handler with ContextTokenExtractor validates the access
// token. The token travels in the request context, so the request never
// carries an Authorization header.
func Example_sessionProtectedAPI() {
	cookies := newExampleCookieSet()
	refresh := func(_ context.Context, _ string) (*oauth2.Token, error) {
		return nil, errors.New("not due, never called")
	}

	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, _ := authctx.AuthenticatedPrincipalFromContext(r.Context())
		if _, err := fmt.Fprintln(w, "principal:", principal, "authorization header:", r.Header.Get("Authorization") != ""); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	validate := jwtmw.NewHandler(exampleValidator{}, "").
		WithTokenExtractor(jwtmw.ContextTokenExtractor).
		WithRequireToken(true)

	handler := browsersession.CookieAuthMiddleware(cookies)(
		browsersession.RefreshMiddleware(cookies, 5*time.Minute, refresh)(
			validate.Wrap(api)))

	setup := httptest.NewRecorder()
	if err := cookies.Set(setup, browsersession.Session{
		AccessToken:  "session-access-token",
		RefreshToken: "refresh-token",
		Expiry:       time.Now().Add(time.Hour),
	}); err != nil {
		fmt.Println(err)
		return
	}

	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	for _, c := range setup.Result().Cookies() {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	fmt.Print(rr.Code, " ", rr.Body.String())

	// Output:
	// 200 principal: alice authorization header: false
}
