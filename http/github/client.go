package github

import (
	"net/http"

	"golang.org/x/oauth2"
)

// ClientAuth authenticates outgoing requests with a GitHub access token. It
// resolves the token from its Config on every use (see ResolveAccessToken), so
// a token file rewritten by a fresh login takes effect at once.
type ClientAuth struct {
	Config ClientConfig
}

// AddAuth sets req's Authorization header to the resolved access token,
// replacing any already set.
func (a ClientAuth) AddAuth(req *http.Request) error {
	token, err := a.Token()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "bearer "+token.AccessToken)
	return nil
}

// Token implements the oauth2.TokenSource interface.
func (a ClientAuth) Token() (*oauth2.Token, error) {
	accessToken, err := ResolveAccessToken(a.Config)
	if err != nil {
		return nil, err
	}
	return &oauth2.Token{AccessToken: accessToken}, nil
}

// HTTPClient returns an *http.Client that authenticates every request with a's GitHub access token.
func (a ClientAuth) HTTPClient() *http.Client {
	return &http.Client{
		Transport: &TokenRoundTripper{
			Source: a,
		},
	}
}

// TokenRoundTripper is an http.RoundTripper that adds an OAuth2 token to a
// copy of each request, leaving the caller's request unchanged.
type TokenRoundTripper struct {
	Source oauth2.TokenSource
	Base   http.RoundTripper
}

// RoundTrip executes a single HTTP transaction, adding the token to the request.
func (t *TokenRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.Source != nil {
		token, err := t.Source.Token()
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		token.SetAuthHeader(req)
	}

	if t.Base == nil {
		return http.DefaultTransport.RoundTrip(req)
	}

	return t.Base.RoundTrip(req)
}
