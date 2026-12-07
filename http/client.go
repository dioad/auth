package http

import (
	"net/http"

	"github.com/dioad/generics"

	"github.com/dioad/auth/http/basic"
	"github.com/dioad/auth/http/github"
	"github.com/dioad/auth/http/hmac"
)

// NewRequestModifier returns a request modifier that adds the credentials cfg
// configures to each outgoing request. When cfg configures none, it adds the
// netrc credentials for the request's host instead, so netrc never overrides
// configured GitHub, Basic or HMAC credentials. It is designed for use with
// github.com/dioad/net/http.ClientConfig.RequestModifier.
func NewRequestModifier(cfg ClientConfig) func(*http.Request) error {
	auth := NewClientAuth(cfg)
	if auth == nil {
		auth = &basic.ClientAuth{}
	}
	return auth.AddAuth
}

// NewClientAuth returns a ClientAuth implementation based on the provided configuration.
func NewClientAuth(authConfig ClientConfig) ClientAuth {
	if !generics.IsZeroValue(authConfig.GitHubAuthConfig) {
		return github.ClientAuth{Config: authConfig.GitHubAuthConfig}
	}
	if !generics.IsZeroValue(authConfig.BasicAuthConfig) {
		return &basic.ClientAuth{Config: authConfig.BasicAuthConfig}
	}
	if !generics.IsZeroValue(authConfig.HMACAuthConfig) {
		return hmac.ClientAuth{Config: authConfig.HMACAuthConfig}
	}
	return nil
}
