// Package oidc provides an OpenID Connect (OIDC) client and utilities for token validation and management.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/jwks"
	jwtvalidator "github.com/auth0/go-jwt-middleware/v3/validator"
	"github.com/markbates/goth"
	"golang.org/x/oauth2"

	authjwt "github.com/dioad/auth/jwt"
	"github.com/dioad/auth/oidc/aws"
	"github.com/dioad/auth/oidc/flyio"
	"github.com/dioad/auth/oidc/githubactions"
)

// Sentinel errors returned by token handling and validation in this package.
var (
	ErrInvalidToken    = errors.New("invalid token")
	ErrTokenValidation = errors.New("token validation failed")
	ErrInvalidClaims   = errors.New("invalid claims format")
)

// GitHubActionsCustomClaims is an alias for githubactions.CustomClaims.
type GitHubActionsCustomClaims = githubactions.CustomClaims

// FlyIOCustomClaims is an alias for flyio.CustomClaims.
type FlyIOCustomClaims = flyio.CustomClaims

// AWSCustomClaims is an alias for aws.CustomClaims.
type AWSCustomClaims = aws.CustomClaims

// IntrospectionResponse represents the fields returned by an RFC 7662 token introspection response,
// including some common provider extensions.
type IntrospectionResponse struct {
	FlyIOCustomClaims
	GitHubActionsCustomClaims
	AWSCustomClaims

	ExpiresAt                           int      `json:"exp"`
	IssuedAt                            int      `json:"iat"`
	AuthTime                            int      `json:"auth_time"`
	ID                                  string   `json:"jti"`
	Issuer                              string   `json:"iss"`
	Audience                            string   `json:"aud"`
	Subject                             string   `json:"sub"`
	Type                                string   `json:"typ"`
	AuthorizedParty                     string   `json:"azp"`
	SessionID                           string   `json:"sid"`
	AuthenticationContextClassReference string   `json:"acr"`
	AllowedOrigins                      []string `json:"allowed-origins"` //nolint:tagliatelle // Keycloak's actual claim key, not ours to rename
	RealmAccess                         struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
	ResourceAccess struct {
		Account struct {
			Roles []string `json:"roles"`
		} `json:"account"`
	} `json:"resource_access"`
	Scope             string   `json:"scope"`
	UserPrincipalName string   `json:"upn"`
	EmailVerified     bool     `json:"email_verified"`
	Name              string   `json:"name"`
	Groups            []string `json:"groups"`
	PreferredUsername string   `json:"preferred_username"`
	GivenName         string   `json:"given_name"`
	FamilyName        string   `json:"family_name"`
	Email             string   `json:"email"`
	ClientID          string   `json:"client_id"`
	Username          string   `json:"username"`
	TokenType         string   `json:"token_type"`
	Active            bool     `json:"active"`
	Website           string   `json:"website"`
	Organisations     []string `json:"org"`
}

// UnmarshalJSON decodes an introspection response or a JWT's claims. "aud"
// may be a string or, as in a JWT for several audiences, a list, of which
// Audience keeps the first.
func (c *IntrospectionResponse) UnmarshalJSON(data []byte) error {
	type plain IntrospectionResponse
	aux := struct {
		*plain

		Audience json.RawMessage `json:"aud"`
	}{plain: (*plain)(c)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	c.Audience = ""
	if len(aux.Audience) == 0 || string(aux.Audience) == "null" {
		return nil
	}
	if err := json.Unmarshal(aux.Audience, &c.Audience); err == nil {
		return nil
	}
	var audiences []string
	if err := json.Unmarshal(aux.Audience, &audiences); err != nil {
		return fmt.Errorf("aud is neither a string nor a list of strings: %w", err)
	}
	if len(audiences) > 0 {
		c.Audience = audiences[0]
	}
	return nil
}

// Validate satisfies the validator interface for IntrospectionResponse.
func (c *IntrospectionResponse) Validate(_ context.Context) error {
	return nil
}

// ClientOpt configures an OIDC Client.
type ClientOpt func(c *Client)

// WithClientID sets the client identifier used for OIDC flows.
func WithClientID(clientID string) ClientOpt {
	return func(c *Client) {
		c.clientID = clientID
	}
}

// WithKeyCacheTTL overrides the cache TTL for JWKS keys used during validation.
func WithKeyCacheTTL(ttl time.Duration) ClientOpt {
	return func(c *Client) {
		c.keyCacheTTL = ttl
	}
}

// WithValidatingSignatureAlgorithm sets the signature algorithm used when validating ID tokens.
func WithValidatingSignatureAlgorithm(algorithm jwtvalidator.SignatureAlgorithm) ClientOpt {
	return func(c *Client) {
		c.validatingSignatureAlgorithm = algorithm
	}
}

// WithValidatingSignatureAlgorithms sets the signature algorithms used when
// validating ID tokens. This option takes precedence over
// WithValidatingSignatureAlgorithm when both are set.
func WithValidatingSignatureAlgorithms(algorithms []jwtvalidator.SignatureAlgorithm) ClientOpt {
	return func(c *Client) {
		c.validatingSignatureAlgorithms = append([]jwtvalidator.SignatureAlgorithm(nil), algorithms...)
	}
}

// WithClientIDAndSecret sets both the client ID and secret for the client.
func WithClientIDAndSecret(clientID, clientSecret string) ClientOpt {
	return func(c *Client) {
		c.clientID = clientID
		c.clientSecret = clientSecret
	}
}

type oAuth2ConfigOpt func(c *oauth2.Config)

func withScopes(scopes ...string) oAuth2ConfigOpt {
	return func(c *oauth2.Config) {
		c.Scopes = scopes
	}
}

// WithDeviceCodeUI injects a custom device code UI handler for interactive flows.
func WithDeviceCodeUI(ui DeviceCodeUI) ClientOpt {
	return func(c *Client) {
		c.deviceUI = ui
	}
}

// WithHTTPClient sets the HTTP client for the Client's outbound requests to
// the provider: token, refresh, introspection and end-session requests, and
// signing-key (JWKS) fetches. A nil doer keeps the default.
//
// NewClientFromConfig and NewTokenSourceFromConfig also use it for endpoint
// discovery, replacing the client derived from ClientConfig.TLSClient. NewClient
// takes an Endpoint that is already built, so discovery through that Endpoint
// uses whatever client it was built with; see WithHTTPDoer.
//
// JWKS fetching needs an *http.Client. When doer is some other HTTPDoer, JWKS
// fetching keeps its default client; supply WithJWKSProvider to change that.
func WithHTTPClient(doer HTTPDoer) ClientOpt {
	return func(c *Client) {
		if doer != nil {
			c.httpDoer = doer
			c.customHTTPDoer = true
		}
	}
}

// WithClock sets a custom clock for time-dependent behavior.
func WithClock(clock Clock) ClientOpt {
	return func(c *Client) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithKeyFunc sets a custom key function for token validation.
func WithKeyFunc(keyFunc func(context.Context) (any, error)) ClientOpt {
	return func(c *Client) {
		if keyFunc != nil {
			c.keyFunc = keyFunc
		}
	}
}

// WithJWKSProvider sets a custom JWKS caching provider for token validation.
func WithJWKSProvider(provider *jwks.CachingProvider) ClientOpt {
	return func(c *Client) {
		if provider != nil {
			c.jwksProvider = provider
		}
	}
}

// Client represents an OIDC client.
type Client struct {
	endpoint                      Endpoint
	jwksProvider                  *jwks.CachingProvider
	keyCacheTTL                   time.Duration
	clientID                      string
	clientSecret                  string
	validatingSignatureAlgorithm  jwtvalidator.SignatureAlgorithm
	validatingSignatureAlgorithms []jwtvalidator.SignatureAlgorithm
	deviceUI                      DeviceCodeUI
	httpDoer                      HTTPDoer
	customHTTPDoer                bool
	clock                         Clock
	keyFunc                       func(context.Context) (any, error)
}

// NewClientFromConfig creates a new OIDC client from the provided configuration.
// Additional opts are applied after the config-derived client ID and secret, so
// callers can extend or override behavior (for example WithDeviceCodeUI) without
// re-deriving the endpoint/credential setup NewClientFromConfig already does.
//
// One HTTP client reaches the provider for endpoint discovery, token requests
// and signing-key (JWKS) fetches. It trusts config.TLSClient, and keeps the
// default transport and a 10 second timeout when that is unset. WithHTTPClient
// replaces it for all three.
func NewClientFromConfig(config *ClientConfig, opts ...ClientOpt) (*Client, error) {
	return newClientFromConfig(config, nil, opts...)
}

// newClientFromConfig is NewClientFromConfig with the HTTP client used for
// provider discovery, token requests and key fetches. A nil doer means the
// client set by a WithHTTPClient option, or else the one derived from
// config.TLSClient.
func newClientFromConfig(config *ClientConfig, doer HTTPDoer, opts ...ClientOpt) (*Client, error) {
	if doer == nil {
		var err error
		if doer, err = providerHTTPDoer(config, opts); err != nil {
			return nil, err
		}
	}
	endpoint, err := NewEndpointFromConfig(&config.EndpointConfig, WithHTTPDoer(doer))
	if err != nil {
		return nil, fmt.Errorf("failed to create new oidc endpoint: %w", err)
	}
	clientSecret, err := config.ResolveClientSecret()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve oidc client secret: %w", err)
	}
	allOpts := append([]ClientOpt{WithClientIDAndSecret(config.ClientID, clientSecret), WithHTTPClient(doer)}, opts...)
	return NewClient(endpoint, allOpts...), nil
}

// NewClient creates a new OIDC client with the provided endpoint and options.
func NewClient(endpoint Endpoint, opts ...ClientOpt) *Client {
	client := &Client{
		endpoint:    endpoint,
		keyCacheTTL: 5 * time.Minute,
		httpDoer:    defaultHTTPClient(),
		clock:       realClock{},
	}

	for _, opt := range opts {
		opt(client)
	}

	if client.jwksProvider == nil && client.keyFunc == nil {
		jwksOpts := []any{
			jwks.WithIssuerURL(endpoint.URL()),
			jwks.WithCacheTTL(client.keyCacheTTL),
		}
		// The jwks package has its own default client; replace it only when the
		// caller or config chose one, so the default behaviour is unchanged.
		if httpClient, ok := client.httpDoer.(*http.Client); ok && client.customHTTPDoer {
			jwksOpts = append(jwksOpts, jwks.WithCustomClient(httpClient))
		}
		var err error
		client.jwksProvider, err = jwks.NewCachingProvider(jwksOpts...)
		if err != nil {
			// Fall back to keyFunc being nil; ValidateToken will return an error.
			client.jwksProvider = nil
		}
	}
	if client.keyFunc == nil && client.jwksProvider != nil {
		client.keyFunc = client.jwksProvider.KeyFunc
	}

	return client
}

// Endpoint returns the OIDC provider endpoint this Client was constructed with.
func (c *Client) Endpoint() Endpoint {
	return c.endpoint
}

// ClientID returns the OAuth2 client ID this Client authenticates as. Used
// as the expected audience when validating ID tokens issued to this client.
func (c *Client) ClientID() string {
	return c.clientID
}

// GothProvider returns a goth.Provider for this Client's endpoint, or an
// error if the endpoint doesn't support goth-based login flows.
func (c *Client) GothProvider(callbackURL *url.URL, scopes ...string) (goth.Provider, error) {
	ge, ok := c.endpoint.(GothEndpoint)
	if !ok {
		return nil, errors.New("endpoint does not support goth provider")
	}

	return ge.GothProvider(c.clientID, c.clientSecret, callbackURL, scopes...)
}

// ValidateToken VerifyToke verifies the token and returns the claims
// It fetches the verification keys from the OIDC server
// and uses them to verify the token.
func (c *Client) ValidateToken(ctx context.Context, token string, audiences []string) (*jwtvalidator.ValidatedClaims, error) {
	if c.keyFunc == nil && c.jwksProvider != nil {
		c.keyFunc = c.jwksProvider.KeyFunc
	}
	if c.keyFunc == nil {
		return nil, errors.New("key function not configured")
	}
	algorithms, err := c.effectiveValidatingSignatureAlgorithms()
	if err != nil {
		return nil, fmt.Errorf("invalid validating signature algorithms: %w", err)
	}

	validatorOpts := []jwtvalidator.Option{
		jwtvalidator.WithKeyFunc(c.keyFunc),
		jwtvalidator.WithIssuer(c.endpoint.URL().String()),
		jwtvalidator.WithAudiences(audiences),
	}
	if len(algorithms) == 1 {
		validatorOpts = append(validatorOpts, jwtvalidator.WithAlgorithm(algorithms[0]))
	} else {
		validatorOpts = append(validatorOpts, jwtvalidator.WithAlgorithms(algorithms))
	}

	jwtValidator, err := jwtvalidator.New(validatorOpts...)

	if err != nil {
		return nil, fmt.Errorf("failed to configure validator for %v: %w", c.endpoint.URL(), err)
	}

	validatedClaims, err := jwtValidator.ValidateToken(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("error validating token: %w", err)
	}

	claims, ok := validatedClaims.(*jwtvalidator.ValidatedClaims)
	if !ok {
		return nil, fmt.Errorf("unexpected claims type %T returned by token validator", validatedClaims)
	}
	return claims, nil
}

// RequestOpt mutates the form values of a token request before it is sent.
type RequestOpt func(url.Values)

// WithAudience sets the "audience" form parameter on a token request, when audience is non-empty.
func WithAudience(audience string) RequestOpt {
	return func(v url.Values) {
		if audience != "" {
			v.Set("audience", audience)
		}
	}
}

// WithScope sets the "scope" form parameter on a token request, when scope is non-empty.
// For multiple scopes, pass a single space-delimited string, per the OAuth2 spec.
func WithScope(scope string) RequestOpt {
	return func(v url.Values) {
		if scope != "" {
			v.Set("scope", scope)
		}
	}
}

// WithPrompt sets the "prompt" parameter on an authorization request, when
// prompt is non-empty. "create" asks the provider to show its registration
// form instead of sign-in (OpenID Connect Prompt Create 1.0).
func WithPrompt(prompt string) RequestOpt {
	return func(v url.Values) {
		if prompt != "" {
			v.Set("prompt", prompt)
		}
	}
}

// RefreshToken exchanges refreshToken for a new access token via the refresh_token grant.
func (c *Client) RefreshToken(ctx context.Context, refreshToken string, opts ...RequestOpt) (*oauth2.Token, error) {
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	tokenURL := discoveredConfiguration.TokenEndpoint
	if tokenURL == "" {
		return nil, errors.New("token endpoint not available")
	}

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("refresh_token", refreshToken)
	c.setClientCredentials(data)

	for _, opt := range opts {
		opt(data)
	}

	tokenResponse, err := doPost[tokenJSON](ctx, c.httpDoer, tokenURL, data)
	if err != nil {
		return nil, err
	}

	return tokenResponse.toToken(c.clock.Now()), nil
}

// EndSession ends the user's session at the provider from the server, by
// posting refreshToken with the client's credentials to the end_session
// endpoint. Keycloak accepts this from a confidential client and ends the
// user's single sign-on session, so the next sign-in asks for credentials
// again instead of completing silently. It is Keycloak's back-channel form,
// not OpenID Connect RP-Initiated Logout, which is driven by the browser.
func (c *Client) EndSession(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return errors.New("refresh token is required to end a session")
	}
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return err
	}
	endSessionURL := discoveredConfiguration.EndSessionEndpoint
	if endSessionURL == "" {
		return errors.New("end session endpoint not available")
	}

	data := url.Values{}
	data.Set("refresh_token", refreshToken)
	c.setClientCredentials(data)

	return doPostNoContent(ctx, c.httpDoer, endSessionURL, data)
}

// AuthorizationCodeRedirectFlow generates the authorization URL for the Authorization Code Flow.
func (c *Client) AuthorizationCodeRedirectFlow(ctx context.Context, state string, scopes []string, redirectURI string, opts ...RequestOpt) (string, error) {
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return "", err
	}
	authURL := discoveredConfiguration.AuthorizationEndpoint
	if authURL == "" {
		return "", errors.New("authorization endpoint not available")
	}

	data := url.Values{}
	data.Set("response_type", "code")
	data.Set("client_id", c.clientID)
	data.Set("redirect_uri", redirectURI)

	// TODO extract this to request parameter?
	data.Set("scope", strings.Join(scopes, " "))
	data.Set("state", state)

	for _, opt := range opts {
		opt(data)
	}

	authURLWithParams := authURL + "?" + data.Encode()
	return authURLWithParams, nil
}

// AuthorizationCodeToken exchanges an authorization code for a token via the
// authorization_code grant. A client with no secret, such as a public browser
// client, sends none; pass WithCodeVerifier to redeem a code issued for a PKCE
// challenge.
func (c *Client) AuthorizationCodeToken(ctx context.Context, code string, redirectURI string, opts ...RequestOpt) (*oauth2.Token, error) {
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	tokenURL := discoveredConfiguration.TokenEndpoint
	if tokenURL == "" {
		return nil, errors.New("token endpoint not available")
	}

	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	c.setClientCredentials(data)
	data.Set("redirect_uri", redirectURI)

	for _, opt := range opts {
		opt(data)
	}

	tokenResponse, err := doPost[tokenJSON](ctx, c.httpDoer, tokenURL, data)
	if err != nil {
		return nil, err
	}

	return tokenResponse.toToken(c.clock.Now()), nil
}

// RefreshingClientCredentialsTokenSource is an oauth2.TokenSource that
// fetches a client_credentials token on first use and transparently
// refreshes it once it expires.
type RefreshingClientCredentialsTokenSource struct {
	client *Client
	ctx    context.Context
	opts   []RequestOpt
	clock  Clock

	mu           sync.Mutex // to ensure thread safety
	currentToken *oauth2.Token
}

// Token returns the current client_credentials token, fetching or
// refreshing it first if needed.
func (ts *RefreshingClientCredentialsTokenSource) Token() (*oauth2.Token, error) {
	clock := ts.clock
	if clock == nil {
		clock = realClock{}
	}
	if !ts.needsRefresh(clock) {
		return ts.currentToken, nil
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	// Double-check if a refresh is still needed after acquiring the lock.
	if ts.needsRefresh(clock) {
		token, err := ts.client.ClientCredentialsToken(ts.ctx, ts.opts...)
		if err != nil {
			return nil, fmt.Errorf("failed to refresh client credentials token: %w", err)
		}
		ts.currentToken = token
	}

	return ts.currentToken, nil
}

func (ts *RefreshingClientCredentialsTokenSource) needsRefresh(clock Clock) bool {
	return ts.currentToken == nil || ts.currentToken.Expiry.Before(clock.Now())
}

// RefreshingClientCredentialsToken returns an oauth2.TokenSource that lazily
// fetches and refreshes a client_credentials token using c.
func (c *Client) RefreshingClientCredentialsToken(ctx context.Context, opts ...RequestOpt) (oauth2.TokenSource, error) {
	// token, err := c.ClientCredentialsToken(ctx, opts...)
	// if err != nil {
	// 	return nil, fmt.Errorf("failed to get client credentials token: %w", err)
	// }
	//
	// if token.AccessToken == "" {
	// 	return nil, fmt.Errorf("client credentials token is empty")
	// }

	return &RefreshingClientCredentialsTokenSource{
		client: c,
		ctx:    ctx,
		opts:   opts,
		clock:  c.clock,
	}, nil
}

// ClientCredentialsToken gets a token using the client_credentials grant.
// It sends the client_id and client_secret to the token endpoint
// and gets a token in response.
func (c *Client) ClientCredentialsToken(ctx context.Context, opts ...RequestOpt) (*oauth2.Token, error) {
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	tokenURL := discoveredConfiguration.TokenEndpoint
	if tokenURL == "" {
		return nil, errors.New("token endpoint not available")
	}

	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", c.clientID)
	data.Set("client_secret", c.clientSecret)

	for _, opt := range opts {
		opt(data)
	}

	tokenResponse, err := doPost[tokenJSON](ctx, c.httpDoer, tokenURL, data)
	if err != nil {
		return nil, err
	}

	return tokenResponse.toToken(c.clock.Now()), nil
}

// IntrospectToken introspects the token.
// It sends the token to the introspection endpoint and gets the response.
func (c *Client) IntrospectToken(ctx context.Context, token string) (*IntrospectionResponse, error) {
	discoveredConfiguration, err := c.endpoint.DiscoveredConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	introspectionURL := discoveredConfiguration.IntrospectionEndpoint
	if introspectionURL == "" {
		return nil, errors.New("introspection endpoint not available")
	}

	data := url.Values{}
	data.Set("token", token)

	introspectionResponse, err := doPostWithBasicAuth[IntrospectionResponse](ctx, c.httpDoer, introspectionURL, data, c.clientID, c.clientSecret)
	if err != nil {
		return nil, err
	}

	return introspectionResponse, nil
}

// DeviceToken runs the OAuth2 Device Authorization Grant flow: it requests a
// device code, displays it to the user via c.deviceUI (or a console default),
// and polls until the token is issued.
func (c *Client) DeviceToken(ctx context.Context, scopes ...string) (*oauth2.Token, error) {
	ctx = c.oauth2Context(ctx)

	config, err := c.oAuth2Config(ctx, withScopes(scopes...))
	if err != nil {
		return nil, fmt.Errorf("error getting OAuth2 config: %w", err)
	}

	verifier := oauth2.GenerateVerifier()

	deviceCode, err := config.DeviceAuth(ctx, oauth2.S256ChallengeOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("error getting device code: %w", err)
	}

	deviceCodeUI := DeviceCodeUIConsoleText
	if c.deviceUI != nil {
		deviceCodeUI = c.deviceUI
	}

	err = deviceCodeUI(deviceCode)
	if err != nil {
		return nil, fmt.Errorf("error displaying device code: %w", err)
	}

	token, err := config.DeviceAccessToken(ctx, deviceCode, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("error exchanging device code for access token: %w", err)
	}

	return token, err
}

// HTTPClient returns an *http.Client that attaches t as a bearer token,
// refreshing it via the OAuth2 flow when it expires.
func (c *Client) HTTPClient(ctx context.Context, t *oauth2.Token) (*http.Client, error) {
	ctx = c.oauth2Context(ctx)

	oauth2Config, err := c.oAuth2Config(ctx)
	if err != nil {
		return nil, fmt.Errorf("error getting OAuth2 config: %w", err)
	}
	return oauth2Config.Client(ctx, t), nil
}

// TokenSource returns an oauth2.TokenSource seeded with t that transparently
// refreshes the token via the OAuth2 flow when it expires.
func (c *Client) TokenSource(t *oauth2.Token) (oauth2.TokenSource, error) {
	ctx := c.oauth2Context(context.Background())

	oauth2Config, err := c.oAuth2Config(ctx)
	if err != nil {
		return nil, fmt.Errorf("error getting OAuth2 config: %w", err)
	}
	return oauth2Config.TokenSource(ctx, t), nil
}

// setClientCredentials sets the client_id form parameter, and client_secret
// unless the client is public and has none.
func (c *Client) setClientCredentials(data url.Values) {
	data.Set("client_id", c.clientID)
	if c.clientSecret != "" {
		data.Set("client_secret", c.clientSecret)
	}
}

// oauth2Context returns ctx carrying the client's configured *http.Client, so
// requests made by golang.org/x/oauth2 (device authorization and token
// refresh) honour WithHTTPClient and ClientConfig.TLSClient. It returns ctx
// unchanged when no custom *http.Client was configured.
func (c *Client) oauth2Context(ctx context.Context) context.Context {
	httpClient, ok := c.httpDoer.(*http.Client)
	if !ok || !c.customHTTPDoer {
		return ctx
	}
	return context.WithValue(ctx, oauth2.HTTPClient, httpClient)
}

// oAuth2Config returns an OAuth2 configuration for the OIDC client.
func (c *Client) oAuth2Config(ctx context.Context, opts ...oAuth2ConfigOpt) (*oauth2.Config, error) {
	oauth2Endpoint, err := c.endpoint.OAuth2Endpoint(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get OAuth2 endpoint: %w", err)
	}

	config := &oauth2.Config{
		ClientID:     c.clientID,
		ClientSecret: c.clientSecret,
		Endpoint:     oauth2Endpoint,
	}

	for _, opt := range opts {
		opt(config)
	}

	return config, nil
}

func (c *Client) effectiveValidatingSignatureAlgorithms() ([]jwtvalidator.SignatureAlgorithm, error) {
	if len(c.validatingSignatureAlgorithms) > 0 {
		algorithms := make([]jwtvalidator.SignatureAlgorithm, 0, len(c.validatingSignatureAlgorithms))
		seen := make(map[jwtvalidator.SignatureAlgorithm]struct{}, len(c.validatingSignatureAlgorithms))
		for i, algorithm := range c.validatingSignatureAlgorithms {
			if algorithm == "" {
				return nil, fmt.Errorf("validating signature algorithms[%d] must not be empty", i)
			}
			if _, ok := seen[algorithm]; ok {
				continue
			}
			seen[algorithm] = struct{}{}
			algorithms = append(algorithms, algorithm)
		}
		return algorithms, nil
	}

	if c.validatingSignatureAlgorithm != "" {
		return []jwtvalidator.SignatureAlgorithm{c.validatingSignatureAlgorithm}, nil
	}

	return authjwt.DefaultSignatureAlgorithms(), nil
}

// ExtractClaims type-asserts claims to *jwtvalidator.ValidatedClaims and
// splits out its registered and typed custom claims (of type T). It returns
// an error if claims isn't a *jwtvalidator.ValidatedClaims, or if its
// CustomClaims is set but isn't of type T.
func ExtractClaims[T jwtvalidator.CustomClaims](claims any) (jwtvalidator.RegisteredClaims, T, error) {
	var zeroCustomClaims T
	var zeroRegisteredClaims jwtvalidator.RegisteredClaims

	validatedClaims, ok := claims.(*jwtvalidator.ValidatedClaims)
	if !ok {
		return zeroRegisteredClaims, zeroCustomClaims,
			errors.New("error extracting claims")
	}

	if validatedClaims.CustomClaims == nil {
		return validatedClaims.RegisteredClaims, zeroCustomClaims, nil
	}

	customClaims, ok := validatedClaims.CustomClaims.(T)
	if !ok {
		return validatedClaims.RegisteredClaims, zeroCustomClaims,
			fmt.Errorf("%w: expected custom claims type %T, got %T",
				ErrInvalidClaims, zeroCustomClaims, validatedClaims.CustomClaims)
	}

	return validatedClaims.RegisteredClaims, customClaims, nil
}

type tokenJSON struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
}

func (tr *tokenJSON) toToken(now time.Time) *oauth2.Token {
	t := &oauth2.Token{
		AccessToken:  tr.AccessToken,
		TokenType:    tr.TokenType,
		RefreshToken: tr.RefreshToken,
	}
	if tr.ExpiresIn > 0 {
		t.Expiry = now.Add(time.Duration(tr.ExpiresIn) * time.Second)
	}
	if tr.IDToken != "" {
		t = t.WithExtra(map[string]any{"id_token": tr.IDToken})
	}
	return t
}
