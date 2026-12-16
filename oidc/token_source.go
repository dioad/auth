package oidc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/dioad/auth/oidc/aws"
	"github.com/dioad/auth/oidc/flyio"
	"github.com/dioad/auth/oidc/githubactions"
)

// TokenSourceFactory creates a token source from config.
type TokenSourceFactory func(cfg ClientConfig) (oauth2.TokenSource, error)

// ErrNoIdentity is returned when ClientConfig has neither a recognised
// platform type, a token file, nor client credentials to build a token
// source from. It may be wrapped with what is missing, so test for it with
// errors.Is.
var (
	ErrNoIdentity = errors.New("no identity information found in config")
)

var defaultTokenSourceFactories = map[string]TokenSourceFactory{
	ProviderTypeAWS: func(cfg ClientConfig) (oauth2.TokenSource, error) {
		return aws.NewTokenSource(aws.WithAudience(cfg.Audience)), nil
	},
	ProviderTypeGitHubActions: func(cfg ClientConfig) (oauth2.TokenSource, error) {
		return githubactions.NewTokenSource(githubactions.WithAudience(cfg.Audience)), nil
	},
	ProviderTypeFlyIO: func(cfg ClientConfig) (oauth2.TokenSource, error) {
		return flyio.NewTokenSource(flyio.WithAudience(cfg.Audience)), nil
	},
}

// DefaultTokenSourceFactories returns a copy of the default token source registry.
func DefaultTokenSourceFactories() map[string]TokenSourceFactory {
	return maps.Clone(defaultTokenSourceFactories)
}

// NewTokenSourceFromConfig creates a token source from a ClientConfig.
func NewTokenSourceFromConfig(cfg ClientConfig) (oauth2.TokenSource, error) {
	// keep error for debugging
	source, err := NewTokenSourceFromConfigWithFactories(cfg, nil, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create token source from config: %w", err)
	}
	return source, nil
}

// NewTokenSourceFromConfigWithFactories creates a token source using a custom registry and dependencies.
//
//nolint:revive // ctx is trailing for backward compatibility; this is an exported function and reordering would be a breaking change
func NewTokenSourceFromConfigWithFactories(cfg ClientConfig, factories map[string]TokenSourceFactory, store TokenStore, clock Clock, ctx context.Context) (oauth2.TokenSource, error) {
	return newTokenSourceFromConfig(ctx, cfg, factories, store, clock, nil)
}

// newTokenSourceFromConfig is NewTokenSourceFromConfigWithFactories with the
// HTTP client used to reach the provider. A nil doer means the client derived
// from cfg.TLSClient, which is the default client when that is unset.
func newTokenSourceFromConfig(ctx context.Context, cfg ClientConfig, factories map[string]TokenSourceFactory, store TokenStore, clock Clock, doer HTTPDoer) (oauth2.TokenSource, error) {
	if factories == nil {
		factories = DefaultTokenSourceFactories()
	}
	path, pathErr := tokenSourcePathFor(&cfg, factories)
	if path == factoryPath {
		return factories[cfg.Type](cfg)
	}
	// The provider client is built before pathErr is returned, so that a bad
	// TLS config is reported ahead of a missing identity.
	if doer == nil {
		derived, err := providerHTTPDoer(&cfg, nil)
		if err != nil {
			return nil, err
		}
		doer = derived
	}
	switch path {
	case tokenFilePath:
		if store == nil {
			store = NewFileTokenStore(cfg.TokenFile)
		}
		source := newFileTokenSource(ctx, cfg, store, clock)
		source.doer = doer
		return source, nil
	case clientCredentialsPath:
		client, err := newClientFromConfig(&cfg, doer)
		if err != nil {
			return nil, err
		}
		if ctx == nil {
			ctx = context.Background()
		}
		return client.RefreshingClientCredentialsToken(ctx)
	case noPath, factoryPath: // factoryPath returned above
	}
	return nil, pathErr
}

// tokenSourcePath is the way a token source is built from a ClientConfig.
type tokenSourcePath int

const (
	noPath tokenSourcePath = iota
	factoryPath
	tokenFilePath
	clientCredentialsPath
)

// tokenSourcePathFor returns how newTokenSourceFromConfig builds a token
// source from cfg, or noPath and the reason it cannot. It does no I/O.
func tokenSourcePathFor(cfg *ClientConfig, factories map[string]TokenSourceFactory) (tokenSourcePath, error) {
	if _, ok := factories[cfg.Type]; ok {
		return factoryPath, nil
	}
	if cfg.TokenFile != "" {
		return tokenFilePath, nil
	}
	if err := cfg.Validate(); err != nil {
		return noPath, err
	}
	hasSecret := cfg.ClientSecret.UnmaskedString() != "" || cfg.ClientSecretFile != ""
	switch {
	case cfg.ClientID != "" && hasSecret:
		return clientCredentialsPath, nil
	case cfg.ClientID != "":
		return noPath, fmt.Errorf("%w: client-id is set without client-secret or client-secret-file", ErrNoIdentity)
	case hasSecret:
		return noPath, fmt.Errorf("%w: a client secret is set without client-id", ErrNoIdentity)
	default:
		return noPath, fmt.Errorf("%w: set token-file, client-id with client-secret or client-secret-file, or type to one of %s",
			ErrNoIdentity, strings.Join(slices.Sorted(maps.Keys(factories)), ", "))
	}
}

// CanObtainToken reports whether NewTokenSourceFromConfig has a way to get a
// token from c, so that a service can reject its config before start-up. It
// returns nil when c has a type in DefaultTokenSourceFactories, a token file,
// or a client ID with a client secret or secret file. Otherwise it returns an
// error wrapping ErrNoIdentity that says what is missing, or
// ErrClientSecretConflict.
//
// The zero ClientConfig cannot obtain a token. A caller for which an identity
// is optional should check for that first, as NewIdentityClient does.
//
// It does no I/O, so a nil result does not mean that the token file, secret
// file or TLS files can be read, or that the provider accepts the credentials.
// It does not know about factories passed to
// NewTokenSourceFromConfigWithFactories.
func (c *ClientConfig) CanObtainToken() error {
	_, err := tokenSourcePathFor(c, defaultTokenSourceFactories)
	return err
}

type fileTokenSource struct {
	store  TokenStore
	clock  Clock
	ctx    context.Context
	config ClientConfig
	// doer reaches the provider when refreshing; nil means the default client.
	doer HTTPDoer
}

func newFileTokenSource(ctx context.Context, cfg ClientConfig, store TokenStore, clock Clock) *fileTokenSource {
	if ctx == nil {
		ctx = context.Background()
	}
	if clock == nil {
		clock = realClock{}
	}
	return &fileTokenSource{
		store:  store,
		clock:  clock,
		ctx:    ctx,
		config: cfg,
	}
}

func (s *fileTokenSource) Token() (*oauth2.Token, error) {
	token, err := s.store.LoadToken(s.ctx)
	if err != nil {
		return nil, err
	}

	if token.Expiry.Before(s.clock.Now()) && token.RefreshToken != "" {
		// Attempt refresh
		client, err := newClientFromConfig(&s.config, s.doer)
		if err != nil {
			return nil, err
		}
		newToken, err := client.RefreshToken(context.Background(), token.RefreshToken)
		if err != nil {
			return nil, err
		}
		err = s.store.SaveToken(s.ctx, newToken)
		if err != nil {
			return nil, err
		}
		return newToken, nil
	}

	return token, nil
}

// NewWaitingTokenSource returns a token source that waits for a token to be
// available, polling source every interval until it succeeds. A timeout of
// zero or less means wait indefinitely, until ctx is done - useful for a
// long-lived daemon coordinating with an out-of-band process (e.g. a
// bootstrap wizard) that may take an unbounded amount of time to produce a
// token, as opposed to a bounded timeout suited to a short-lived caller.
func NewWaitingTokenSource(ctx context.Context, source oauth2.TokenSource, interval, timeout time.Duration) oauth2.TokenSource {
	return &waitingTokenSource{
		ctx:      ctx,
		source:   source,
		interval: interval,
		timeout:  timeout,
	}
}

// NewWaitingTokenSourceFromConfig creates a waiting token source from a ClientConfig.
func NewWaitingTokenSourceFromConfig(ctx context.Context, cfg ClientConfig, interval, timeout time.Duration) (oauth2.TokenSource, error) {
	source, err := NewTokenSourceFromConfigWithFactories(cfg, nil, nil, nil, ctx)
	if err != nil {
		return nil, err
	}
	return NewWaitingTokenSource(ctx, source, interval, timeout), nil
}

type waitingTokenSource struct {
	ctx      context.Context
	source   oauth2.TokenSource
	interval time.Duration
	timeout  time.Duration
}

func (s *waitingTokenSource) Token() (*oauth2.Token, error) {
	if s.source == nil {
		return nil, errors.New("no token source provided")
	}

	start := time.Now()
	for {
		token, err := s.source.Token()
		if err == nil {
			return token, nil
		}

		if s.timeout > 0 && time.Since(start) > s.timeout {
			return nil, fmt.Errorf("timeout waiting for token: %w", err)
		}

		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-time.After(s.interval):
			// retry
		}
	}
}

// NewHTTPClientFromConfig creates an HTTP client with a token source from a ClientConfig.
func NewHTTPClientFromConfig(cfg *ClientConfig) (*http.Client, error) {
	source, err := NewTokenSourceFromConfig(*cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create OIDC http client from config: %w", err)
	}
	if source == nil {
		return nil, errors.New("failed to create token source from config")
	}
	return oauth2.NewClient(context.Background(), source), nil
}
