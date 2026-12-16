package oidc

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/jwks"
	"github.com/auth0/go-jwt-middleware/v3/validator"
	"github.com/rs/zerolog"

	"github.com/dioad/auth/jwt"
	"github.com/dioad/auth/oidc/aws"
	"github.com/dioad/auth/oidc/flyio"
	"github.com/dioad/auth/oidc/githubactions"
)

// isHMACAlgorithm checks if the given SignatureAlgorithm is a symmetric HMAC variant.
func isHMACAlgorithm(alg validator.SignatureAlgorithm) bool {
	return strings.HasPrefix(string(alg), "HS")
}

// TokenValidator is an alias for jwt.TokenValidator.
type TokenValidator = jwt.TokenValidator

// ValidatorOpt configures validator creation.
type ValidatorOpt func(*validatorOptions)

type validatorOptions struct {
	keyFunc             func(context.Context) (any, error)
	jwksProvider        *jwks.CachingProvider
	customClaimsFactory func() validator.CustomClaims
	// baseOptions are applied before the options built from the config, so
	// the config and a provider type's own claims type take precedence.
	baseOptions []validator.Option
}

// WithValidatorKeyFunc sets a custom key function for validation.
func WithValidatorKeyFunc(keyFunc func(context.Context) (any, error)) ValidatorOpt {
	return func(o *validatorOptions) {
		if keyFunc != nil {
			o.keyFunc = keyFunc
		}
	}
}

// WithValidatorCustomClaimsFactory sets a custom claims factory for the validator.
// When set, the validator will deserialize JWT payloads into the type returned by
// the factory, enabling provider-specific PrincipalSource implementations to
// extract typed claims from the context.
func WithValidatorCustomClaimsFactory(factory func() validator.CustomClaims) ValidatorOpt {
	return func(o *validatorOptions) {
		if factory != nil {
			o.customClaimsFactory = factory
		}
	}
}

// WithValidatorBaseOptions adds go-jwt-middleware validator options that
// apply unless the config or the provider type sets the same thing: they are
// applied first. For example, validator.WithCustomClaims here sets the claims
// type for a generic OIDC issuer while a "flyio" issuer keeps *flyio.Claims.
func WithValidatorBaseOptions(opts ...validator.Option) ValidatorOpt {
	return func(o *validatorOptions) {
		o.baseOptions = append(o.baseOptions, opts...)
	}
}

// WithValidatorJWKSProvider sets a custom JWKS caching provider.
func WithValidatorJWKSProvider(provider *jwks.CachingProvider) ValidatorOpt {
	return func(o *validatorOptions) {
		if provider != nil {
			o.jwksProvider = provider
		}
	}
}

// NewValidatorFromConfig creates a TokenValidator from a ValidatorConfig.
func NewValidatorFromConfig(cfg *ValidatorConfig) (jwt.TokenValidator, error) {
	return NewValidatorFromConfigWithOptions(cfg)
}

// NewValidatorFromConfigWithOptions creates a TokenValidator from a ValidatorConfig using custom options.
func NewValidatorFromConfigWithOptions(cfg *ValidatorConfig, opts ...ValidatorOpt) (jwt.TokenValidator, error) {
	jwt.WarnDeprecatedKeys(cmp.Or(cfg.Issuer, cfg.URL), cfg.DeprecatedKeys())
	cfg = new(cfg.withDeprecatedKeys())

	// Use a local issuer variable to avoid mutating the caller's config
	issuer := cfg.Issuer
	if issuer == "" && cfg.URL != "" {
		// For now, use the URL as issuer if not provided
		issuer = cfg.URL
	}

	algorithms, err := jwt.ResolveSignatureAlgorithms(
		cfg.SignatureAlgorithm,
		cfg.SignatureAlgorithms,
		jwt.DefaultSignatureAlgorithms(),
	)
	if err != nil {
		return nil, fmt.Errorf("resolving signature algorithms: %w", err)
	}

	options := &validatorOptions{}
	for _, opt := range opts {
		opt(options)
	}

	issuer, algorithms, hmacFlexibleIssuer, err := applyHMACOverrides(cfg, issuer, algorithms, options)
	if err != nil {
		return nil, err
	}
	if issuer == "" {
		return nil, errors.New("issuer or URL must be provided")
	}

	if options.keyFunc == nil {
		keyFunc, provider, err := jwt.ResolveKeyFunc(issuer, time.Duration(cfg.CacheTTL)*time.Second, options.jwksProvider)
		if err != nil {
			return nil, err
		}
		options.keyFunc = keyFunc
		options.jwksProvider = provider
	}

	// Resolve the custom claims factory: explicit option takes precedence,
	// then auto-detect from the config Type field.
	if options.customClaimsFactory == nil {
		options.customClaimsFactory = customClaimsFactoryForType(cfg.Type)
	}

	validatorOpts, err := buildValidatorOptions(cfg, issuer, algorithms, hmacFlexibleIssuer, options)
	if err != nil {
		return nil, err
	}

	v, err := validator.New(validatorOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create validator: %w", err)
	}

	tv := jwt.NewAuth0Validator(v, issuer)
	if cfg.HMACSecret.UnmaskedString() != "" {
		// HMAC smoke-test tokens are validated with the generic claims map, not
		// a provider-specific typed CustomClaims factory, so attempt to
		// populate CustomClaims by re-parsing the token payload.
		tv = &enrichingValidator{TokenValidator: tv}
	}
	tv = &jwtIntrospectionDefaults{TokenValidator: tv}

	return jwt.WrapValidator(tv, cfg.ClaimPredicate, cfg.Debug), nil
}

// applyHMACOverrides adjusts algorithms/keyFunc/issuer for HMAC shared-secret
// smoke-test mode: algorithms are restricted to HS*, the key function returns
// the static secret directly (skipping JWKS discovery), and — when no issuer
// was configured — issuer validation becomes flexible (any issuer claim is
// accepted) since smoke tokens may carry an arbitrary iss value. Mutates
// options.keyFunc in place when HMAC mode applies and no custom keyFunc was
// already provided. Returns issuer/algorithms unchanged when cfg.HMACSecret
// is empty.
func applyHMACOverrides(cfg *ValidatorConfig, issuer string, algorithms []validator.SignatureAlgorithm, options *validatorOptions) (string, []validator.SignatureAlgorithm, bool, error) {
	if cfg.HMACSecret.UnmaskedString() == "" {
		return issuer, algorithms, false, nil
	}
	if !cfg.AllowInsecureHMAC {
		return "", nil, false, errors.New("HMACSecret requires AllowInsecureHMAC: true — HMAC shared secrets are not suitable for production")
	}

	if options.keyFunc == nil {
		secret := []byte(cfg.HMACSecret.UnmaskedString())
		options.keyFunc = func(_ context.Context) (any, error) { return secret, nil }
	}

	// HMAC requires a symmetric signing algorithm (HS256/HS384/HS512).
	// Override any non-HS algorithm to prevent runtime failures.
	hmacAlgorithms := make([]validator.SignatureAlgorithm, 0, len(algorithms))
	for _, algorithm := range algorithms {
		if isHMACAlgorithm(algorithm) {
			hmacAlgorithms = append(hmacAlgorithms, algorithm)
		}
	}
	if len(hmacAlgorithms) == 0 {
		hmacAlgorithms = []validator.SignatureAlgorithm{validator.HS256}
	}

	// For HMAC smoke tests without an explicit issuer, accept any issuer
	// claim. If an issuer was explicitly configured, enforce it.
	flexibleIssuer := false
	if issuer == "" {
		issuer = "local-smoke"
		flexibleIssuer = true
	}

	return issuer, hmacAlgorithms, flexibleIssuer, nil
}

// buildValidatorOptions assembles the auth0 validator.Option list for cfg,
// given the already-resolved issuer/algorithms/HMAC-flexible-issuer state and
// key/custom-claims options.
func buildValidatorOptions(cfg *ValidatorConfig, issuer string, algorithms []validator.SignatureAlgorithm, hmacFlexibleIssuer bool, options *validatorOptions) ([]validator.Option, error) {
	validatorOpts := append([]validator.Option{}, options.baseOptions...)
	validatorOpts = append(validatorOpts,
		validator.WithKeyFunc(options.keyFunc),
		validator.WithAllowedClockSkew(jwt.ResolveAllowedClockSkew(cfg.AllowedClockSkew)),
	)
	if len(algorithms) == 1 {
		validatorOpts = append(validatorOpts, validator.WithAlgorithm(algorithms[0]))
	} else {
		validatorOpts = append(validatorOpts, validator.WithAlgorithms(algorithms))
	}
	if options.customClaimsFactory != nil {
		validatorOpts = append(validatorOpts, validator.WithCustomClaims(options.customClaimsFactory))
	}

	switch {
	case len(cfg.Audiences) > 0:
		validatorOpts = append(validatorOpts, validator.WithAudiences(cfg.Audiences))
	case cfg.HMACSecret.UnmaskedString() != "":
		// HMAC smoke-test mode with no explicit audiences: accept the default smoke audience.
		// Tokens generated by gen_smoke_token.py include aud: "local-smoke" by default.
		validatorOpts = append(validatorOpts, validator.WithAudience("local-smoke"))
	default:
		// Non-HMAC mode (production) requires explicit audience configuration to prevent
		// accidental deployments without audience validation, which is a critical security check.
		return nil, errors.New("audiences must be configured in non-HMAC mode")
	}

	if cfg.HMACSecret.UnmaskedString() != "" && hmacFlexibleIssuer {
		// HMAC mode with no explicit issuer: accept any issuer claim by returning the token's issuer.
		// This enables flexible local smoke testing where tokens can have any iss value.
		validatorOpts = append(validatorOpts, validator.WithIssuersResolver(anyIssuerResolver))
	} else {
		// Normal mode or HMAC with explicit issuer: enforce the configured issuer
		validatorOpts = append(validatorOpts, validator.WithIssuer(issuer))
	}

	return validatorOpts, nil
}

// anyIssuerResolver accepts any issuer claim by echoing the token's own iss
// value back. Used for HMAC smoke-test mode with no explicit issuer
// configured; the validator library requires an iss claim to be present, so
// an absent issuer still fails validation.
func anyIssuerResolver(ctx context.Context) ([]string, error) {
	if iss, ok := validator.IssuerFromContext(ctx); ok && iss != "" {
		return []string{iss}, nil
	}
	return []string{}, nil
}

// customClaimsFactoryForType returns a custom claims factory for the given
// provider type. Returns nil for unknown types, which causes the validator
// to use the default generic claims map.
func customClaimsFactoryForType(providerType string) func() validator.CustomClaims {
	switch providerType {
	case ProviderTypeFlyIO:
		return func() validator.CustomClaims { return &flyio.Claims{} }
	case ProviderTypeAWS:
		return func() validator.CustomClaims { return &aws.Claims{} }
	case ProviderTypeGitHubActions:
		return func() validator.CustomClaims { return &githubactions.Claims{} }
	default:
		return nil
	}
}

// enrichingValidator wraps a TokenValidator built without a typed CustomClaims
// factory (the HMAC smoke-test path) and attempts to populate CustomClaims by
// re-parsing the token payload as an IntrospectionResponse after validation
// succeeds. String() and all other behavior delegate to the embedded
// TokenValidator.
type enrichingValidator struct {
	jwt.TokenValidator
}

func (v *enrichingValidator) ValidateToken(ctx context.Context, tokenString string) (any, error) {
	claims, err := v.TokenValidator.ValidateToken(ctx, tokenString)
	if err != nil {
		return claims, err
	}

	vc, ok := claims.(*validator.ValidatedClaims)
	if !ok || vc.CustomClaims != nil {
		return claims, nil
	}

	customClaimsMap, err := jwt.ClaimsMapFromToken(tokenString)
	if err != nil {
		// Enrichment is best-effort: the token already passed validation,
		// so a failure to re-parse it for custom claims should not fail
		// the request.
		return claims, nil //nolint:nilerr // see comment above
	}

	customClaims, err := introspectionFromClaimsMap(customClaimsMap)
	if err != nil {
		return claims, nil //nolint:nilerr // best-effort enrichment, see above
	}

	vc.CustomClaims = &customClaims
	return claims, nil
}

// jwtIntrospectionDefaults wraps every validator built from a config. When a
// token's custom claims are an *IntrospectionResponse, it fills in what an
// introspection response carries and a JWT doesn't: the token type, which a
// validated JWT is "Bearer" (oidcPrincipalSource.IsService treats any other
// type as a service), and the audience, which a JWT may give as a list.
type jwtIntrospectionDefaults struct {
	jwt.TokenValidator
}

func (v *jwtIntrospectionDefaults) ValidateToken(ctx context.Context, tokenString string) (any, error) {
	claims, err := v.TokenValidator.ValidateToken(ctx, tokenString)
	if err != nil {
		return claims, err
	}

	vc, ok := claims.(*validator.ValidatedClaims)
	if !ok {
		return claims, nil
	}
	introspection, ok := vc.CustomClaims.(*IntrospectionResponse)
	if !ok || introspection == nil {
		return claims, nil
	}
	if introspection.TokenType == "" {
		introspection.TokenType = "Bearer"
	}
	if introspection.Audience == "" && len(vc.RegisteredClaims.Audience) > 0 {
		introspection.Audience = vc.RegisteredClaims.Audience[0]
	}
	return claims, nil
}

func introspectionFromClaimsMap(rawClaims map[string]any) (IntrospectionResponse, error) {
	var customClaims IntrospectionResponse

	payload, err := json.Marshal(rawClaims)
	if err != nil {
		return customClaims, err
	}
	if err := json.Unmarshal(payload, &customClaims); err == nil {
		return customClaims, nil
	}

	// A field of the wrong type fails the whole decode. Retry without "aud",
	// the claim most likely to vary, so the rest of the claims still decode.
	sanitized := maps.Clone(rawClaims)
	delete(sanitized, "aud")
	payload, err = json.Marshal(sanitized)
	if err != nil {
		return customClaims, err
	}
	if err := json.Unmarshal(payload, &customClaims); err != nil {
		return customClaims, err
	}
	return customClaims, nil
}

// validatorDebugger logs validation outcomes via zerolog.Ctx(ctx) rather
// than a stored logger: ValidateToken runs per-request (transitively from
// the JWT auth middleware), so logging through ctx picks up request-scoped
// fields (e.g. request_id) that middleware earlier in the chain already
// added - a construction-time logger field can't carry those.
type validatorDebugger struct {
	jwt.TokenValidator
}

func (v *validatorDebugger) ValidateToken(ctx context.Context, tokenString string) (any, error) {
	claims, err := v.TokenValidator.ValidateToken(ctx, tokenString)
	if err != nil {
		zerolog.Ctx(ctx).Error().Err(err).Msg("token validation failed")
		return claims, err
	}

	logEvent := zerolog.Ctx(ctx).Debug()
	if vc, ok := claims.(*validator.ValidatedClaims); ok {
		logEvent = logEvent.
			Str("issuer", vc.RegisteredClaims.Issuer).
			Str("subject", vc.RegisteredClaims.Subject)
	}
	logEvent.Msg("token validation succeeded")

	return claims, err
}

func (v *validatorDebugger) String() string {
	return fmt.Sprintf("ValidatorDebugger(%s)", v.TokenValidator.String())
}

// NewValidatorDebugger wraps a TokenValidator with debugging output, logged
// via the logger embedded in each call's ctx - see validatorDebugger.
func NewValidatorDebugger(v jwt.TokenValidator) jwt.TokenValidator {
	return &validatorDebugger{TokenValidator: v}
}

// NewMultiValidatorFromConfig creates a MultiValidator from multiple configs.
// opts apply to every validator as base options (see
// WithValidatorBaseOptions), so a config or provider type that sets the same
// thing overrides them.
func NewMultiValidatorFromConfig(configs []ValidatorConfig, opts ...validator.Option) (jwt.TokenValidator, error) {
	var validators []jwt.TokenValidator
	for _, cfg := range configs {
		v, err := NewValidatorFromConfigWithOptions(&cfg, WithValidatorBaseOptions(opts...))
		if err != nil {
			return nil, err
		}
		validators = append(validators, v)
	}
	return &jwt.MultiValidator{Validators: validators}, nil
}
