// Package auth provides server-side identity and authorization logic.
//
// # Principal Extraction
//
// The PrincipalExtractor interface provides centralized principal (user identity) extraction
// from HTTP requests. This is the single source of truth for determining "who" is making a request.
//
// Architecture:
//   - Single interface (PrincipalExtractor) for all principal extraction
//   - Multiple sources implement PrincipalSource interface
//   - Fallback chain: Fly.io → GitHub Actions → AWS → generic OIDC → JWT → GitHub
//   - Returns principal context with identifier, source metadata, and any errors
//
// Usage Example:
//
//	extractor := auth.NewDefaultPrincipalExtractor()
//	pc, err := extractor.ExtractPrincipal(req.Context())
//	if err != nil {
//	    // Handle no principal found
//	    return
//	}
//	// Use pc.ID and pc.Source for logging/auditing
//	log.Info("principal", pc.ID, "source", pc.Source)
//
// Adding New Sources:
//
// To add a new principal source (e.g., mTLS certificates):
//  1. Implement the PrincipalSource interface
//  2. Add to the sources slice in NewDefaultPrincipalExtractor
//  3. Update tests to cover the new source
//
// Testing:
//
// Use mock extractors in tests to avoid needing real authentication:
//
//	type mockExtractor struct{ principal string }
//	func (m *mockExtractor) ExtractPrincipal(ctx context.Context) (*PrincipalContext, error) {
//	    return &PrincipalContext{ID: m.principal, Source: "mock"}, nil
//	}
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/rs/zerolog/log"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/jwt"
	"github.com/dioad/auth/oidc"
	"github.com/dioad/auth/oidc/aws"
	"github.com/dioad/auth/oidc/flyio"
	"github.com/dioad/auth/oidc/githubactions"
)

// ErrNoPrincipalFound is returned when none of a PrincipalExtractor's sources
// could extract a principal from the request context.
var (
	ErrNoPrincipalFound = errors.New("no principal found")
)

// PrincipalContext contains metadata about how a principal was extracted.
// This is useful for debugging, logging, and auditing authentication decisions.
type PrincipalContext struct {
	// ID identifies the principal
	ID string

	// Source identifies which authentication method was used (e.g., "jwt", "oidc", "github")
	Source string

	// Attributes contains additional authentication data for debugging/logging
	Attributes map[string]any

	// Roles contains a list of roles associated with the principal
	Roles []string

	// IsService indicates if the principal represents a service / system
	IsService bool
}

// HasRole reports whether c is non-nil and role is among c.Roles.
func (c *PrincipalContext) HasRole(role string) bool {
	if c == nil {
		return false
	}
	return slices.Contains(c.Roles, role)
}

type contextKeyPrincipalContext struct{}

// ContextWithPrincipalContext stores a PrincipalContext in the request context.
func ContextWithPrincipalContext(ctx context.Context, principalCtx *PrincipalContext) context.Context {
	return context.WithValue(ctx, contextKeyPrincipalContext{}, principalCtx)
}

// PrincipalContextFromContext retrieves a PrincipalContext from the request context.
func PrincipalContextFromContext(ctx context.Context) *PrincipalContext {
	val := ctx.Value(contextKeyPrincipalContext{})
	if pc, ok := val.(*PrincipalContext); ok {
		return pc
	}
	return nil
}

// PrincipalExtractor extracts the authenticated principal (user identity) from the request context.
// This is the central service for all principal/identity resolution in the server.
//
// The extractor tries multiple sources in priority order and returns the first
// successful match, along with metadata about how the principal was determined.
type PrincipalExtractor interface {
	// ExtractPrincipal attempts to extract a principal from the context.
	// Returns the principal context about the extraction, or an error if no principal found.
	ExtractPrincipal(ctx context.Context) (*PrincipalContext, error)
}

// PrincipalSource represents a single method of extracting a principal from the context.
// Each source (JWT, OIDC, GitHub, etc.) implements this interface.
type PrincipalSource interface {
	// Extract attempts to extract a principal from this source.
	// Returns the principal identifier or empty string if not available.
	Extract(ctx context.Context) (string, error)

	// Name returns the identifier for this source (e.g., "jwt", "oidc", "github")
	Name() string

	// Claims returns additional authentication data for debugging/logging
	Claims(ctx context.Context) map[string]any

	// Roles return the roles asserted by this source, or nil if unavailable.  This is used for role-based privilege assignment.
	Roles(ctx context.Context) []string

	// IsService returns if the source is a service identity
	IsService(ctx context.Context) bool
}

// jwtPrincipalSource extracts principal from JWT token claims via auth/http/context package.
type jwtPrincipalSource struct {
	// RoleMapper maps generic JWT claims to internal roles.
	// When nil, provider-supplied roles from claim maps are still returned.
	RoleMapper ClaimRoleMapper
}

func (s *jwtPrincipalSource) Extract(ctx context.Context) (string, error) {
	principal, _ := authctx.AuthenticatedPrincipalFromContext(ctx)
	return principal, nil
}

func (s *jwtPrincipalSource) Name() string {
	return "jwt"
}

// copyClaimsExceptPrincipal copies src's claims into dst, leaving out
// "principal", which only the authenticated principal sets.
func copyClaimsExceptPrincipal(dst, src map[string]any) {
	for key, value := range src {
		if key == "principal" {
			continue
		}
		dst[key] = value
	}
}

func (s *jwtPrincipalSource) Claims(ctx context.Context) map[string]any {
	result := make(map[string]any)

	principal, ok := authctx.AuthenticatedPrincipalFromContext(ctx)
	if ok {
		result["principal"] = principal
	}

	if registered, ok := authctx.AuthenticatedRegisteredClaimsFromContext(ctx); ok {
		if registered.Subject != "" {
			result["sub"] = registered.Subject
		}
		if registered.Issuer != "" {
			result["iss"] = registered.Issuer
		}
		if len(registered.Audience) > 0 {
			result["aud"] = registered.Audience
		}
	}

	if custom, ok := authctx.AuthenticatedCustomClaimsFromContext(ctx); ok {
		copyClaimsExceptPrincipal(result, custom)
	}

	// Keep compatibility with middleware paths that only store ValidatedClaims.
	copyClaimsExceptPrincipal(result, genericClaimsFromValidatedContext(ctx))

	// Expose the same canonical attributes as the OIDC source so consumers
	// need not know which source classified the principal.
	copyGenericToCanonical(result, result, "preferred_username", AttrPreferredUsername)
	copyGenericToCanonical(result, result, "email", AttrEmail)
	copyGenericToCanonical(result, result, "email_verified", AttrEmailVerified)
	copyGenericToCanonical(result, result, "username", AttrUsername)
	copyGenericToCanonical(result, result, "upn", AttrUserPrincipalName)
	if v, ok := result[AttrEmailVerified].(string); ok {
		// Some providers send email_verified as the string "true" or "false".
		if verified, err := strconv.ParseBool(v); err == nil {
			result[AttrEmailVerified] = verified
		}
	}

	if len(result) == 0 {
		return nil
	}
	return result
}

func (s *jwtPrincipalSource) Roles(ctx context.Context) []string {
	claims := s.Claims(ctx)
	roles := extractRolesFromClaimsMap(claims)
	if s.RoleMapper != nil {
		roles = append(roles, s.RoleMapper.MapRoles(claims)...)
	}
	return dedupeStrings(roles)
}

func (s *jwtPrincipalSource) IsService(_ context.Context) bool { return false }

// oidcPrincipalSource extracts principal from OIDC IntrospectionResponse claims.
type oidcPrincipalSource struct {
	// RoleMapper maps generic OIDC claims to internal roles.
	// When nil, provider-supplied roles from realm_access (and top-level roles
	// in generic claim maps) are still returned.
	RoleMapper ClaimRoleMapper
}

func (s *oidcPrincipalSource) Roles(ctx context.Context) []string {
	var roles []string
	claims := jwt.CustomClaimsFromContext[*oidc.IntrospectionResponse](ctx)
	if claims != nil {
		roles = append(roles, claims.RealmAccess.Roles...)
		// Include OIDC groups (standard "groups" claim) as roles so services
		// that map group membership to privileges can use principalCtx.Roles
		// without maintaining a separate Groups field.
		roles = append(roles, claims.Groups...)
	} else {
		roles = append(roles, extractRolesFromClaimsMap(genericClaimsFromValidatedContext(ctx))...)
	}
	if s.RoleMapper != nil {
		roles = append(roles, s.RoleMapper.MapRoles(s.Claims(ctx))...)
	}
	return dedupeStrings(roles)
}

func (s *oidcPrincipalSource) Extract(ctx context.Context) (string, error) {
	claims := jwt.CustomClaimsFromContext[*oidc.IntrospectionResponse](ctx)
	if claims != nil && claims.Subject != "" {
		return claims.Subject, nil
	}
	return "", nil
}

func (s *oidcPrincipalSource) Name() string {
	return "oidc"
}

func (s *oidcPrincipalSource) Claims(ctx context.Context) map[string]any {
	result := make(map[string]any)

	// Check standard OIDC claims
	claims := jwt.CustomClaimsFromContext[*oidc.IntrospectionResponse](ctx)

	if claims != nil {
		result[AttrUserPrincipalName] = claims.UserPrincipalName
		result[AttrPreferredUsername] = claims.PreferredUsername
		result[AttrEmail] = claims.Email
		result[AttrEmailVerified] = claims.EmailVerified
		result[AttrUsername] = claims.Username
		result["active"] = claims.Active
		result[AttrOrganisations] = claims.Organisations
		// Also expose common raw OIDC/JWT claim names so mapping rules can use
		// either canonical or provider-native keys.
		result["upn"] = claims.UserPrincipalName
		result["preferred_username"] = claims.PreferredUsername
		result["email"] = claims.Email
		result["email_verified"] = claims.EmailVerified
		result["username"] = claims.Username
		result["org"] = claims.Organisations
		return result
	}

	// Fallback for validators that store custom claims as generic maps rather
	// than oidc.IntrospectionResponse.
	generic := genericClaimsFromValidatedContext(ctx)
	if generic == nil {
		return result
	}

	maps.Copy(result, generic)

	// Inject canonical attribute keys for generic claims too if they exist
	// and are not already set.
	copyGenericToCanonical(result, generic, "preferred_username", AttrPreferredUsername)
	copyGenericToCanonical(result, generic, "email", AttrEmail)
	copyGenericToCanonical(result, generic, "email_verified", AttrEmailVerified)
	copyGenericToCanonical(result, generic, "username", AttrUsername)
	copyGenericToCanonical(result, generic, "upn", AttrUserPrincipalName)

	return result
}

func copyGenericToCanonical(dst, src map[string]any, srcKey, dstKey string) {
	if _, ok := dst[dstKey]; ok {
		return
	}
	if v, ok := src[srcKey]; ok {
		dst[dstKey] = v
	}
}

func (s *oidcPrincipalSource) IsService(ctx context.Context) bool {
	claims := jwt.CustomClaimsFromContext[*oidc.IntrospectionResponse](ctx)
	if claims != nil {
		return claims.TokenType != "Bearer"
	}
	return false
}

// githubPrincipalSource extracts principal from GitHub user info.
type githubPrincipalSource struct{}

func (s *githubPrincipalSource) Extract(ctx context.Context) (string, error) {
	userInfo := authctx.GitHubUserInfoFromContext(ctx)
	if userInfo == nil {
		return "", nil
	}

	return userInfo.Login, nil
}

func (s *githubPrincipalSource) Name() string {
	return "github"
}

func (s *githubPrincipalSource) Claims(ctx context.Context) map[string]any {
	userInfo := authctx.GitHubUserInfoFromContext(ctx)
	if userInfo == nil {
		return nil
	}

	result := make(map[string]any)
	if userInfo.Login != "" {
		result["login"] = userInfo.Login
	}
	if userInfo.PrimaryEmail != "" {
		result[AttrEmail] = userInfo.PrimaryEmail
	}

	return result
}

func (s *githubPrincipalSource) Roles(_ context.Context) []string { return nil }

func (s *githubPrincipalSource) IsService(_ context.Context) bool { return false }

// defaultPrincipalExtractor implements PrincipalExtractor with a fallback chain.
type defaultPrincipalExtractor struct {
	sources []PrincipalSource
}

// ExtractPrincipal tries each source in order and returns the first successful match.
func (e *defaultPrincipalExtractor) ExtractPrincipal(ctx context.Context) (*PrincipalContext, error) {
	for _, source := range e.sources {
		principal, err := source.Extract(ctx)
		if err != nil {
			// Log the error at trace level for debugging, but continue to next source
			// This allows fallback to continue even if a source has issues
			log.Trace().
				Err(err).
				Str("source", source.Name()).
				Msg("principal source returned error, continuing to next source")
			continue
		}

		if principal != "" {
			// Found a principal, return it with context
			return &PrincipalContext{
				ID:         principal,
				Source:     source.Name(),
				Attributes: source.Claims(ctx),
				Roles:      source.Roles(ctx),
				IsService:  source.IsService(ctx),
			}, nil
		}
	}

	// No principal found from any source - generate error message dynamically
	sourceNames := make([]string, len(e.sources))
	for i, source := range e.sources {
		sourceNames[i] = source.Name()
	}
	return nil, fmt.Errorf("%w: tried sources %v", ErrNoPrincipalFound, sourceNames)
}

// DefaultExtractorConfig configures per-source ClaimRoleMappers for
// NewDefaultPrincipalExtractorWithConfig. A nil mapper disables only mapped-role
// additions; provider-native source roles are still returned by each source.
type DefaultExtractorConfig struct {
	// FlyioMapper maps Fly.io OIDC claims to internal roles.
	FlyioMapper ClaimRoleMapper
	// GithubActionsMapper maps GitHub Actions OIDC claims to internal roles.
	GithubActionsMapper ClaimRoleMapper
	// AWSMapper maps AWS OIDC claims to internal roles.
	AWSMapper ClaimRoleMapper
	// OIDCMapper maps generic OIDC claims (e.g. Dex/Keycloak user tokens) to
	// internal roles.
	OIDCMapper ClaimRoleMapper
	// JWTMapper maps generic JWT claims stored by auth middleware to internal
	// roles.
	JWTMapper ClaimRoleMapper
}

// NewDefaultPrincipalExtractor creates a PrincipalExtractor with the standard fallback chain:
// 1. Fly.io OIDC token
// 2. GitHub Actions OIDC token
// 3. AWS OIDC token
// 4. Generic OIDC token (Keycloak, etc.)
// 5. JWT token
// 6. GitHub user info (lowest priority)
//
// This matches the existing behavior of the system.
func NewDefaultPrincipalExtractor() PrincipalExtractor {
	return NewDefaultPrincipalExtractorWithConfig(DefaultExtractorConfig{})
}

// NewDefaultPrincipalExtractorWithConfig creates a PrincipalExtractor with the standard
// fallback chain and per-source ClaimRoleMappers from cfg.
func NewDefaultPrincipalExtractorWithConfig(cfg DefaultExtractorConfig) PrincipalExtractor {
	return NewPrincipalExtractor(
		&flyio.PrincipalSource{RoleMapper: cfg.FlyioMapper},
		&githubactions.PrincipalSource{RoleMapper: cfg.GithubActionsMapper},
		&aws.PrincipalSource{RoleMapper: cfg.AWSMapper},
		&oidcPrincipalSource{RoleMapper: cfg.OIDCMapper},
		&jwtPrincipalSource{RoleMapper: cfg.JWTMapper},
		&githubPrincipalSource{},
	)
}

func dedupeStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func genericClaimsFromValidatedContext(ctx context.Context) map[string]any {
	vc := jwt.ValidatedClaimsFromContext(ctx)
	if vc == nil {
		return nil
	}

	result := map[string]any{}
	if vc.RegisteredClaims.Subject != "" {
		result["sub"] = vc.RegisteredClaims.Subject
	}
	if vc.RegisteredClaims.Issuer != "" {
		result["iss"] = vc.RegisteredClaims.Issuer
	}
	if len(vc.RegisteredClaims.Audience) > 0 {
		result["aud"] = vc.RegisteredClaims.Audience
	}

	if vc.CustomClaims == nil {
		return result
	}

	// Best-effort fallback for structured custom claims.
	raw, err := json.Marshal(vc.CustomClaims)
	if err != nil {
		return result
	}
	var asMap map[string]any
	if err := json.Unmarshal(raw, &asMap); err != nil {
		return result
	}
	maps.Copy(result, asMap)
	return result
}

func extractRolesFromClaimsMap(claims map[string]any) []string {
	if len(claims) == 0 {
		return nil
	}
	var roles []string

	if realmAccess, ok := claims["realm_access"].(map[string]any); ok {
		roles = append(roles, toStringSlice(realmAccess["roles"])...)
	}
	roles = append(roles, toStringSlice(claims["roles"])...)

	return dedupeStrings(roles)
}

func toStringSlice(value any) []string {
	switch raw := value.(type) {
	case []string:
		return dedupeStrings(raw)
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return dedupeStrings(out)
	default:
		return nil
	}
}

// NewPrincipalExtractor creates a PrincipalExtractor with the provided sources, in order.
func NewPrincipalExtractor(sources ...PrincipalSource) PrincipalExtractor {
	return &defaultPrincipalExtractor{
		sources: sources,
	}
}

const (
	// AllowAllPrincipalID is the ID of every principal produced by
	// [NewAllowAllPrincipalExtractor]. It names no caller.
	AllowAllPrincipalID = "unauthenticated"

	// AllowAllPrincipalSource is the Source of every principal produced by
	// [NewAllowAllPrincipalExtractor].
	AllowAllPrincipalSource = "allow-all"
)

// IsAllowAll reports whether c is the anonymous principal produced by
// [NewAllowAllPrincipalExtractor]. Such a principal says nothing about who made
// the request, so callers must not record or trust its ID as an identity. A nil
// c is not an allow-all principal.
func (c *PrincipalContext) IsAllowAll() bool {
	if c == nil {
		return false
	}
	return c.Source == AllowAllPrincipalSource || c.ID == AllowAllPrincipalID
}

// NewAllowAllPrincipalExtractor creates a PrincipalExtractor that accepts all requests as unauthenticated.
// Useful for testing and development environments where authorization is disabled.
// Every principal it returns satisfies [PrincipalContext.IsAllowAll].
func NewAllowAllPrincipalExtractor() PrincipalExtractor {
	return NewPrincipalExtractor(&allowAllPrincipalSource{})
}

type allowAllPrincipalSource struct{}

func (s *allowAllPrincipalSource) Extract(_ context.Context) (string, error) {
	return AllowAllPrincipalID, nil
}

func (s *allowAllPrincipalSource) Name() string {
	return AllowAllPrincipalSource
}

func (s *allowAllPrincipalSource) Claims(_ context.Context) map[string]any {
	return make(map[string]any)
}

func (s *allowAllPrincipalSource) Roles(_ context.Context) []string {
	return nil
}

func (s *allowAllPrincipalSource) IsService(_ context.Context) bool {
	return true
}
