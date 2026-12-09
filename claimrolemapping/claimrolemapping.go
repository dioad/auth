// Package claimrolemapping provides shared configuration types and constructor
// functions for building a PrincipalExtractor from claim-based role mapping
// rules. Services embed ExtractorConfig in their own config struct to share a
// consistent auth configuration surface.
package claimrolemapping

import (
	"github.com/dioad/auth"
	"github.com/rs/zerolog"
)

// Source name constants for use in ClaimRoleMappingConfig.Source.
const (
	SourceFlyio         = "flyio"
	SourceGithubActions = "githubactions"
	SourceAWS           = "aws"
	SourceOIDC          = "oidc"
	SourceJWT           = "jwt"
)

var knownSources = []string{SourceFlyio, SourceGithubActions, SourceAWS, SourceOIDC, SourceJWT}

// ClaimRoleMappingConfig maps a set of JWT claim predicates to an internal
// role, optionally restricted to a specific PrincipalSource. An empty Source
// matches any source.
//
//nolint:revive // stutters, but is used externally (e.g. dioad/connect) as claimrolemapping.ClaimRoleMappingConfig; renaming is a breaking change
type ClaimRoleMappingConfig struct {
	// Source restricts this mapping to a named PrincipalSource, for example
	// "flyio" or "aws". Empty means match any source.
	Source string `desc:"restrict the mapping to a named principal source such as flyio or aws; empty matches any source" mapstructure:"source"`
	// Claims maps claim keys to required values. A value of "*" matches any
	// non-empty string.
	Claims map[string]string `desc:"required claim values keyed by claim name; an asterisk matches any non-empty value" mapstructure:"claims"`
	// Role is the internal role granted when all claim predicates match.
	Role string `desc:"internal role granted when all claims match" mapstructure:"role"`
	// Debug enables per-request structured debug logging for this rule.
	// Do not enable in production — evaluated claim values appear in the log output.
	Debug bool `desc:"log each evaluation of this rule; claim values appear in the log, so do not enable in production" mapstructure:"debug"`
}

// ExtractorConfig is the common auth configuration for services that need
// JWT-based principal extraction with claim-to-role mapping. Embed this in a
// service config with the mapstructure ",squash" tag to preserve the flat YAML
// key structure.
type ExtractorConfig struct {
	// AllowUnauthenticated allows requests without authentication. It also
	// needs accept-unauthenticated-risk. A service's own setting overrides a
	// layered default in either direction.
	AllowUnauthenticated *bool `desc:"allow requests without authentication; also requires accept-unauthenticated-risk" mapstructure:"allow-unauthenticated"`
	// AcceptUnauthenticatedRisk is the second opt-in AllowUnauthenticated needs
	// before Check accepts it. One flag copied into a production config by
	// mistake is then not enough to open the API.
	AcceptUnauthenticatedRisk bool                     `desc:"second opt-in required for allow-unauthenticated, so one stray flag cannot open the API" mapstructure:"accept-unauthenticated-risk"`
	ClaimRoleMappings         []ClaimRoleMappingConfig `desc:"mappings from token claims to internal roles"                                            mapstructure:"claim-role-mappings"`
}

// Unauthenticated reports whether allow-unauthenticated is set.
//
// AllowUnauthenticated is a *bool, not a bool, so callers merging this config
// against a layered default, such as connect's per-service overrides, can
// tell "not set at this level" (nil) apart from an explicit false. A plain
// bool can't, which would let a true default silently override a service's
// explicit false.
func (c ExtractorConfig) Unauthenticated() bool {
	return c.AllowUnauthenticated != nil && *c.AllowUnauthenticated
}

// BuildExtractorConfig constructs a per-source DefaultExtractorConfig from
// claim-role mapping rules. It emits Info-level startup logs for each
// configured source and a Warn when any rule has Debug enabled.
func BuildExtractorConfig(mappings []ClaimRoleMappingConfig, logger zerolog.Logger) auth.DefaultExtractorConfig {
	sourceMappings := make(map[string][]ClaimRoleMappingConfig, len(knownSources))
	for _, src := range knownSources {
		filtered := filterMappings(mappings, src)
		sourceMappings[src] = filtered
		if len(filtered) == 0 {
			continue
		}
		debugEnabled := false
		for _, m := range filtered {
			if m.Debug {
				debugEnabled = true
				break
			}
		}
		logger.Info().
			Str("source", src).
			Int("rule_count", len(filtered)).
			Bool("debug_logging", debugEnabled).
			Msg("claim-role-mapping: configured")
		if debugEnabled {
			logger.Warn().
				Str("source", src).
				Msg("claim-role-mapping: debug logging enabled — claim values will be logged; do not enable in production")
		}
	}

	return auth.DefaultExtractorConfig{
		FlyioMapper:         buildMapper(sourceMappings[SourceFlyio], SourceFlyio, logger),
		GithubActionsMapper: buildMapper(sourceMappings[SourceGithubActions], SourceGithubActions, logger),
		AWSMapper:           buildMapper(sourceMappings[SourceAWS], SourceAWS, logger),
		OIDCMapper:          buildMapper(sourceMappings[SourceOIDC], SourceOIDC, logger),
		JWTMapper:           buildMapper(sourceMappings[SourceJWT], SourceJWT, logger),
	}
}

// BuildPrincipalExtractor constructs a PrincipalExtractor from config. When
// AllowUnauthenticated is true it returns an allow-all extractor suitable for
// development. Otherwise it builds a proper extractor with per-source
// claim-to-role mapping.
func BuildPrincipalExtractor(config ExtractorConfig, logger zerolog.Logger) auth.PrincipalExtractor {
	if config.AllowUnauthenticated != nil && *config.AllowUnauthenticated {
		return auth.NewAllowAllPrincipalExtractor()
	}
	return auth.NewDefaultPrincipalExtractorWithConfig(
		BuildExtractorConfig(config.ClaimRoleMappings, logger),
	)
}
