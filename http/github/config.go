package github

import (
	"github.com/go-viper/mapstructure/v2"

	"github.com/dioad/net/authz"
	"github.com/dioad/util"
)

// CommonConfig contains shared configuration for GitHub authentication.
type CommonConfig struct {
	AllowInsecureHTTP bool              `desc:"allow GitHub authentication over plain HTTP, for local development only" mapstructure:"allow-insecure-http"`
	ClientID          string            `desc:"GitHub OAuth application client identifier"                              mapstructure:"client-id"`
	ClientSecret      util.MaskedString `desc:"GitHub OAuth application client secret"                                  mapstructure:"client-secret"`

	// ConfigFile containing ClientID and ClientSecret
	ConfigFile string `desc:"file containing the client id and client secret" mapstructure:"config-file"`
}

// ClientConfig contains configuration for a GitHub authentication client.
type ClientConfig struct {
	CommonConfig `mapstructure:",squash"`

	AccessToken                      util.MaskedString `desc:"GitHub access token"                                       mapstructure:"access-token"`
	AccessTokenFile                  string            `desc:"file containing a GitHub access token"                     mapstructure:"access-token-file"`
	EnableAccessTokenFromEnvironment bool              `desc:"read the access token from an environment variable"        mapstructure:"enable-access-token-from-environment"`
	EnvironmentVariableName          string            `desc:"name of the environment variable holding the access token" mapstructure:"environment-variable-name"`
}

// ServerConfig contains configuration for a GitHub authentication server.
type ServerConfig struct {
	CommonConfig `mapstructure:",squash"`

	PrincipalACLConfig authz.PrincipalACLConfig `mapstructure:"principals"`
}

// FromMap creates a ServerConfig from a map. Decoding errors are ignored and
// leave the affected field at its zero value.
func FromMap(m map[string]any) ServerConfig {
	var c ServerConfig
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: util.MaskedStringDecodeHook,
		Result:     &c,
	})
	if err != nil {
		return c
	}
	_ = decoder.Decode(m)
	return c
}
