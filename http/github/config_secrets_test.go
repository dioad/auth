package github

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/config/configcheck"
)

func TestServerConfig_ClientSecretIsMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-client-secret"

	var cfg ServerConfig
	require.NoError(t, configcheck.Decode(map[string]any{"client-secret": secret}, &cfg))
	require.Equal(t, secret, cfg.ClientSecret.UnmaskedString())

	data, err := json.Marshal(cfg) //nolint:musttag // config is mapstructure-tagged by design; this checks an untagged JSON dump still masks the secret
	require.NoError(t, err)
	assert.NotContains(t, string(data), secret)

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
	}
}

func TestClientConfig_AccessTokenIsMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-access-token"

	var cfg ClientConfig
	require.NoError(t, configcheck.Decode(map[string]any{"access-token": secret}, &cfg))
	require.Equal(t, secret, cfg.AccessToken.UnmaskedString())

	data, err := json.Marshal(cfg) //nolint:musttag // config is mapstructure-tagged by design; this checks an untagged JSON dump still masks the secret
	require.NoError(t, err)
	assert.NotContains(t, string(data), secret)

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
	}
}
