package oidc

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/config/configcheck"
)

func TestBrowserConfig_ClientSecretIsMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-client-secret"

	var cfg BrowserConfig
	require.NoError(t, configcheck.Decode(map[string]any{"client-secret": secret}, &cfg))
	require.Equal(t, secret, cfg.ClientSecret.UnmaskedString())

	data, err := json.Marshal(cfg)
	require.NoError(t, err)
	assert.NotContains(t, string(data), secret)

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
	}
}

func TestBrowserConfig_UnsetClientSecretIsOmittedFromJSON(t *testing.T) {
	t.Parallel()

	data, err := json.Marshal(BrowserConfig{})
	require.NoError(t, err)

	assert.NotContains(t, string(data), "client_secret")
}
