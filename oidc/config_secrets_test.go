package oidc_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/config/configcheck"
	"github.com/dioad/util"

	"github.com/dioad/auth/oidc"
)

func TestConfig_SecretsAreMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-shared-secret"
	decode := func(t *testing.T, key string) oidc.ValidatorConfig {
		t.Helper()
		var cfg oidc.ValidatorConfig
		require.NoError(t, configcheck.Decode(map[string]any{key: secret}, &cfg))
		return cfg
	}

	tests := []struct {
		name string
		cfg  func(*testing.T) any
	}{
		{"hmac-secret", func(t *testing.T) any { t.Helper(); return decode(t, "hmac-secret") }},
		{"deprecated hmac_secret", func(t *testing.T) any { t.Helper(); return decode(t, "hmac_secret") }},
		{"provider client secret", func(*testing.T) any {
			return oidc.ProviderConfig{ClientSecret: *util.NewMaskedString(secret)}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := tt.cfg(t)
			data, err := json.Marshal(cfg)
			require.NoError(t, err)

			assert.NotContains(t, string(data), secret)
			for _, verb := range []string{"%v", "%+v", "%#v"} {
				assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
			}
		})
	}
}

func TestValidatorConfig_UnsetHMACSecretIsOmittedFromJSON(t *testing.T) {
	t.Parallel()

	data, err := json.Marshal(oidc.ValidatorConfig{})
	require.NoError(t, err)

	assert.NotContains(t, string(data), "hmac_secret")
}
