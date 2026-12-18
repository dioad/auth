package github

import (
	"testing"

	"github.com/dioad/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveAccessToken(t *testing.T) {
	t.Run("StaticToken", func(t *testing.T) {
		cfg := ClientConfig{
			AccessToken: *util.NewMaskedString("static-token"),
		}
		token, err := ResolveAccessToken(cfg)
		require.NoError(t, err)
		assert.Equal(t, "static-token", token)
	})

	t.Run("EnvironmentToken", func(t *testing.T) {
		t.Setenv("GH_TOKEN", "env-token")

		cfg := ClientConfig{
			EnableAccessTokenFromEnvironment: true,
			EnvironmentVariableName:          "GH_TOKEN",
		}
		token, err := ResolveAccessToken(cfg)
		require.NoError(t, err)
		assert.Equal(t, "env-token", token)
	})
}

func TestFromMap(t *testing.T) {
	m := map[string]any{
		"client-id":     "id123",
		"client-secret": "secret123",
	}
	cfg := FromMap(m)
	assert.Equal(t, "id123", cfg.ClientID)
	assert.Equal(t, "secret123", cfg.ClientSecret.UnmaskedString())
}
