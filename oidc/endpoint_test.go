package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOIDCEndpoint_Discovery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			config := OpenIDConfiguration{
				Issuer:                "http://example.com",
				AuthorizationEndpoint: "http://example.com/auth",
				TokenEndpoint:         "http://example.com/token",
			}
			if err := json.NewEncoder(w).Encode(config); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		}
	}))
	defer server.Close()

	endpoint, err := NewEndpoint(server.URL)
	require.NoError(t, err)

	config, err := endpoint.DiscoveredConfiguration(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "http://example.com", config.Issuer)
	assert.Equal(t, "http://example.com/auth", config.AuthorizationEndpoint)
}

func TestNewKeycloakRealmEndpoint_RealmPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		realm string
		want  string
	}{
		{name: "plain realm", realm: "dioad", want: "https://kc.example.com/base/realms/dioad"},
		{name: "slash is escaped, not a path separator", realm: "a/b", want: "https://kc.example.com/base/realms/a%2Fb"},
		{name: "space is escaped", realm: "my realm", want: "https://kc.example.com/base/realms/my%20realm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			endpoint, err := NewKeycloakRealmEndpoint("https://kc.example.com/base", tt.realm)
			require.NoError(t, err)
			assert.Equal(t, tt.want, endpoint.URL().String())
		})
	}
}

func TestNewKeycloakRealmEndpoint_RejectsRealmOutsideRealmsPath(t *testing.T) {
	t.Parallel()

	for _, realm := range []string{"", ".", ".."} {
		t.Run(realm, func(t *testing.T) {
			t.Parallel()

			_, err := NewKeycloakRealmEndpoint("https://kc.example.com/base", realm)
			require.ErrorContains(t, err, "invalid keycloak realm")
		})
	}
}
