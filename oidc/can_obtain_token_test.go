package oidc_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/util"

	"github.com/dioad/auth/oidc"
)

func TestClientConfig_CanObtainToken(t *testing.T) {
	t.Parallel()

	secret := *util.NewMaskedString("s3cret")
	typed := func(providerType string) oidc.ClientConfig {
		return oidc.ClientConfig{Type: providerType}
	}

	tests := []struct {
		name    string
		cfg     oidc.ClientConfig
		wantErr error
		wantMsg string
	}{
		{name: "aws", cfg: typed(oidc.ProviderTypeAWS)},
		{name: "githubactions", cfg: typed(oidc.ProviderTypeGitHubActions)},
		{name: "flyio", cfg: typed(oidc.ProviderTypeFlyIO)},
		{name: "token file", cfg: oidc.ClientConfig{TokenFile: "/no/such/file"}},
		{name: "token file ignores a secret conflict", cfg: oidc.ClientConfig{TokenFile: "/no/such/file", ClientSecret: secret, ClientSecretFile: "/no/such/file"}},
		{name: "client secret", cfg: oidc.ClientConfig{ClientID: "id", ClientSecret: secret}},
		{name: "client secret file", cfg: oidc.ClientConfig{ClientID: "id", ClientSecretFile: "/no/such/file"}},
		{
			name: "zero config", wantErr: oidc.ErrNoIdentity,
			wantMsg: "set token-file, client-id with client-secret or client-secret-file, or type to one of aws, flyio, githubactions",
		},
		{name: "github has no token source of its own", cfg: typed(oidc.ProviderTypeGitHub), wantErr: oidc.ErrNoIdentity},
		{name: "client ID alone", cfg: oidc.ClientConfig{ClientID: "id"}, wantErr: oidc.ErrNoIdentity, wantMsg: "client-id is set without"},
		{name: "secret alone", cfg: oidc.ClientConfig{ClientSecret: secret}, wantErr: oidc.ErrNoIdentity, wantMsg: "without client-id"},
		{
			name:    "secret conflict",
			cfg:     oidc.ClientConfig{ClientID: "id", ClientSecret: secret, ClientSecretFile: "/no/such/file"},
			wantErr: oidc.ErrClientSecretConflict,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.cfg.CanObtainToken()

			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
			assert.Contains(t, err.Error(), tt.wantMsg)
			assert.NotContains(t, err.Error(), "s3cret")
		})
	}
}

func ExampleClientConfig_CanObtainToken() {
	cfg := oidc.ClientConfig{ClientID: "billing-service"}

	fmt.Println(cfg.CanObtainToken())
	// Output: no identity information found in config: client-id is set without client-secret or client-secret-file
}
