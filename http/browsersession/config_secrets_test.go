package browsersession

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/config/configcheck"
)

func TestConfig_CookieEncryptionKeyIsMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-cookie-key"

	var cfg Config
	require.NoError(t, configcheck.Decode(map[string]any{"cookie-encryption-key": secret}, &cfg))
	require.Equal(t, secret, cfg.CookieEncryptionKey.UnmaskedString())

	data, err := json.Marshal(cfg)
	require.NoError(t, err)
	assert.NotContains(t, string(data), secret)

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
	}
}
