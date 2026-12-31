package hmac

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/config/configcheck"
)

func TestCommonConfig_SharedKeyIsMasked(t *testing.T) {
	t.Parallel()

	const secret = "plaintext-shared-key"

	var cfg ServerConfig
	require.NoError(t, configcheck.Decode(map[string]any{"shared-key": secret}, &cfg))
	require.Equal(t, secret, cfg.SharedKey.UnmaskedString())

	data, err := json.Marshal(cfg) //nolint:musttag // config is mapstructure-tagged by design; this checks an untagged JSON dump still masks the secret
	require.NoError(t, err)
	assert.NotContains(t, string(data), secret)

	for _, verb := range []string{"%v", "%+v", "%#v"} {
		assert.NotContains(t, fmt.Sprintf(verb, cfg), secret, verb)
	}
}
