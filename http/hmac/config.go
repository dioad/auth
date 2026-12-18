package hmac

import (
	"time"

	"github.com/dioad/util"
)

// CommonConfig contains shared configuration for HMAC authentication.
type CommonConfig struct {
	AllowInsecureHTTP bool `desc:"allow HMAC authentication over plain HTTP, for local development only" mapstructure:"allow-insecure-http"`
	// Inline shared key used to HMAC with value from HTTPHeader
	SharedKey util.MaskedString `desc:"shared key used to compute the HMAC" mapstructure:"shared-key"`
	// HTTP Headers to include in the HMAC calculation.
	SignedHeaders []string `desc:"HTTP headers to include in the HMAC calculation" mapstructure:"signed-headers"`
	// HTTP Header to use for the timestamp (default: X-Timestamp)
	TimestampHeader string `desc:"HTTP header carrying the request timestamp" mapstructure:"timestamp-header"`
}

// ClientConfig contains configuration for an HMAC authentication client.
type ClientConfig struct {
	CommonConfig `mapstructure:",squash"`

	// Principal ID to use for authentication
	Principal string `desc:"principal ID to authenticate as" mapstructure:"principal"`
}

// ServerConfig contains configuration for an HMAC authentication server.
type ServerConfig struct {
	CommonConfig `mapstructure:",squash"`

	// Maximum allowed time difference for the timestamp (default: 5m)
	MaxTimestampDiff time.Duration `desc:"maximum age of a request timestamp" mapstructure:"max-timestamp-diff"`
	// Maximum allowed time difference for future timestamps (default: 30s)
	// This should be smaller than MaxTimestampDiff to prevent pre-signed replay attacks.
	// A smaller value is appropriate since it only needs to account for clock skew.
	MaxFutureTimestampDiff time.Duration `desc:"maximum amount a request timestamp may be in the future, to allow for clock skew; keep it below the maximum age" mapstructure:"max-future-timestamp-diff"`
	// Maximum request size in bytes (default: 10 MB)
	MaxRequestSize int `desc:"maximum request size in bytes" mapstructure:"max-request-size"`
}
