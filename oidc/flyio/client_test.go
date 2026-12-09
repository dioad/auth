package flyio

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveFlyAPI serves the token endpoint of Fly.io's metadata API on a Unix
// socket and returns the socket's path and the audiences it was asked for.
func serveFlyAPI(t *testing.T, token string) (string, *[]string) {
	t.Helper()
	// Unix socket paths are limited to about 100 bytes, which t.TempDir can exceed.
	dir, err := os.MkdirTemp("", "fly") //nolint:usetesting // t.TempDir paths are too long for a Unix socket
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "api")

	listener, err := net.Listen("unix", path)
	require.NoError(t, err)

	var audiences []string
	server := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/tokens/oidc" {
				http.NotFound(w, r)
				return
			}
			var payload tokenPayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			audiences = append(audiences, payload.Audience)
			_, _ = w.Write([]byte(token))
		}),
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return path, &audiences
}

func fakeToken(t *testing.T, expiry time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"sub": "machine", "exp": expiry.Unix()})
	require.NoError(t, err)
	return "header." + base64.RawURLEncoding.EncodeToString(payload) + ".signature"
}

func TestTokenSource_Token_RequestsTheAudienceOverTheSocket(t *testing.T) {
	t.Parallel()

	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	raw := fakeToken(t, expiry)
	path, audiences := serveFlyAPI(t, raw)

	ts, ok := NewTokenSource(WithAudience("https://api.example"), WithAudience("")).(*tokenSource)
	require.True(t, ok)
	ts.client = NewUnixSocketClient(path)

	token, err := ts.Token()
	require.NoError(t, err)
	assert.Equal(t, raw, token.AccessToken)
	assert.True(t, expiry.Equal(token.Expiry))
	assert.Equal(t, []string{"https://api.example"}, *audiences, "an empty WithAudience leaves the audience as set")
}

func TestTokenSource_Token_RejectsAResponseThatIsNotAToken(t *testing.T) {
	t.Parallel()

	path, _ := serveFlyAPI(t, "not a token")
	ts, ok := NewTokenSource().(*tokenSource)
	require.True(t, ok)
	ts.client = NewUnixSocketClient(path)

	_, err := ts.Token()
	assert.Error(t, err)
}

func TestNewHTTPClient_FailsFastOutsideFlyMachines(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat("/.fly/api"); err == nil {
		t.Skip("running on a Fly.io Machine")
	}

	_, err := NewHTTPClient(context.Background())
	assert.Error(t, err)
}

func TestClaims_Validate(t *testing.T) {
	t.Parallel()
	assert.NoError(t, (&Claims{}).Validate(context.Background()))
}
