//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package htpasswd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSetPassword_FailedTemporaryWritePreservesExistingFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "htpasswd")
	require.NoError(t, SetPassword(path, "admin", "original-password"))
	original, err := os.ReadFile(path)
	require.NoError(t, err)

	require.NoError(t, os.Chmod(dir, 0o500))
	defer func() { _ = os.Chmod(dir, 0o700) }()
	probe, probeErr := os.CreateTemp(dir, "permission-probe")
	if probeErr == nil {
		_ = probe.Close()
		_ = os.Remove(probe.Name())
		t.Skip("filesystem permits writes to a mode-0500 directory")
	}

	err = SetPassword(path, "admin", "replacement-password")
	require.Error(t, err)

	require.NoError(t, os.Chmod(dir, 0o700))
	updated, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, updated)
}
