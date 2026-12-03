package htpasswd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func withCredentialLock(path, suffix string, operation func() error) (result error) {
	lockPath, err := prepareLockPath(path + suffix)
	if err != nil {
		return err
	}
	f, err := openCredentialLock(lockPath)
	if err != nil {
		return err
	}
	if err := lockCredentialFile(f); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to lock credentials file: %w", err)
	}
	defer func() {
		unlockErr := unlockCredentialFile(f)
		closeErr := f.Close()
		if result == nil && unlockErr != nil {
			result = fmt.Errorf("failed to unlock credentials file: %w", unlockErr)
		}
		if result == nil && closeErr != nil {
			result = fmt.Errorf("failed to close credentials lock: %w", closeErr)
		}
	}()

	return operation()
}

// prepareLockPath creates the lock file's directory and checks that an
// existing lock path is a regular file.
func prepareLockPath(lockPath string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil { // #nosec G703 -- lock path is derived from the configured credentials file
		return "", fmt.Errorf("failed to create credentials lock directory: %w", err)
	}
	info, err := os.Lstat(lockPath) // #nosec G703 -- lock path is derived from the configured credentials file
	if errors.Is(err, fs.ErrNotExist) {
		return lockPath, nil
	}
	if err != nil {
		return "", fmt.Errorf("failed to inspect credentials lock path: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("credentials lock path %q must be a regular file", lockPath)
	}
	return lockPath, nil
}

// openCredentialLock opens lockPath as an owner-only regular file and checks
// that the path still names the opened file.
func openCredentialLock(lockPath string) (*os.File, error) {
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 G703 -- lock path is derived from the configured credentials file
	if err != nil {
		return nil, fmt.Errorf("failed to open credentials lock: %w", err)
	}
	if err := verifyCredentialLock(f, lockPath); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func verifyCredentialLock(f *os.File, lockPath string) error {
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("failed to inspect credentials lock: %w", err)
	}
	pathInfo, err := os.Lstat(lockPath) // #nosec G703 -- lock path is derived from the configured credentials file
	if err != nil {
		return fmt.Errorf("failed to verify credentials lock path: %w", err)
	}
	if !pathInfo.Mode().IsRegular() || !os.SameFile(info, pathInfo) {
		return fmt.Errorf("credentials lock path %q changed while opening", lockPath)
	}
	if info.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("failed to restrict credentials lock permissions: %w", err)
	}
	return nil
}
