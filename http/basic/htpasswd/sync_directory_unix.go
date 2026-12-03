//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package htpasswd

import "os"

func syncDirectory(path string) error {
	dir, err := os.Open(path) // #nosec G304 G703 -- path is the directory of the configured credentials file
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
