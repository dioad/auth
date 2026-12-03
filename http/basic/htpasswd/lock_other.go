//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !windows

package htpasswd

import (
	"errors"
	"os"
)

func lockCredentialFile(_ *os.File) error {
	return errors.New("cross-process credential locks are unsupported on this platform")
}

func unlockCredentialFile(_ *os.File) error {
	return nil
}
