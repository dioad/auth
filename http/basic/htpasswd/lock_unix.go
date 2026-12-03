//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package htpasswd

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockCredentialFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX) // #nosec G115 -- file descriptor fits in an int
}

func unlockCredentialFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_UN) // #nosec G115 -- file descriptor fits in an int
}
