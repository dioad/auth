//go:build windows

package htpasswd

import (
	"os"

	"golang.org/x/sys/windows"
)

func lockCredentialFile(f *os.File) error {
	return windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		1,
		0,
		new(windows.Overlapped),
	)
}

func unlockCredentialFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
}
