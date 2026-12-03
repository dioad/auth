//go:build !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd

package htpasswd

func syncDirectory(string) error {
	return nil
}
