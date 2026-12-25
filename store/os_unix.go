//go:build unix

package store

import (
	"os"
	"syscall"
)

func openNoFollowReadOnly(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func defaultFileMode() os.FileMode {
	oldMask := syscall.Umask(0)
	syscall.Umask(oldMask)
	return 0o644 &^ os.FileMode(oldMask)
}
