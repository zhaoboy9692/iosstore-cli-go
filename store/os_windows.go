//go:build windows

package store

import (
	"os"
	"syscall"
)

func openNoFollowReadOnly(p string) (*os.File, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, syscall.ELOOP
	}
	return os.Open(p)
}

func defaultFileMode() os.FileMode {
	return 0o644
}
