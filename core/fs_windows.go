//go:build windows

package core

import "os"

func fillSysMetadata(_ os.FileInfo, _ *FileMetadata) {}

func openPrivateFilePlatform(p string, maxSize uint64) (*os.File, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, IOError("open "+p, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, NewError("private file must not be a symlink")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, IOError("open "+p, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, IOError("inspect "+p, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, NewError("private file is not a regular file")
	}
	if uint64(fi.Size()) > maxSize {
		_ = f.Close()
		return nil, NewError("private file exceeds its size limit")
	}
	return f, nil
}
