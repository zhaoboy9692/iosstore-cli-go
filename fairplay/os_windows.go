//go:build windows

package fairplay

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"iosstore/core"
)

func checkDirectory(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return RustIOError(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return core.NewError("Authorization directory must be a real directory.")
	}
	return nil
}

func createDirectory(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return RustIOError(err)
	}
	return nil
}

func statPrivateAuthFile(file *os.File) (int64, error) {
	fi, err := file.Stat()
	if err != nil {
		return 0, RustIOError(err)
	}
	if !fi.Mode().IsRegular() {
		return 0, core.NewError("Authorization file must be a regular file.")
	}
	if fi.Size() < 0 {
		return 0, core.NewError("Authorization file has an invalid size.")
	}
	return fi.Size(), nil
}

// OpenPrivateFile opens a regular file read-only without following symlinks,
// requiring its size to be <= limit (and == size when non-nil).
func OpenPrivateFile(path string, size *uint64, limit uint64) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		ioErr := RustIOError(err)
		return nil, core.WithContext(fmt.Sprintf("open private recovery input %s", path), ioErr)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, core.NewError("private recovery input has an invalid file type or size")
	}
	file, err := os.Open(path)
	if err != nil {
		ioErr := RustIOError(err)
		return nil, core.WithContext(fmt.Sprintf("open private recovery input %s", path), ioErr)
	}
	fi, err := file.Stat()
	if err != nil {
		_ = file.Close()
		ioErr := RustIOError(err)
		return nil, core.WithContext("inspect private recovery input", ioErr)
	}
	length := uint64(fi.Size())
	if !fi.Mode().IsRegular() || length > limit || (size != nil && length != *size) {
		_ = file.Close()
		return nil, core.NewError("private recovery input has an invalid file type or size")
	}
	return file, nil
}

type fileID struct {
	info os.FileInfo
}

func getFileIdentity(path string) (fileID, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileID{}, RustIOError(err)
	}
	return fileID{info: fi}, nil
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func renameErrno(from, to string) syscall.Errno {
	if err := os.Rename(from, to); err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return errno
		}
		return syscall.EIO
	}
	return 0
}

func rollbackPublishedFile(path string, id fileID, backupPath string) {
	fi, err := os.Stat(path)
	if err == nil && id.info != nil && os.SameFile(fi, id.info) {
		if backupPath != "" {
			_ = renameErrno(backupPath, path)
		} else {
			_ = os.Remove(path)
		}
	}
}
