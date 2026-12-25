//go:build unix

package fairplay

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"iosstore/core"
)

func checkOwner(uid uint32) error {
	if uid != uint32(os.Geteuid()) {
		return core.NewError("Authorization storage must be owned by the current user.")
	}
	return nil
}

func checkDirectory(path string) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return RustIOError(err)
	}
	if err := checkOwner(st.Uid); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return core.NewError("Authorization directory must be a real directory.")
	}
	if st.Mode&0o077 != 0 {
		return core.NewError("Authorization directory must be mode 0700 or stricter.")
	}
	return nil
}

func createDirectory(path string) error {
	if err := syscall.Mkdir(path, 0o700); err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return nil
		}
		return RustIOError(err)
	}
	return nil
}

func statPrivateAuthFile(file *os.File) (int64, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &st); err != nil {
		return 0, RustIOError(err)
	}
	if err := checkOwner(st.Uid); err != nil {
		return 0, err
	}
	if st.Nlink != 1 {
		return 0, core.NewError("Authorization file must have exactly one hard link.")
	}
	if st.Size < 0 {
		return 0, core.NewError("Authorization file has an invalid size.")
	}
	return st.Size, nil
}

// OpenPrivateFile opens a regular owner-only file read-only without following
// symlinks, requiring its size to be <= limit (and == size when non-nil).
func OpenPrivateFile(path string, size *uint64, limit uint64) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		ioErr := RustIOError(err)
		return nil, core.WithContext(fmt.Sprintf("open private recovery input %s", path), ioErr)
	}
	file := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = file.Close()
		ioErr := RustIOError(err)
		return nil, core.WithContext("inspect private recovery input", ioErr)
	}
	length := uint64(st.Size)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || length > limit || (size != nil && length != *size) {
		_ = file.Close()
		return nil, core.NewError("private recovery input has an invalid file type or size")
	}
	if st.Mode&0o077 != 0 {
		_ = file.Close()
		return nil, core.NewError("private recovery input must be mode 0600 or stricter")
	}
	return file, nil
}

type fileID struct {
	dev uint64
	ino uint64
}

func getFileIdentity(path string) (fileID, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return fileID{}, RustIOError(err)
	}
	return fileID{dev: uint64(st.Dev), ino: st.Ino}, nil
}

func pathExists(path string) bool {
	var st syscall.Stat_t
	return syscall.Stat(path, &st) == nil
}

func renameErrno(from, to string) syscall.Errno {
	if err := syscall.Rename(from, to); err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return errno
		}
		return syscall.EIO
	}
	return 0
}

func rollbackPublishedFile(path string, id fileID, backupPath string) {
	var st syscall.Stat_t
	if syscall.Stat(path, &st) == nil && uint64(st.Dev) == id.dev && st.Ino == id.ino {
		if backupPath != "" {
			_ = renameErrno(backupPath, path)
		} else {
			_ = syscall.Unlink(path)
		}
	}
}
