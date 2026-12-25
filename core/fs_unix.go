//go:build unix

package core

import (
	"os"
	"syscall"
)

func fillSysMetadata(fi os.FileInfo, m *FileMetadata) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		m.UID = st.Uid
		m.Nlink = uint64(st.Nlink)
		m.Dev = uint64(st.Dev)
		m.Ino = st.Ino
	}
}

func openPrivateFilePlatform(p string, maxSize uint64) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, IOError("open "+p, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, IOError("inspect "+p, err)
	}
	meta := metadataFromFileInfo(fi)
	if !meta.IsFile() {
		_ = f.Close()
		return nil, NewError("private file is not a regular file")
	}
	if meta.Mode.Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, NewError("private file must not be accessible by group or others")
	}
	if meta.UID != uint32(os.Geteuid()) {
		_ = f.Close()
		return nil, NewError("private file must be owned by the current user")
	}
	if meta.Size > maxSize {
		_ = f.Close()
		return nil, NewError("private file exceeds its size limit")
	}
	return f, nil
}
