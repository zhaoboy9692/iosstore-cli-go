//go:build unix

package fairplay

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"iosstore/core"
)

func invokingUID() (uint32, bool) {
	euid := uint32(os.Geteuid())
	if euid > 500 {
		return euid, true
	}
	if s := os.Getenv("SUDO_UID"); s != "" {
		if uid, err := strconv.ParseUint(s, 10, 32); err == nil && uid > 500 {
			return uint32(uid), true
		}
	}
	return 0, false
}

func invokingGID() (uint32, bool) {
	euid := uint32(os.Geteuid())
	if euid > 500 {
		return uint32(os.Getegid()), true
	}
	if s := os.Getenv("SUDO_GID"); s != "" {
		if gid, err := strconv.ParseUint(s, 10, 32); err == nil {
			return uint32(gid), true
		}
	}
	return 0, false
}

func mapSIDBIOError(err error) error {
	if err == nil {
		return nil
	}
	if os.IsPermission(err) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return &ExportProblemError{Problem: ExportProblemPermissionDenied}
	}
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
	}
	return &ExportProblemError{Problem: ExportProblemInvalidState, Detail: err.Error()}
}

// readFixedSIDB walks components beneath root, rejecting symlinks, non-regular
// files, hard links (nlink != 1), foreign user owners, oversized files, and
// files modified mid-read.
func readFixedSIDB(root string, components []string, allowedUID *uint32) ([]byte, bool, error) {
	if len(components) == 0 {
		return nil, false, &ExportProblemError{Problem: ExportProblemInvalidState}
	}
	for _, part := range components {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\\x00") {
			return nil, false, &ExportProblemError{Problem: ExportProblemInvalidState}
		}
	}
	cur := root
	for i, part := range components {
		isDir := i+1 != len(components)
		cur = filepath.Join(cur, part)
		if isDir {
			var st syscall.Stat_t
			if err := syscall.Lstat(cur, &st); err != nil {
				if errors.Is(err, syscall.ENOENT) {
					return nil, false, nil
				}
				return nil, false, mapSIDBIOError(err)
			}
			if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				return nil, false, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
			}
			if st.Uid > 500 && allowedUID != nil && st.Uid != *allowedUID {
				return nil, false, &ExportProblemError{Problem: ExportProblemStateOwner}
			}
			continue
		}

		fd, err := syscall.Open(cur, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil, false, nil
			}
			return nil, false, mapSIDBIOError(err)
		}
		f := os.NewFile(uintptr(fd), cur)
		defer f.Close()

		var before syscall.Stat_t
		if err := syscall.Fstat(fd, &before); err != nil {
			return nil, false, mapSIDBIOError(err)
		}
		if before.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return nil, false, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
		}
		if before.Uid > 500 && allowedUID != nil && before.Uid != *allowedUID {
			return nil, false, &ExportProblemError{Problem: ExportProblemStateOwner}
		}
		if before.Nlink != 1 {
			return nil, false, &ExportProblemError{Problem: ExportProblemStateLinks}
		}
		if before.Size < 0 || before.Size > MaxStateBytes {
			return nil, false, &ExportProblemError{Problem: ExportProblemStateTooLarge}
		}

		data, err := io.ReadAll(io.LimitReader(f, MaxStateBytes+1))
		if err != nil {
			core.SecureZero(data)
			return nil, false, mapSIDBIOError(err)
		}
		var after syscall.Stat_t
		if err := syscall.Fstat(fd, &after); err != nil {
			core.SecureZero(data)
			return nil, false, mapSIDBIOError(err)
		}
		if before.Size != after.Size || int64(len(data)) != after.Size ||
			!statTimestampsEqual(&before, &after) {
			core.SecureZero(data)
			return nil, false, &ExportProblemError{Problem: ExportProblemStateChanged}
		}
		if len(data) > MaxStateBytes {
			core.SecureZero(data)
			return nil, false, &ExportProblemError{Problem: ExportProblemStateTooLarge}
		}
		return data, true, nil
	}
	return nil, false, &ExportProblemError{Problem: ExportProblemInvalidState}
}

// ReadLocalSIDBSnapshot reads the fixed macOS SC Info.sidb databases.
func ReadLocalSIDBSnapshot() (*SIDBSnapshot, error) {
	if runtime.GOOS != "darwin" {
		return nil, &ExportProblemError{Problem: ExportProblemUnsupported}
	}
	var allowed *uint32
	if uid, ok := invokingUID(); ok {
		allowed = &uid
	}
	var files []SIDBStateFile
	for _, entry := range localSIDBSources {
		data, found, err := readFixedSIDB("/", entry.components, allowed)
		if err != nil {
			for i := range files {
				files[i].Wipe()
			}
			return nil, err
		}
		if found {
			files = append(files, SIDBStateFile{Source: entry.source, Bytes: data})
		}
	}
	snap, err := NewCheckedSIDBSnapshot(files)
	if err != nil {
		for i := range files {
			files[i].Wipe()
		}
		return nil, err
	}
	return snap, nil
}

// ReadSIDBFile reads and validates a single explicit SC Info.sidb file.
func ReadSIDBFile(path string) (*SIDBSnapshot, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, mapSIDBIOError(err)
	}
	fd, err := syscall.Open(abs, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, &ExportProblemError{Problem: ExportProblemMissingState, Detail: abs}
		}
		return nil, mapSIDBIOError(err)
	}
	f := os.NewFile(uintptr(fd), abs)
	defer f.Close()

	var before syscall.Stat_t
	if err := syscall.Fstat(fd, &before); err != nil {
		return nil, mapSIDBIOError(err)
	}
	if before.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
	}
	if before.Nlink != 1 {
		return nil, &ExportProblemError{Problem: ExportProblemStateLinks}
	}
	if before.Size < 0 || before.Size > MaxStateBytes {
		return nil, &ExportProblemError{Problem: ExportProblemStateTooLarge}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxStateBytes+1))
	if err != nil {
		core.SecureZero(data)
		return nil, mapSIDBIOError(err)
	}
	var after syscall.Stat_t
	if err := syscall.Fstat(fd, &after); err != nil {
		core.SecureZero(data)
		return nil, mapSIDBIOError(err)
	}
	if before.Size != after.Size || int64(len(data)) != after.Size ||
		!statTimestampsEqual(&before, &after) {
		core.SecureZero(data)
		return nil, &ExportProblemError{Problem: ExportProblemStateChanged}
	}
	return NewCheckedSIDBSnapshot([]SIDBStateFile{{Source: SIDBSource(abs), Bytes: data}})
}

func chownExportedTempFile(tmp *os.File) {
	if os.Geteuid() == 0 {
		if uid, okU := invokingUID(); okU {
			if gid, okG := invokingGID(); okG {
				_ = syscall.Fchown(int(tmp.Fd()), int(uid), int(gid))
			}
		}
	}
}
