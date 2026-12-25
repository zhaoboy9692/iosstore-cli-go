//go:build windows

package fairplay

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"iosstore/core"
)

func mapSIDBIOError(err error) error {
	if err == nil {
		return nil
	}
	if os.IsPermission(err) {
		return &ExportProblemError{Problem: ExportProblemPermissionDenied}
	}
	return &ExportProblemError{Problem: ExportProblemInvalidState, Detail: err.Error()}
}

// ReadLocalSIDBSnapshot is only supported on macOS.
func ReadLocalSIDBSnapshot() (*SIDBSnapshot, error) {
	return nil, &ExportProblemError{Problem: ExportProblemUnsupported}
}

// ReadSIDBFile reads and validates a single explicit SC Info.sidb file.
func ReadSIDBFile(path string) (*SIDBSnapshot, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, mapSIDBIOError(err)
	}
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &ExportProblemError{Problem: ExportProblemMissingState, Detail: abs}
		}
		return nil, mapSIDBIOError(err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
	}
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &ExportProblemError{Problem: ExportProblemMissingState, Detail: abs}
		}
		return nil, mapSIDBIOError(err)
	}
	defer f.Close()

	before, err := f.Stat()
	if err != nil {
		return nil, mapSIDBIOError(err)
	}
	if !before.Mode().IsRegular() {
		return nil, &ExportProblemError{Problem: ExportProblemUnsafeStateMetadata}
	}
	if before.Size() < 0 || before.Size() > MaxStateBytes {
		return nil, &ExportProblemError{Problem: ExportProblemStateTooLarge}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxStateBytes+1))
	if err != nil {
		core.SecureZero(data)
		return nil, mapSIDBIOError(err)
	}
	after, err := f.Stat()
	if err != nil {
		core.SecureZero(data)
		return nil, mapSIDBIOError(err)
	}
	if before.Size() != after.Size() || int64(len(data)) != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		core.SecureZero(data)
		return nil, &ExportProblemError{Problem: ExportProblemStateChanged}
	}
	return NewCheckedSIDBSnapshot([]SIDBStateFile{{Source: SIDBSource(abs), Bytes: data}})
}

func chownExportedTempFile(_ *os.File) {}
