package fairplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"syscall"

	"iosstore/core"
)

const (
	// MaxStateBytes is ipatool_authorization::MAX_STATE_BYTES.
	MaxStateBytes = 2 * 1024 * 1024

	authorizationMagic          = "IPATFPA1"
	authorizationFileName       = "authorization.fpauth"
	maxAuthorizationExportBytes = 15 + 2*(4+MaxStateBytes)
)

// AuthorizationProblem enumerates offline-authorization error conditions.
type AuthorizationProblem int

const (
	AuthorizationMissing AuthorizationProblem = iota
	AuthorizationInvalid
	AuthorizationNoMatch
	AuthorizationAmbiguous
	AuthorizationExists
	AuthorizationUnsupported
)

// AuthorizationProblemText returns the display text of each problem.
func AuthorizationProblemText(problem AuthorizationProblem) string {
	switch problem {
	case AuthorizationMissing:
		return "No saved FairPlay authorization. Export it on the Mac signed in to the App Store."
	case AuthorizationInvalid:
		return "FairPlay authorization could not be read or authenticated."
	case AuthorizationNoMatch:
		return "No saved FairPlay authorization matches an IPA license."
	case AuthorizationAmbiguous:
		return "Multiple authorization records authenticate the same IPA license with different keys."
	case AuthorizationExists:
		return "FairPlay authorization already exists. Move the existing file before exporting or importing again."
	case AuthorizationUnsupported:
		return "FairPlay authorization files require Unix private-file permissions."
	default:
		return ""
	}
}

// AuthorizationProblemKind maps a problem to its core error kind.
func AuthorizationProblemKind(problem AuthorizationProblem) core.ErrorKind {
	switch problem {
	case AuthorizationMissing:
		return core.ErrorKindAuthorizationMissing
	case AuthorizationInvalid:
		return core.ErrorKindAuthorizationInvalid
	case AuthorizationNoMatch:
		return core.ErrorKindAuthorizationNoMatch
	case AuthorizationAmbiguous:
		return core.ErrorKindAuthorizationAmbiguous
	case AuthorizationExists:
		return core.ErrorKindAuthorizationExists
	case AuthorizationUnsupported:
		return core.ErrorKindAuthorizationUnsupported
	default:
		return core.ErrorKindAuthorizationInvalid
	}
}

// AuthorizationError builds the canonical error for a problem.
func AuthorizationError(problem AuthorizationProblem) *core.Error {
	return core.NewErrorKind(AuthorizationProblemKind(problem), AuthorizationProblemText(problem))
}

// AddAuthorizationContext prepends the problem text and adds its error kind.
func AddAuthorizationContext(err error, problem AuthorizationProblem) error {
	e := core.ToError(err)
	e.Context(AuthorizationProblemText(problem))
	e.With(AuthorizationProblemKind(problem))
	return e
}

// AuthorizationSavedPathFor returns <state_dir>/fairplay/authorization.fpauth.
func AuthorizationSavedPathFor(stateDir string) string {
	return core.PathJoin(core.PathJoin(stateDir, "fairplay"), authorizationFileName)
}

// AuthorizationSavedPath is an alias of AuthorizationSavedPathFor.
func AuthorizationSavedPath(stateDir string) string { return AuthorizationSavedPathFor(stateDir) }

// Authorization holds decoded current-format SIDB databases bound to hardware.
type Authorization struct {
	hardware  [6]byte
	databases []DecodedSidb
}

// Wipe clears secret material held by the authorization.
func (a *Authorization) Wipe() {
	if a == nil {
		return
	}
	core.SecureZero(a.hardware[:])
	for i := range a.databases {
		if a.databases[i].Body != nil {
			a.databases[i].Body.Wipe()
		}
	}
	a.databases = nil
}

func pathFileNameChecked(path string) (string, error) {
	name, ok := PathFileName(path)
	if !ok {
		return "", core.NewError("Authorization path needs a filename.")
	}
	return name, nil
}

func parentOf(path string) (string, error) {
	if _, err := pathFileNameChecked(path); err != nil {
		return "", err
	}
	return PathParentOrDot(path), nil
}

func coreErrno(err error) int {
	var e *core.Error
	if errors.As(err, &e) && e.OSError() != 0 {
		return e.OSError()
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return int(errno)
	}
	return 0
}

func mapRustIO(err error) error {
	if err == nil {
		return nil
	}
	if code := coreErrno(err); code != 0 {
		return ThrowRustIOError(syscall.Errno(code))
	}
	return RustIOError(err)
}

func writeAuthorizationExport(ctx context.Context, inputPath string, data []byte, replace bool) error {
	path, err := PathAbsolute(inputPath)
	if err != nil {
		return RustIOError(err)
	}
	directory, err := parentOf(path)
	if err != nil {
		return err
	}
	if err := checkDirectory(directory); err != nil {
		return err
	}
	temporary, err := core.CreateTempFileIn(directory, ".tmp")
	if err != nil {
		return mapRustIO(err)
	}
	defer temporary.Close()
	if err := temporary.File().Chmod(0o600); err != nil {
		return mapRustIO(err)
	}
	written := 0
	for written < len(data) {
		n, err := temporary.File().Write(data[written:])
		if err != nil {
			return mapRustIO(err)
		}
		if n == 0 {
			return core.NewErrorKind(core.ErrorKindIo, "failed to write whole buffer")
		}
		written += n
	}
	if err := temporary.File().Sync(); err != nil {
		return mapRustIO(err)
	}
	err = core.Publish(ctx, func(context.Context) error {
		var persistErr error
		if replace {
			persistErr = temporary.Persist(path)
		} else {
			persistErr = temporary.PersistNoClobber(path)
		}
		if persistErr == nil {
			return nil
		}
		if !replace && coreErrno(persistErr) == int(syscall.EEXIST) {
			return AuthorizationError(AuthorizationExists)
		}
		return mapRustIO(persistErr)
	})
	if err != nil {
		return core.WithContext("Publish a new private FairPlay authorization file", err)
	}
	return nil
}

// ReadAuthorizationFile reads a private authorization file with Missing/Invalid semantics.
func ReadAuthorizationFile(ctx context.Context, inputPath string) (*core.SecretBytes, error) {
	path, err := PathAbsolute(inputPath)
	if err != nil {
		return nil, RustIOError(err)
	}
	if _, err := os.Lstat(path); err != nil && (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT)) {
		return nil, AuthorizationError(AuthorizationMissing)
	}
	read := func() (*core.SecretBytes, error) {
		directory, err := parentOf(path)
		if err != nil {
			return nil, err
		}
		if err := checkDirectory(directory); err != nil {
			return nil, err
		}
		file, err := OpenPrivateFile(path, nil, maxAuthorizationExportBytes)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		size, err := statPrivateAuthFile(file)
		if err != nil {
			return nil, err
		}
		secret := core.NewSecretBytesSize(int(size))
		filled := 0
		for filled < int(size) {
			if err := core.CheckOp(ctx); err != nil {
				secret.Wipe()
				return nil, err
			}
			count, err := file.Read(secret.Bytes()[filled:int(size)])
			if err != nil && !errors.Is(err, io.EOF) {
				secret.Wipe()
				return nil, RustIOError(err)
			}
			if count == 0 {
				secret.Wipe()
				return nil, core.NewError("failed to fill whole buffer")
			}
			filled += count
		}
		var extra [1]byte
		if err := core.CheckOp(ctx); err != nil {
			secret.Wipe()
			return nil, err
		}
		count, err := file.Read(extra[:])
		if count != 0 {
			secret.Wipe()
			return nil, core.NewError("Authorization file length changed while reading.")
		}
		if err != nil && !errors.Is(err, io.EOF) {
			secret.Wipe()
			return nil, RustIOError(err)
		}
		return secret, nil
	}
	result, err := read()
	if err != nil {
		return nil, AddAuthorizationContext(err, AuthorizationInvalid)
	}
	return result, nil
}

// ExportContainers writes an IPATFPA1 export of 1-2 distinct containers.
func ExportContainers(ctx context.Context, path string, hardware [6]byte, containers [][]byte) error {
	var unique [][]byte
	for _, container := range containers {
		seen := false
		for _, prev := range unique {
			if bytes.Equal(prev, container) {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, container)
		}
	}
	if len(unique) == 0 || len(unique) > 2 {
		return core.NewError("Invalid authorization database count.")
	}
	data := make([]byte, 0, 15+len(unique)*4)
	data = append(data, authorizationMagic...)
	data = append(data, hardware[:]...)
	data = append(data, byte(len(unique)))
	for _, container := range unique {
		if len(container) > MaxStateBytes {
			return core.NewError("Authorization database exceeds its size limit.")
		}
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(container)))
		data = append(data, length[:]...)
		data = append(data, container...)
	}
	if _, err := ParseAuthorization(ctx, data); err != nil {
		return AddAuthorizationContext(err, AuthorizationInvalid)
	}
	return writeAuthorizationExport(ctx, path, data, false)
}

// LoadAuthorization reads and parses a private authorization file.
func LoadAuthorization(ctx context.Context, path string) (Authorization, error) {
	data, err := ReadAuthorizationFile(ctx, path)
	if err != nil {
		return Authorization{}, err
	}
	defer data.Wipe()
	parsed, err := ParseAuthorization(ctx, data.Bytes())
	if err != nil {
		return Authorization{}, AddAuthorizationContext(err, AuthorizationInvalid)
	}
	return parsed, nil
}

// ParseAuthorization parses an authorization export and decodes every database.
func ParseAuthorization(ctx context.Context, data []byte) (Authorization, error) {
	if len(data) < len(authorizationMagic) || string(data[:len(authorizationMagic)]) != authorizationMagic {
		return Authorization{}, core.NewError("Unknown authorization format.")
	}
	data = data[len(authorizationMagic):]
	if len(data) < 6 {
		return Authorization{}, core.NewError("Missing hardware binding.")
	}
	var result Authorization
	copy(result.hardware[:], data[:6])
	data = data[6:]
	if len(data) == 0 {
		return Authorization{}, core.NewError("Missing database count.")
	}
	count := data[0]
	remainder := data[1:]
	if count < 1 || count > 2 {
		return Authorization{}, core.NewError("Invalid authorization database count.")
	}
	for index := 0; index < int(count); index++ {
		if len(remainder) < 4 {
			return Authorization{}, core.NewError("Missing database length.")
		}
		size := uint64(core.LE32(remainder))
		rest := remainder[4:]
		if size > MaxStateBytes {
			return Authorization{}, core.NewError("Authorization database exceeds its size limit.")
		}
		if uint64(len(rest)) < size {
			return Authorization{}, core.NewError("Truncated authorization database.")
		}
		decoded, err := Decode(ctx, rest[:int(size)], result.hardware[:])
		if err != nil {
			return Authorization{}, err
		}
		result.databases = append(result.databases, decoded)
		remainder = rest[int(size):]
	}
	if len(remainder) != 0 {
		return Authorization{}, core.NewError("Unexpected data after the authorization databases.")
	}
	return result, nil
}

// License recovers the license for sinf from the stored databases.
func (a *Authorization) License(ctx context.Context, sinf []byte) (RecoveredLicense, error) {
	var matched RecoveredLicense
	found := false
	for index := range a.databases {
		if err := core.CheckOp(ctx); err != nil {
			return RecoveredLicense{}, err
		}
		candidate, err := RecoverLicense(ctx, a.databases[index], a.hardware[:], sinf)
		if err != nil {
			if core.IsCancellation(err) {
				return RecoveredLicense{}, err
			}
			continue
		}
		if found {
			if matched.LogicalKey != candidate.LogicalKey {
				if candidate.Model != nil {
					candidate.Model.Wipe()
				}
				if matched.Model != nil {
					matched.Model.Wipe()
				}
				return RecoveredLicense{}, AuthorizationError(AuthorizationAmbiguous)
			}
			if candidate.Model != nil {
				candidate.Model.Wipe()
			}
		} else {
			matched = candidate
			found = true
		}
	}
	if !found {
		return RecoveredLicense{}, AuthorizationError(AuthorizationNoMatch)
	}
	return matched, nil
}

// AuthorizationSavedAvailable returns false when no saved authorization exists;
// returns an error when a saved file is present but unreadable or invalid.
func AuthorizationSavedAvailable(ctx context.Context, stateDir string) (bool, error) {
	_, err := LoadAuthorization(ctx, AuthorizationSavedPathFor(stateDir))
	if err != nil {
		if core.HasErrorKind(err, core.ErrorKindAuthorizationMissing) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// AuthorizationImportSaved validates and privately publishes an authorization file.
func AuthorizationImportSaved(ctx context.Context, stateDir, input string, replace bool) (string, error) {
	data, err := ReadAuthorizationFile(ctx, input)
	if err != nil {
		return "", err
	}
	defer data.Wipe()
	if _, err := ParseAuthorization(ctx, data.Bytes()); err != nil {
		return "", AddAuthorizationContext(err, AuthorizationInvalid)
	}
	path := AuthorizationSavedPathFor(stateDir)
	directory, err := parentOf(path)
	if err != nil {
		return "", err
	}
	if err := createDirectory(directory); err != nil {
		return "", err
	}
	bytesCopy := append([]byte(nil), data.Bytes()...)
	if err := writeAuthorizationExport(ctx, path, bytesCopy, replace); err != nil {
		return "", err
	}
	return path, nil
}
