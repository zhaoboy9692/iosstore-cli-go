// Pure-Go, zero-CGO macOS FairPlay authorization (.fpauth) exporter and verifier.
package fairplay

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"iosstore/core"
)

var currentSIDBHeader = [4]byte{0, 7, 0, 11}

// ExportProblem classifies errors encountered while reading local SIDB state.
type ExportProblem int

const (
	ExportProblemUnsupported ExportProblem = iota + 1
	ExportProblemMissingState
	ExportProblemPermissionDenied
	ExportProblemInvalidState
	ExportProblemStateChanged
	ExportProblemUnsafeStateMetadata
	ExportProblemStateTooLarge
	ExportProblemUnsupportedStateFormat
	ExportProblemStateOwner
	ExportProblemStateLinks
)

// ExportProblemError is a typed error for SIDB read/validation failures.
type ExportProblemError struct {
	Problem ExportProblem
	Detail  string
}

func (e *ExportProblemError) Error() string {
	base := e.Problem.Message()
	if e.Detail != "" {
		return base + ": " + e.Detail
	}
	return base
}

// Is allows errors.Is matching against sentinel ExportProblemError values.
func (e *ExportProblemError) Is(target error) bool {
	t, ok := target.(*ExportProblemError)
	return ok && e.Problem == t.Problem
}

// ErrExportPermissionDenied signals EACCES/EPERM reading system SC Info.sidb.
var ErrExportPermissionDenied = &ExportProblemError{Problem: ExportProblemPermissionDenied}

// Message returns the human-readable description of the export problem.
func (p ExportProblem) Message() string {
	switch p {
	case ExportProblemUnsupported:
		return "Local FairPlay authorization export requires an Apple Silicon Mac."
	case ExportProblemMissingState:
		return "This Mac has no readable App Store authorization database (SC Info.sidb). Sign in to Mac App Store and install at least one iPhone/iPad app first."
	case ExportProblemPermissionDenied:
		return "Permission denied reading /private/var/db/fpsd/SC Info/SC Info.sidb. Re-run this command with sudo."
	case ExportProblemInvalidState:
		return "This Mac's authorization database has an unsupported format or unsafe file metadata."
	case ExportProblemStateChanged:
		return "App Store authorization changed while being read. Finish any App Store activity before retrying."
	case ExportProblemUnsafeStateMetadata:
		return "The local authorization database has an unsupported file type or symlink component."
	case ExportProblemStateTooLarge:
		return "The local authorization database exceeds the 2 MiB size limit."
	case ExportProblemUnsupportedStateFormat:
		return "The local authorization database version is not supported (expected 0007000b header)."
	case ExportProblemStateOwner:
		return "A local authorization database component belongs to another Mac user."
	case ExportProblemStateLinks:
		return "The local authorization database has multiple hard links."
	default:
		return "FairPlay authorization export failed."
	}
}

// SIDBSource identifies where an SC Info.sidb container was read from.
type SIDBSource string

const (
	SIDBSourceSystem SIDBSource = "/private/var/db/fpsd/SC Info/SC Info.sidb"
	SIDBSourceShared SIDBSource = "/Users/Shared/SC Info/SC Info.sidb"
)

var localSIDBSources = []struct {
	source     SIDBSource
	components []string
}{
	{SIDBSourceSystem, []string{"private", "var", "db", "fpsd", "SC Info", "SC Info.sidb"}},
	{SIDBSourceShared, []string{"Users", "Shared", "SC Info", "SC Info.sidb"}},
}

// SIDBStateFile holds a single validated SIDB container in memory.
type SIDBStateFile struct {
	Source SIDBSource
	Bytes  []byte
}

// Wipe zeros the container bytes in place.
func (f *SIDBStateFile) Wipe() {
	if f != nil && len(f.Bytes) > 0 {
		core.SecureZero(f.Bytes)
		f.Bytes = nil
	}
}

// SIDBSnapshot holds 1 or 2 validated SIDB containers ready for export.
type SIDBSnapshot struct {
	Files []SIDBStateFile
}

// Wipe zeros all container bytes in the snapshot.
func (s *SIDBSnapshot) Wipe() {
	if s == nil {
		return
	}
	for i := range s.Files {
		s.Files[i].Wipe()
	}
	s.Files = nil
}

// NewCheckedSIDBSnapshot validates file count, uniqueness, size limit, and 0007000b header.
func NewCheckedSIDBSnapshot(files []SIDBStateFile) (*SIDBSnapshot, error) {
	if len(files) == 0 {
		return nil, &ExportProblemError{Problem: ExportProblemMissingState}
	}
	if len(files) > 2 {
		return nil, &ExportProblemError{Problem: ExportProblemInvalidState}
	}
	seen := make(map[SIDBSource]struct{}, len(files))
	for _, f := range files {
		if _, dup := seen[f.Source]; dup {
			return nil, &ExportProblemError{Problem: ExportProblemInvalidState}
		}
		if len(f.Bytes) > MaxStateBytes {
			return nil, &ExportProblemError{Problem: ExportProblemStateTooLarge}
		}
		if len(f.Bytes) < 4 || !bytes.Equal(f.Bytes[:4], currentSIDBHeader[:]) {
			return nil, &ExportProblemError{Problem: ExportProblemUnsupportedStateFormat}
		}
		seen[f.Source] = struct{}{}
	}
	return &SIDBSnapshot{Files: files}, nil
}

// ParseHardwareMAC parses a 6-byte hardware MAC from AA:BB:CC:DD:EE:FF,
// AA-BB-CC-DD-EE-FF, or 12 raw hex characters.
func ParseHardwareMAC(s string) ([6]byte, error) {
	var mac [6]byte
	cleaned := strings.TrimSpace(s)
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if len(cleaned) != 12 {
		return mac, fmt.Errorf("invalid hardware MAC %q (expected 6 bytes / 12 hex digits)", s)
	}
	raw, err := hex.DecodeString(cleaned)
	if err != nil || len(raw) != 6 {
		return mac, fmt.Errorf("invalid hardware MAC %q: %w", s, err)
	}
	copy(mac[:], raw)
	return mac, nil
}

// FormatHardwareMAC formats a 6-byte MAC as uppercase colon-separated hex.
func FormatHardwareMAC(mac [6]byte) string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

// HardwareMACForInterface reads the 6-byte built-in hardware MAC address of
// the named network interface (default "en0") in pure Go (zero CGO).
//
// On macOS, FairPlay SC Info.sidb is bound to the burned-in parent controller
// IOMACAddress in IORegistry rather than the live interface address (which may
// differ when Wi-Fi Private Address / MAC randomization is active). We query
// `/usr/sbin/ioreg -r -c IOEthernetController -a -l` first and fall back to
// net.InterfaceByName on non-macOS platforms or if IORegistry lookup fails.
func HardwareMACForInterface(ifaceName string) ([6]byte, error) {
	var mac [6]byte
	if ifaceName == "" {
		ifaceName = "en0"
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("/usr/sbin/ioreg", "-r", "-c", "IOEthernetController", "-a", "-l").Output(); err == nil {
			if parsed, perr := ParseIORegHardwareMAC(out, ifaceName); perr == nil {
				return parsed, nil
			}
		}
		if out, err := exec.Command("/usr/sbin/ioreg", "-a", "-l", "-p", "IOService").Output(); err == nil {
			if parsed, perr := ParseIORegHardwareMAC(out, ifaceName); perr == nil {
				return parsed, nil
			}
		}
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return mac, fmt.Errorf("lookup network interface %q: %w", ifaceName, err)
	}
	if len(iface.HardwareAddr) != 6 {
		return mac, fmt.Errorf("interface %q hardware address has %d bytes, want 6", ifaceName, len(iface.HardwareAddr))
	}
	copy(mac[:], iface.HardwareAddr)
	return mac, nil
}

// ParseIORegHardwareMAC parses a macOS IORegistry XML plist (`ioreg -r -c IOEthernetController -a -l`
// or `ioreg -a -l -p IOService`) to extract the 6-byte parent IOMACAddress of a
// built-in BSD interface (pure Go port of hardware.rs::ioreg_hardware_mac).
func ParseIORegHardwareMAC(plistBytes []byte, ifaceName string) ([6]byte, error) {
	var mac [6]byte
	root, err := core.ParsePlist(plistBytes)
	if err != nil {
		return mac, fmt.Errorf("parse IORegistry plist: %w", err)
	}
	var visit func(node core.Plist, parent *core.Plist) ([6]byte, bool)
	visit = func(node core.Plist, parent *core.Plist) ([6]byte, bool) {
		var zero [6]byte
		if node.Type() == core.PlistArrayType {
			if arr, ok := node.AsArray(); ok {
				for _, elem := range arr {
					if found, ok := visit(elem, parent); ok {
						return found, true
					}
				}
			}
			return zero, false
		}
		if node.Type() != core.PlistDictType {
			return zero, false
		}
		if bsd := node.Get("BSD Name"); bsd != nil {
			if name, ok := bsd.AsString(); ok && name == ifaceName {
				if builtin := node.Get("IOBuiltin"); builtin != nil {
					if isBuiltin, ok := builtin.AsBool(); ok && isBuiltin && parent != nil {
						if raw := parent.Get("IOMACAddress"); raw != nil {
							if data, ok := raw.AsData(); ok && len(data) == 6 {
								var found [6]byte
								copy(found[:], data)
								return found, true
							}
						}
					}
				}
			}
		}
		if children := node.Get("IORegistryEntryChildren"); children != nil {
			if arr, ok := children.AsArray(); ok {
				for _, child := range arr {
					if found, ok := visit(child, &node); ok {
						return found, true
					}
				}
			}
		}
		return zero, false
	}
	if found, ok := visit(root, nil); ok {
		return found, nil
	}
	return mac, fmt.Errorf("built-in interface %q has no six-byte parent IOMACAddress", ifaceName)
}

// VerifiedAuthorization summarizes a cryptographically verified .fpauth container.
type VerifiedAuthorization struct {
	Hardware      [6]byte
	DatabaseCount int
	StateHashes   []string
}

// EncodeAndVerifyAuthorization encodes 1..2 distinct SIDB containers into the
// IPATFPA1 binary wire format
// and cryptographically authenticates every container via ParseAuthorization.
func EncodeAndVerifyAuthorization(ctx context.Context, hardware [6]byte, containers [][]byte) ([]byte, error) {
	var unique [][]byte
	for _, c := range containers {
		seen := false
		for _, prev := range unique {
			if bytes.Equal(prev, c) {
				seen = true
				break
			}
		}
		if !seen {
			unique = append(unique, c)
		}
	}
	if len(unique) < 1 || len(unique) > 2 {
		return nil, core.NewError("Invalid authorization database count.")
	}
	totalLen := 15
	for _, c := range unique {
		if len(c) > MaxStateBytes {
			return nil, &ExportProblemError{Problem: ExportProblemStateTooLarge}
		}
		if len(c) < 4 || !bytes.Equal(c[:4], currentSIDBHeader[:]) {
			return nil, &ExportProblemError{Problem: ExportProblemUnsupportedStateFormat}
		}
		totalLen += 4 + len(c)
	}
	buf := make([]byte, 0, totalLen)
	buf = append(buf, authorizationMagic...)
	buf = append(buf, hardware[:]...)
	buf = append(buf, byte(len(unique)))
	for _, c := range unique {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], uint32(len(c)))
		buf = append(buf, le[:]...)
		buf = append(buf, c...)
	}
	auth, err := ParseAuthorization(ctx, buf)
	if err != nil {
		core.SecureZero(buf)
		return nil, AddAuthorizationContext(err, AuthorizationInvalid)
	}
	auth.Wipe()
	return buf, nil
}

// VerifyAuthorizationBytes parses and cryptographically authenticates an .fpauth buffer.
func VerifyAuthorizationBytes(ctx context.Context, data []byte) (*VerifiedAuthorization, error) {
	if len(data) > maxAuthorizationExportBytes {
		return nil, core.NewError("Authorization file exceeds the maximum allowed size.")
	}
	auth, err := ParseAuthorization(ctx, data)
	if err != nil {
		return nil, AddAuthorizationContext(err, AuthorizationInvalid)
	}
	defer auth.Wipe()
	hashes := make([]string, 0, len(auth.databases))
	for _, db := range auth.databases {
		hashes = append(hashes, db.StateSHA256)
	}
	return &VerifiedAuthorization{
		Hardware:      auth.hardware,
		DatabaseCount: len(auth.databases),
		StateHashes:   hashes,
	}, nil
}

// VerifyAuthorizationFile reads and cryptographically authenticates an .fpauth file.
func VerifyAuthorizationFile(ctx context.Context, path string) (*VerifiedAuthorization, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Size() < 0 || info.Size() > maxAuthorizationExportBytes {
		return nil, core.NewError("Authorization file exceeds the maximum allowed size.")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer core.SecureZero(raw)
	return VerifyAuthorizationBytes(ctx, raw)
}

// ExportOptions controls ExportAuthorization behavior.
type ExportOptions struct {
	OutputPath  string
	Force       bool
	Interface   string
	SIDBPath    string
	HardwareMAC *[6]byte
}

// ExportSummary describes a completed .fpauth export.
type ExportSummary struct {
	OutputPath    string
	Bytes         int
	DatabaseCount int
	Sources       []SIDBSource
	HardwareMAC   [6]byte
	StateHashes   []string
}

func writePrivateAtomicExport(path string, data []byte, force bool) error {
	parent := filepath.Dir(path)
	if parent == "" {
		parent = "."
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("create output directory %s: %w", parent, err)
	}
	if !force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("output file %s already exists; pass --force (-f) to overwrite", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	tmp, err := os.CreateTemp(parent, ".fpauth-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", parent, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set 0600 permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary authorization file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary authorization file: %w", err)
	}
	// If invoked via sudo, hand ownership back to the invoking console user.
	chownExportedTempFile(tmp)
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary authorization file: %w", err)
	}
	if !force {
		if err := os.Link(tmpPath, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("output file %s already exists; pass --force (-f) to overwrite", path)
			}
			return fmt.Errorf("publish %s: %w", path, err)
		}
		_ = os.Remove(tmpPath)
		cleanup = false
		return nil
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// ExportAuthorization reads SIDB database(s), binds them to the hardware MAC,
// encodes and cryptographically verifies the IPATFPA1 container, and atomically
// writes it with 0600 permissions.
func ExportAuthorization(ctx context.Context, opts ExportOptions) (*ExportSummary, error) {
	if opts.OutputPath == "" {
		opts.OutputPath = authorizationFileName
	}
	outPath, err := filepath.Abs(opts.OutputPath)
	if err != nil {
		return nil, fmt.Errorf("resolve output path: %w", err)
	}
	if base := filepath.Base(outPath); base == "" || base == "." || base == string(filepath.Separator) {
		return nil, core.NewError("Output path must include a filename (e.g. authorization.fpauth).")
	}
	if !opts.Force {
		if _, err := os.Lstat(outPath); err == nil {
			return nil, fmt.Errorf("output file %s already exists; pass --force (-f) to overwrite", outPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	var snap *SIDBSnapshot
	if opts.SIDBPath != "" {
		snap, err = ReadSIDBFile(opts.SIDBPath)
	} else {
		if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
			return nil, &ExportProblemError{Problem: ExportProblemUnsupported}
		}
		snap, err = ReadLocalSIDBSnapshot()
	}
	if err != nil {
		return nil, err
	}
	defer snap.Wipe()

	var hw [6]byte
	if opts.HardwareMAC != nil {
		hw = *opts.HardwareMAC
	} else {
		hw, err = HardwareMACForInterface(opts.Interface)
		if err != nil {
			return nil, err
		}
	}
	defer core.SecureZero(hw[:])

	containers := make([][]byte, 0, len(snap.Files))
	sources := make([]SIDBSource, 0, len(snap.Files))
	for _, f := range snap.Files {
		containers = append(containers, f.Bytes)
		sources = append(sources, f.Source)
	}
	encoded, err := EncodeAndVerifyAuthorization(ctx, hw, containers)
	if err != nil {
		return nil, err
	}
	defer core.SecureZero(encoded)

	verified, err := VerifyAuthorizationBytes(ctx, encoded)
	if err != nil {
		return nil, err
	}
	if err := writePrivateAtomicExport(outPath, encoded, opts.Force); err != nil {
		return nil, err
	}
	return &ExportSummary{
		OutputPath:    outPath,
		Bytes:         len(encoded),
		DatabaseCount: verified.DatabaseCount,
		Sources:       sources,
		HardwareMAC:   verified.Hardware,
		StateHashes:   verified.StateHashes,
	}, nil
}
