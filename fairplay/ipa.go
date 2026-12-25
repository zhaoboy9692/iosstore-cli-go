package fairplay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"iosstore/core"
)

// IpaDecryptResult summarizes a completed IPA decryption.
type IpaDecryptResult struct {
	EncryptedImages   int
	DecryptedPages    int
	OutputSHA256      string
	PlaintextVerified bool
}

// LicenseSourceKind selects how local FairPlay licenses are resolved.
type LicenseSourceKind int

const (
	LicenseSourceModel LicenseSourceKind = iota
	LicenseSourceAuthorization
)

// LicenseSource points to a private enrollment model file/registry or a saved
// offline authorization export (.fpauth).
type LicenseSource struct {
	Kind LicenseSourceKind
	Path string
}

// StagedFile pairs a temporary staged file with its final destination path.
type StagedFile struct {
	Staged      string
	Destination string
}

// HasSavedAuthorization reports whether a valid saved authorization exists in
// stateDir. Returns false when missing, and an error when present but unreadable
// or invalid.
func HasSavedAuthorization(ctx context.Context, stateDir string) (bool, error) {
	return AuthorizationSavedAvailable(ctx, stateDir)
}

// DecryptIpaWithAuthorization decrypts every encrypted Mach-O image of input
// into a new IPA at output using an exported .fpauth file, optionally writing a
// JSON report when report is non-empty. Never modifies input.
func DecryptIpaWithAuthorization(ctx context.Context, input, output, authorization, report string, force bool) (IpaDecryptResult, error) {
	return DecryptIpaTrusted(ctx, input, output, LicenseSource{
		Kind: LicenseSourceAuthorization,
		Path: authorization,
	}, report, force, PinnedTrust())
}

// DecryptIpaWithModel decrypts every encrypted Mach-O image of input into a new
// IPA at output using a private enrollment model file or registry directory,
// optionally writing a JSON report when report is non-empty. Never modifies input.
func DecryptIpaWithModel(ctx context.Context, input, output, modelPath, report string, force bool) (IpaDecryptResult, error) {
	return DecryptIpaTrusted(ctx, input, output, LicenseSource{
		Kind: LicenseSourceModel,
		Path: modelPath,
	}, report, force, PinnedTrust())
}

// --- I/O helpers with Rust-compatible error texts ---

var errUnexpectedEOF = func() error {
	return core.NewErrorKind(core.ErrorKindIo, "failed to fill whole buffer")
}

func readExact(r io.Reader, buf []byte) error {
	filled := 0
	for filled < len(buf) {
		n, err := r.Read(buf[filled:])
		if n > 0 {
			filled += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if filled < len(buf) {
					return errUnexpectedEOF()
				}
				return nil
			}
			return RustIOError(err)
		}
		if n == 0 {
			return errUnexpectedEOF()
		}
	}
	return nil
}

func readExactAt(source core.RandomAccess, offset uint64, buf []byte) error {
	filled := 0
	for filled < len(buf) {
		n, err := source.ReadAt(offset+uint64(filled), buf[filled:])
		if n > 0 {
			filled += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if filled < len(buf) {
					return errUnexpectedEOF()
				}
				return nil
			}
			return RustIOError(err)
		}
		if n == 0 {
			return errUnexpectedEOF()
		}
	}
	return nil
}

func rustCanonicalize(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", rustOSError(err)
	}
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return "", rustOSError(err)
	}
	return abs, nil
}

func isDirectory(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func rustCreateDirAll(path string) error {
	if path == "" {
		return nil
	}
	err := os.Mkdir(path, 0o777)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ENOENT) {
		_, ok := PathFileName(path)
		parent := PathParentOrDot(path)
		if !ok || parent == path {
			return core.NewErrorKind(core.ErrorKindIo, "failed to create whole tree")
		}
		if err := rustCreateDirAll(parent); err != nil {
			return err
		}
		if err := os.Mkdir(path, 0o777); err == nil {
			return nil
		} else {
			if isDirectory(path) {
				return nil
			}
			return rustOSError(err)
		}
	}
	if isDirectory(path) {
		return nil
	}
	return rustOSError(err)
}

func joinPath(base, name string) string {
	if base == "" {
		return name
	}
	if strings.HasSuffix(base, "/") {
		return base + name
	}
	return base + "/" + name
}

// --- ZIP helpers ---

type ipaZip struct {
	raw     core.RandomAccess
	archive *core.ZipArchive
	members []int
	names   []string
	byName  map[string]int
}

func indexMembers(z *ipaZip) {
	entries := z.archive.Entries()
	position := make(map[string]int, len(entries))
	for i := range entries {
		if pos, exists := position[entries[i].Name]; exists {
			z.members[pos] = i
		} else {
			position[entries[i].Name] = len(z.members)
			z.members = append(z.members, i)
		}
	}
	z.names = make([]string, len(z.members))
	z.byName = make(map[string]int, len(z.members))
	for pos, entryIdx := range z.members {
		lossyName := Lossy([]byte(entries[entryIdx].Name))
		z.names[pos] = lossyName
		if _, exists := z.byName[lossyName]; !exists {
			z.byName[lossyName] = pos
		}
	}
}

func validateUniqueZipMembers(z *ipaZip) error {
	cursor := z.archive.CentralDirectoryStart()
	read := func(buf []byte) error {
		if err := readExactAt(z.raw, cursor, buf); err != nil {
			return err
		}
		cursor += uint64(len(buf))
		return nil
	}
	names := make(map[string]bool)
	count := 0
	var sig [4]byte
	var header [42]byte
	for {
		if err := read(sig[:]); err != nil {
			return err
		}
		if !bytes.Equal(sig[:], []byte("PK\x01\x02")) {
			break
		}
		if err := read(header[:]); err != nil {
			return err
		}
		nameLen := int(core.LE16(header[24:]))
		extraLen := int(core.LE16(header[26:]))
		commentLen := int(core.LE16(header[28:]))
		name := make([]byte, nameLen)
		if err := read(name); err != nil {
			return err
		}
		extra := make([]byte, extraLen)
		if err := read(extra); err != nil {
			return err
		}
		empty, err := EmptyDirectoryMarker(name, header, extra)
		if err != nil {
			return err
		}
		key := string(name)
		if prevEmpty, exists := names[key]; exists {
			names[key] = empty
			if !(empty && prevEmpty) {
				return core.Errorf("duplicate IPA member %s", DebugString(Lossy(name)))
			}
		} else {
			names[key] = empty
		}
		cursor += uint64(commentLen)
		count++
		if count > 250_000 {
			return core.NewError("IPA ZIP central directory exceeds its member limit")
		}
	}
	if len(names) != len(z.members) {
		return core.NewError("IPA ZIP central directory member count is inconsistent")
	}
	return nil
}

func (z *ipaZip) openMember(position int) (io.ReadCloser, error) {
	return z.archive.Open(z.members[position])
}

func (z *ipaZip) readEntry(ctx context.Context, name string) (*core.SecretBytes, error) {
	pos, ok := z.byName[name]
	if !ok {
		return nil, core.Errorf("open IPA member %s", name)
	}
	reader, err := z.openMember(pos)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	var limit uint64 = 128 * 1024 * 1024
	if HasSinfExtension(name) {
		limit = 1024 * 1024
	} else if strings.HasSuffix(name, ".plist") {
		limit = 4 * 1024 * 1024
	}
	if z.archive.Entry(z.members[pos]).Size > limit {
		return nil, core.NewError("IPA license member exceeds its size limit")
	}
	var out []byte
	var buf [64 * 1024]byte
	defer core.SecureZero(buf[:])
	remaining := limit + 1
	for remaining > 0 {
		if err := core.CheckOp(ctx); err != nil {
			core.SecureZero(out)
			return nil, core.WithContext(fmt.Sprintf("read IPA member %s", name), err)
		}
		chunk := uint64(len(buf))
		if remaining < chunk {
			chunk = remaining
		}
		n, rerr := reader.Read(buf[:chunk])
		if n > 0 {
			if err := core.CheckOp(ctx); err != nil {
				core.SecureZero(out)
				return nil, core.WithContext(fmt.Sprintf("read IPA member %s", name), err)
			}
			out = append(out, buf[:n]...)
			remaining -= uint64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			core.SecureZero(out)
			return nil, core.WithContext(fmt.Sprintf("read IPA member %s", name), rerr)
		}
		if n == 0 {
			break
		}
	}
	if uint64(len(out)) > limit {
		core.SecureZero(out)
		return nil, core.NewError("IPA license member grew beyond its size limit")
	}
	secret := core.NewSecretBytes(out)
	core.SecureZero(out)
	return secret, nil
}

func readMachOProbe(member io.Reader, declaredSize uint64) ([]byte, error) {
	if declaredSize > uint64(maxIntValue) {
		return nil, core.NewError("Mach-O member exceeds platform")
	}
	totalSize := int(declaredSize)
	initial := totalSize
	if initial > 32 {
		initial = 32
	}
	header := make([]byte, initial)
	if err := readExact(member, header); err != nil {
		return nil, err
	}
	if len(header) < 4 || !IsMachO(header) {
		return header, nil
	}
	magic := core.LE32(header)
	if magic == mhMagic32 || magic == mhMagic64 {
		headerSize := 28
		if magic == mhMagic64 {
			headerSize = 32
		}
		if len(header) < headerSize {
			return header, nil
		}
		commandBytes := int(core.LE32(header[20:]))
		required, ok := checkedAdd(headerSize, commandBytes)
		if !ok {
			return nil, core.NewError("Mach-O load-command extent overflow")
		}
		if required > 1024*1024 || required > totalSize {
			return nil, core.NewError("Mach-O load-command extent is invalid")
		}
		if required > len(header) {
			prev := len(header)
			grown := make([]byte, required)
			copy(grown, header)
			if err := readExact(member, grown[prev:]); err != nil {
				return nil, err
			}
			header = grown
		}
	} else {
		big := core.BE32(header)
		if big == fatMagic32 || big == fatMagic64 || big == fatCigam32 || big == fatCigam64 {
			var buf [64 * 1024]byte
			for {
				n, err := member.Read(buf[:])
				if n > 0 {
					header = append(header, buf[:n]...)
				}
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					return nil, err
				}
				if n == 0 {
					break
				}
			}
		}
	}
	return header, nil
}

type imageBinding struct {
	sinfMember      string
	supfMember      string
	table           Supf
	encryptedSlices int
}

type ipaInventory struct {
	images map[string]imageBinding
	sinfs  []string
	sinfSet map[string]struct{}
}

func preflightEncryptedImages(ctx context.Context, z *ipaZip, trust *Trust) (ipaInventory, error) {
	count := len(z.members)
	if count > 250_000 {
		return ipaInventory{}, core.NewError("IPA exceeds the supported member count")
	}
	names := make(MemberNames, count)
	for pos := 0; pos < count; pos++ {
		name := z.names[pos]
		if _, exists := names[name]; exists {
			return ipaInventory{}, core.Errorf("duplicate IPA member %s", DebugString(name))
		}
		names[name] = struct{}{}
	}
	read := func(name string) (*core.SecretBytes, error) {
		return z.readEntry(ctx, name)
	}
	mappings, err := LicenseAssociations(names, read)
	if err != nil {
		return ipaInventory{}, err
	}
	inv := ipaInventory{
		images:  make(map[string]imageBinding),
		sinfSet: make(map[string]struct{}),
	}
	tableBytes := 0
	for pos := 0; pos < count; pos++ {
		name := z.names[pos]
		if strings.HasSuffix(name, "/") {
			continue
		}
		member, err := z.openMember(pos)
		if err != nil {
			return ipaInventory{}, core.WithContext("inspect IPA ZIP member", err)
		}
		declared := z.archive.Entry(z.members[pos]).Size
		if declared > uint64(maxIntValue) {
			_ = member.Close()
			return ipaInventory{}, core.NewError("Mach-O member exceeds platform")
		}
		totalSize := int(declared)
		probe, err := readMachOProbe(member, declared)
		_ = member.Close()
		if err != nil {
			return ipaInventory{}, core.WithContext(fmt.Sprintf("inspect %s", name), err)
		}
		if !IsMachO(probe) {
			continue
		}
		slices, err := ParseMachOSlicesProbe(probe, totalSize)
		if err != nil {
			return ipaInventory{}, core.WithContext(fmt.Sprintf("inspect %s", name), err)
		}
		var encrypted []*MachOSlice
		for i := range slices {
			if slices[i].Layout.CryptID != 0 {
				encrypted = append(encrypted, &slices[i])
			}
		}
		if len(encrypted) == 0 {
			continue
		}
		supfName, supf, err := SelectKeyTable(name, names, slices, read, trust)
		if err != nil {
			return ipaInventory{}, core.WithContext(fmt.Sprintf("key table for %s", name), err)
		}
		if supf.UniversalSignatureSha1 != nil {
			if err := supf.ValidateSignatureBindings(probe, slices); err != nil {
				return ipaInventory{}, err
			}
		}
		for _, arch := range supf.Architectures {
			next, ok := checkedAdd(tableBytes, len(arch.Records)*32)
			if !ok {
				return ipaInventory{}, core.NewError("IPA key-table size overflow")
			}
			tableBytes = next
		}
		if tableBytes > 256*1024*1024 {
			return ipaInventory{}, core.NewError("IPA key tables exceed their total size limit")
		}
		sinfMember, err := ImageLicense(name, names, mappings)
		if err != nil {
			return ipaInventory{}, core.WithContext(fmt.Sprintf("license for %s", name), err)
		}
		for _, slice := range encrypted {
			records, err := supf.RecordsFor(slice.Layout.CPUType, slice.Layout.CPUSubtype)
			if err != nil {
				return ipaInventory{}, err
			}
			if len(records) != slice.Layout.CryptSize/PageBytes {
				return ipaInventory{}, core.Errorf("%s: SUPF page count mismatch for architecture %#x/%#x",
					name, slice.Layout.CPUType, slice.Layout.CPUSubtype)
			}
		}
		if _, exists := inv.sinfSet[sinfMember]; !exists {
			inv.sinfSet[sinfMember] = struct{}{}
			inv.sinfs = append(inv.sinfs, sinfMember)
		}
		inv.images[name] = imageBinding{
			sinfMember:      sinfMember,
			supfMember:      supfName,
			table:           supf,
			encryptedSlices: len(encrypted),
		}
	}
	if len(inv.images) == 0 {
		return ipaInventory{}, core.NewError("IPA contains no supported encrypted Mach-O images")
	}
	sort.Strings(inv.sinfs)
	return inv, nil
}

func localExtra(z *ipaZip, position int) ([]byte, error) {
	entry := z.archive.Entry(z.members[position])
	var header [30]byte
	if err := readExactAt(z.raw, entry.HeaderStart, header[:]); err != nil {
		return nil, err
	}
	if !bytes.Equal(header[:4], []byte("PK\x03\x04")) {
		return nil, core.NewError("IPA member has an invalid local ZIP header")
	}
	nameLen := uint64(core.LE16(header[26:]))
	extraLen := int(core.LE16(header[28:]))
	if extraLen == 0 {
		return nil, nil
	}
	extra := make([]byte, extraLen)
	if err := readExactAt(z.raw, entry.HeaderStart+30+nameLen, extra); err != nil {
		return nil, err
	}
	return extra, nil
}

func addExtraFields(options *core.ZipFileOptions, extra []byte, central bool) error {
	cursor := 0
	for cursor < len(extra) {
		if len(extra)-cursor < 4 {
			return core.NewError("IPA ZIP extra field is truncated")
		}
		length := int(core.LE16(extra[cursor+2:]))
		start := cursor
		cursor += 4
		if length > len(extra)-cursor {
			return core.NewError("IPA ZIP extra field has invalid length")
		}
		if len(options.LocalExtra)+len(options.CentralExtra)+length+4 > 0xffff {
			return core.NewError("invalid Zip archive: Extra data field would be longer than allowed")
		}
		if central {
			options.CentralExtra = append(options.CentralExtra, extra[start:cursor+length]...)
		} else {
			options.LocalExtra = append(options.LocalExtra, extra[start:cursor+length]...)
		}
		cursor += length
	}
	return nil
}

func validDosTime(t core.DosDateTime) bool {
	seconds := (t.Time & 0x1f) << 1
	minutes := (t.Time >> 5) & 0x3f
	hours := t.Time >> 11
	day := t.Date & 0x1f
	month := (t.Date >> 5) & 0x0f
	year := 1980 + int(t.Date>>9)
	if month < 1 || month > 12 || day < 1 || day > 31 || hours > 23 || minutes > 59 || seconds > 60 {
		return false
	}
	days := [12]uint16{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	leap := (year%4 == 0 && year%100 != 0) || year%400 == 0
	limit := days[month-1]
	if month == 2 && leap {
		limit++
	}
	return day <= limit
}

func baseOptions(entry core.ZipEntry) core.ZipFileOptions {
	maxSize := entry.Size
	if entry.CompressedSize > maxSize {
		maxSize = entry.CompressedSize
	}
	opts := core.ZipFileOptions{
		Method:    entry.Method,
		Level:     6,
		LargeFile: maxSize >= 0xffffffff,
	}
	if validDosTime(entry.Modified) {
		opts.Modified = entry.Modified
	} else {
		opts.Modified = core.DefaultDosDateTime()
	}
	return opts
}

func fullOptions(entry core.ZipEntry, local, central []byte) (core.ZipFileOptions, error) {
	opts := baseOptions(entry)
	mode, ok := entry.UnixMode()
	if !ok {
		mode = 0o644
	}
	opts.UnixMode = mode
	localFields, err := WithoutZip64(local)
	if err != nil {
		return core.ZipFileOptions{}, err
	}
	centralFields, err := WithoutZip64(central)
	if err != nil {
		return core.ZipFileOptions{}, err
	}
	if len(centralFields) >= len(localFields) && bytes.Equal(localFields, centralFields[:len(localFields)]) {
		if err := addExtraFields(&opts, localFields, false); err != nil {
			return core.ZipFileOptions{}, err
		}
		if err := addExtraFields(&opts, centralFields[len(localFields):], true); err != nil {
			return core.ZipFileOptions{}, err
		}
	} else {
		if err := addExtraFields(&opts, localFields, false); err != nil {
			return core.ZipFileOptions{}, err
		}
		if err := addExtraFields(&opts, centralFields, true); err != nil {
			return core.ZipFileOptions{}, err
		}
	}
	return opts, nil
}

func memberOptions(entry core.ZipEntry) core.ZipFileOptions {
	opts := baseOptions(entry)
	mode, ok := entry.UnixMode()
	if !ok {
		mode = 0o644
	}
	opts.UnixMode = mode
	return opts
}

func readRest(ctx context.Context, member io.Reader, prefix []byte, declaredSize uint64) ([]byte, error) {
	const initialLimit uint64 = 1 << 30
	initCap := declaredSize
	if initCap > initialLimit {
		initCap = initialLimit
	}
	initial := int(initCap) + 1
	if initial < len(prefix)+1 {
		initial = len(prefix) + 1
	}
	blob := make([]byte, initial)
	copy(blob, prefix)
	filled := len(prefix)
	for {
		if err := core.CheckOp(ctx); err != nil {
			return nil, err
		}
		if filled == len(blob) {
			grow := len(blob) / 2
			if grow < 64*1024 {
				grow = 64 * 1024
			}
			next := make([]byte, len(blob)+grow)
			copy(next, blob)
			blob = next
		}
		chunk := len(blob) - filled
		if chunk > 8*1024*1024 {
			chunk = 8 * 1024 * 1024
		}
		n, err := member.Read(blob[filled : filled+chunk])
		filled += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if n == 0 {
			break
		}
	}
	return blob[:filled], nil
}

// --- License resolution & reporting ---

type resolvedLicense struct {
	key              *SecretKey16
	deriver          *PageKeyDeriver
	logicalKeySHA256 string
	appMaskSHA256    string
}

func (l *resolvedLicense) wipe() {
	if l == nil {
		return
	}
	if l.key != nil {
		l.key.Wipe()
	}
}

type oracleEvidence struct {
	deviceStateImported bool
	fairplaydSHA256     string
	logicalKeySHA256    string
	modelName           string
	modelSHA256         string
	modelVersion        uint32
	providerKind        string
	requestIPASHA256    string
	requestSelector     string
	requestSinfSHA256   string
	stateOrigin         string
}

func (o oracleEvidence) toJSON() core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "device_state_imported", Value: core.JSONBoolValue(o.deviceStateImported)},
		core.JSONMember{Key: "fairplayd_sha256", Value: core.JSONStringValue(o.fairplaydSHA256)},
		core.JSONMember{Key: "hardware_backend", Value: core.JSONStringValue("none")},
		core.JSONMember{Key: "logical_key_sha256", Value: core.JSONStringValue(o.logicalKeySHA256)},
		core.JSONMember{Key: "model_name", Value: core.JSONStringValue(o.modelName)},
		core.JSONMember{Key: "model_sha256", Value: core.JSONStringValue(o.modelSHA256)},
		core.JSONMember{Key: "model_version", Value: core.JSONUIntValue(uint64(o.modelVersion))},
		core.JSONMember{Key: "provider_kind", Value: core.JSONStringValue(o.providerKind)},
		core.JSONMember{Key: "provider_status", Value: core.JSONUIntValue(0)},
		core.JSONMember{Key: "request_ipa_sha256", Value: core.JSONStringValue(o.requestIPASHA256)},
		core.JSONMember{Key: "request_selector", Value: core.JSONStringValue(o.requestSelector)},
		core.JSONMember{Key: "request_sinf_sha256", Value: core.JSONStringValue(o.requestSinfSHA256)},
		core.JSONMember{Key: "runtime_hardware_calls", Value: core.JSONUIntValue(0)},
		core.JSONMember{Key: "selector_status", Value: core.JSONUIntValue(0)},
		core.JSONMember{Key: "state_origin", Value: core.JSONStringValue(o.stateOrigin)},
		core.JSONMember{Key: "status_patched", Value: core.JSONBoolValue(false)},
	)
}

type licenseReport struct {
	member           string
	provider         string
	modelBuild       string
	logicalKeySHA256 string
	oracle           oracleEvidence
}

func (r licenseReport) toJSON() core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "member", Value: core.JSONStringValue(r.member)},
		core.JSONMember{Key: "provider", Value: core.JSONStringValue(r.provider)},
		core.JSONMember{Key: "model_build", Value: core.JSONStringValue(r.modelBuild)},
		core.JSONMember{Key: "logical_key_sha256", Value: core.JSONStringValue(r.logicalKeySHA256)},
		core.JSONMember{Key: "oracle", Value: r.oracle.toJSON()},
	)
}

type loadedModel struct {
	diagnostic EnrollmentModelDiagnostic
	bytes      *core.SecretBytes
}

type licenseKeys struct {
	authorization *Authorization
	models        []loadedModel
}

func (k *licenseKeys) wipe() {
	if k == nil {
		return
	}
	if k.authorization != nil {
		k.authorization.Wipe()
		k.authorization = nil
	}
	for i := range k.models {
		if k.models[i].bytes != nil {
			k.models[i].bytes.Wipe()
		}
	}
	k.models = nil
}

func loadLicenseKeys(ctx context.Context, source LicenseSource) (*licenseKeys, error) {
	keys := &licenseKeys{}
	if source.Kind == LicenseSourceAuthorization {
		auth, err := LoadAuthorization(ctx, source.Path)
		if err != nil {
			return nil, err
		}
		keys.authorization = &auth
		return keys, nil
	}
	fi, err := os.Stat(source.Path)
	if err != nil {
		return nil, core.WithContext("inspect FairPlay enrollment model path", rustOSError(err))
	}
	isDir := fi.IsDir()
	diagnostics, err := InspectModelPath(source.Path, isDir)
	if err != nil {
		return nil, err
	}
	if isDir {
		for _, m := range diagnostics {
			if m.Selector == nil {
				return nil, core.NewError("FairPlay version 1 model cannot be used in a registry")
			}
		}
	}
	for _, d := range diagnostics {
		if err := core.CheckOp(ctx); err != nil {
			keys.wipe()
			return nil, err
		}
		data, err := ReadPrivateBytes(ctx, d.Path, 16*1024)
		if err != nil {
			keys.wipe()
			return nil, err
		}
		if SHA256Hex(data.Bytes()) != d.SHA256 {
			data.Wipe()
			keys.wipe()
			return nil, core.NewError("selected FairPlay model changed during resolution")
		}
		keys.models = append(keys.models, loadedModel{diagnostic: d, bytes: data})
	}
	return keys, nil
}

func (k *licenseKeys) fromAuthorization() bool {
	return k.authorization != nil
}

func (k *licenseKeys) logicalKey(ctx context.Context, sinf []byte) (*SecretKey16, EnrollmentModelDiagnostic, error) {
	if k.authorization != nil {
		recovered, err := k.authorization.License(ctx, sinf)
		if err != nil {
			return nil, EnrollmentModelDiagnostic{}, err
		}
		modelDesc, err := DescribeModelBytes(recovered.Model.Bytes())
		recovered.Model.Wipe()
		if err != nil {
			return nil, EnrollmentModelDiagnostic{}, err
		}
		return NewSecretKey16(recovered.LogicalKey), modelDesc, nil
	}
	selector, err := ParseSinfSelector(sinf)
	if err != nil {
		return nil, EnrollmentModelDiagnostic{}, err
	}
	var compatible []*loadedModel
	for i := range k.models {
		m := &k.models[i]
		if m.diagnostic.Selector == nil || *m.diagnostic.Selector == selector {
			compatible = append(compatible, m)
		}
	}
	if len(compatible) != 1 {
		return nil, EnrollmentModelDiagnostic{}, core.Errorf(
			"FairPlay model path has %d models compatible with selector %s; expected one",
			len(compatible), selector.Identifier(),
		)
	}
	model, err := ParseCurrentSinfModel(compatible[0].bytes.Bytes())
	if err != nil {
		return nil, EnrollmentModelDiagnostic{}, err
	}
	defer model.Wipe()
	logical, err := model.LogicalKey(sinf)
	if err != nil {
		return nil, EnrollmentModelDiagnostic{}, err
	}
	return NewSecretKey16(logical), compatible[0].diagnostic, nil
}

func resolveLicenses(ctx context.Context, inv ipaInventory, z *ipaZip, keys *licenseKeys, inputSHA256 string) (map[string]*resolvedLicense, []licenseReport, error) {
	if len(inv.sinfs) > 4096 {
		return nil, nil, core.NewError("IPA requires too many independent licenses")
	}
	fromAuth := keys.fromAuthorization()
	licenses := make(map[string]*resolvedLicense, len(inv.sinfs))
	reports := make([]licenseReport, 0, len(inv.sinfs))
	cleanup := func() {
		for _, lic := range licenses {
			lic.wipe()
		}
	}
	for _, name := range inv.sinfs {
		if err := core.CheckOp(ctx); err != nil {
			cleanup()
			return nil, nil, err
		}
		sinf, err := z.readEntry(ctx, name)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		key, model, err := keys.logicalKey(ctx, sinf.Bytes())
		if err != nil {
			sinf.Wipe()
			cleanup()
			return nil, nil, core.WithContext(fmt.Sprintf("resolve license %s", name), err)
		}
		selector, err := ParseSinfSelector(sinf.Bytes())
		if err != nil {
			key.Wipe()
			sinf.Wipe()
			cleanup()
			return nil, nil, err
		}
		sinfSHA := SHA256Hex(sinf.Bytes())
		sinf.Wipe()

		logicalSHA := SHA256Hex(key.Data())
		mask := NewSecretKey16(AppMaskFromLogicalKey(key.Bytes))
		maskSHA := SHA256Hex(mask.Data())
		mask.Wipe()

		modelName := fmt.Sprintf("external-current-sinf-%s", model.SHA256[:16])
		provider := "current-sinf-whitebox-direct-v1"
		if model.Version == 3 {
			provider = "current-sinf-whitebox-direct-v3"
		}
		stateOrigin := "external-enrollment-model"
		if fromAuth {
			stateOrigin = "offline-authorization"
		}
		reports = append(reports, licenseReport{
			member:           name,
			provider:         provider,
			modelBuild:       modelName,
			logicalKeySHA256: logicalSHA,
			oracle: oracleEvidence{
				deviceStateImported: fromAuth,
				fairplaydSHA256:     model.FairplaydSHA256,
				logicalKeySHA256:    logicalSHA,
				modelName:           modelName,
				modelSHA256:         model.SHA256,
				modelVersion:        model.Version,
				providerKind:        provider,
				requestIPASHA256:    inputSHA256,
				requestSelector:     selector.Identifier(),
				requestSinfSHA256:   sinfSHA,
				stateOrigin:         stateOrigin,
			},
		})
		deriver, err := PageKeyDeriverFromLogicalKey(key.Bytes)
		if err != nil {
			key.Wipe()
			cleanup()
			return nil, nil, err
		}
		licenses[name] = &resolvedLicense{
			key:              key,
			deriver:          deriver,
			logicalKeySHA256: logicalSHA,
			appMaskSHA256:    maskSHA,
		}
	}
	return licenses, reports, nil
}

type scopeDigest struct {
	validGeometry bool
	digest        [32]byte
}

func computeScopeDigest(slice []byte, layout MachOLayout) scopeDigest {
	id := layout.CryptIDOffset
	start := layout.CryptOffset
	end, ok := checkedAdd(start, layout.CryptSize)
	if !ok || end > len(slice) || id < 0 || id > maxIntValue-4 || id+4 > start {
		return scopeDigest{}
	}
	h := sha256.New()
	h.Write(slice[:id])
	h.Write(slice[id+4 : start])
	h.Write(slice[end:])
	var out scopeDigest
	out.validGeometry = true
	copy(out.digest[:], h.Sum(nil))
	return out
}

func auditsJSON(audits []CodeDirectoryAudit) core.JSON {
	items := make([]core.JSON, len(audits))
	for i, audit := range audits {
		items[i] = audit.ToJSON()
	}
	return core.JSONArrayValue(items...)
}

type imageReportContext struct {
	member           string
	supfMember       string
	sinfMember       string
	logicalKeySHA256 string
	supf             Supf
	deriver          *PageKeyDeriver
	appMaskSHA256    string
}

func verifyMutationScope(member string, layout MachOLayout, after []byte, before scopeDigest) error {
	now := computeScopeDigest(after, layout)
	if !before.validGeometry || !now.validGeometry || before.digest != now.digest {
		return core.Errorf("%s: decryption escaped the FairPlay mutation range", member)
	}
	if core.LE32(after[layout.CryptIDOffset:]) != 0 {
		return core.Errorf("%s: decrypted Mach-O still has a nonzero cryptid", member)
	}
	return nil
}

func buildImageReport(ctx context.Context, rctx imageReportContext, slice MachOSlice, after []byte, before scopeDigest, decrypted DecryptedSlice) (core.JSON, error) {
	layout := slice.Layout
	if err := verifyMutationScope(rctx.member, layout, after, before); err != nil {
		return core.JSON{}, err
	}
	cryptIDAfter := core.LE32(after[layout.CryptIDOffset:])
	var orderedKeysDigest [32]byte
	if decrypted.OrderedPageKeysSHA256 != nil {
		orderedKeysDigest = *decrypted.OrderedPageKeysSHA256
	} else {
		records, err := rctx.supf.RecordsFor(layout.CPUType, layout.CPUSubtype)
		if err != nil {
			return core.JSON{}, err
		}
		offset := uint64(slice.Offset + layout.CryptOffset)
		h := sha256.New()
		for i := range records {
			if err := core.CheckOp(ctx); err != nil {
				return core.JSON{}, err
			}
			key := rctx.deriver.PageKey(records[i][:], offset+uint64(i*PageBytes))
			h.Write(key[:])
			core.SecureZero(key[:])
		}
		copy(orderedKeysDigest[:], h.Sum(nil))
	}
	binding := "not-present"
	if rctx.supf.UniversalSignatureSha1 != nil {
		binding = "universal-code-signatures-sha1"
	} else {
		for _, arch := range rctx.supf.Architectures {
			if arch.CPUType == layout.CPUType && arch.CPUSubtype == layout.CPUSubtype && arch.SignatureSha1 != nil {
				binding = "slice-code-signature-sha1"
				break
			}
		}
	}
	validation := "unavailable-no-pre-encryption-hashes"
	if decrypted.PlaintextVerified {
		validation = "code-directory-pre-encryption-hashes"
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "member", Value: core.JSONStringValue(rctx.member)},
		core.JSONMember{Key: "supf_member", Value: core.JSONStringValue(rctx.supfMember)},
		core.JSONMember{Key: "key_table_variant", Value: core.JSONUIntValue(uint64(rctx.supf.Variant))},
		core.JSONMember{Key: "key_table_envelope_verified", Value: core.JSONBoolValue(rctx.supf.Variant == 1 || rctx.supf.Variant == 4)},
		core.JSONMember{Key: "key_table_signature_binding", Value: core.JSONStringValue(binding)},
		core.JSONMember{Key: "sinf_member", Value: core.JSONStringValue(rctx.sinfMember)},
		core.JSONMember{Key: "logical_key_sha256", Value: core.JSONStringValue(rctx.logicalKeySHA256)},
		core.JSONMember{Key: "architecture", Value: core.JSONStringValue(MachOArchitecture(layout.CPUType, layout.CPUSubtype))},
		core.JSONMember{Key: "cpu_type", Value: core.JSONUIntValue(uint64(layout.CPUType))},
		core.JSONMember{Key: "cpu_subtype", Value: core.JSONUIntValue(uint64(layout.CPUSubtype))},
		core.JSONMember{Key: "slice_offset", Value: core.JSONUIntValue(uint64(slice.Offset))},
		core.JSONMember{Key: "slice_size", Value: core.JSONUIntValue(uint64(slice.Size))},
		core.JSONMember{Key: "encrypted_sha256", Value: core.JSONStringValue(decrypted.EncryptedSHA256)},
		core.JSONMember{Key: "decrypted_sha256", Value: core.JSONStringValue(decrypted.DecryptedSHA256)},
		core.JSONMember{Key: "cryptoff", Value: core.JSONUIntValue(uint64(layout.CryptOffset))},
		core.JSONMember{Key: "cryptsize", Value: core.JSONUIntValue(uint64(layout.CryptSize))},
		core.JSONMember{Key: "pages", Value: core.JSONUIntValue(uint64(decrypted.Pages))},
		core.JSONMember{Key: "first_plaintext_page_sha256", Value: core.JSONStringValue(decrypted.FirstPlaintextPageSHA256)},
		core.JSONMember{Key: "plaintext_validation", Value: core.JSONStringValue(validation)},
		core.JSONMember{Key: "pre_encryption_code_directories", Value: auditsJSON(decrypted.PreEncryptionCodeDirectories)},
		core.JSONMember{Key: "ordered_page_keys_sha256", Value: core.JSONStringValue(Hex(orderedKeysDigest[:]))},
		core.JSONMember{Key: "app_mask_sha256", Value: core.JSONStringValue(rctx.appMaskSHA256)},
		core.JSONMember{Key: "code_directories", Value: auditsJSON(decrypted.CodeDirectories)},
		core.JSONMember{Key: "cryptid_before", Value: core.JSONUIntValue(uint64(layout.CryptID))},
		core.JSONMember{Key: "cryptid_after", Value: core.JSONUIntValue(uint64(cryptIDAfter))},
		core.JSONMember{Key: "exact_mutation_scope", Value: core.JSONBoolValue(true)},
	), nil
}

func sha256File(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", rustOSError(err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1024*1024)
	for {
		if err := core.CheckOp(ctx); err != nil {
			return "", err
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return "", rustOSError(rerr)
		}
	}
	return Hex(h.Sum(nil)), nil
}

func canonicalTarget(path string) (string, error) {
	name, ok := PathFileName(path)
	if !ok {
		return "", core.NewError("FairPlay destination has no filename")
	}
	parent := PathParentOrDot(path)
	if err := rustCreateDirAll(parent); err != nil {
		return "", err
	}
	resolved, err := rustCanonicalize(parent)
	if err != nil {
		return "", err
	}
	return joinPath(resolved, name), nil
}

func validateDestinations(inputPath, output string, source LicenseSource, report string, force bool) error {
	input, err := rustCanonicalize(inputPath)
	if err != nil {
		return core.WithContext("resolve FairPlay input IPA", err)
	}
	license, err := rustCanonicalize(source.Path)
	if err != nil {
		if source.Kind == LicenseSourceAuthorization && coreErrno(err) == int(syscall.ENOENT) {
			return AuthorizationError(AuthorizationMissing)
		}
		return core.WithContext("resolve FairPlay authorization or model path", err)
	}
	paths := []string{output}
	if report != "" {
		paths = append(paths, report)
	}
	destinations := make([]string, 0, len(paths))
	for _, p := range paths {
		resolved, err := canonicalTarget(p)
		if err != nil {
			return err
		}
		if resolved == input || resolved == license {
			return core.NewError("refusing to overwrite FairPlay input or private authorization or model")
		}
		for _, prev := range destinations {
			if prev == resolved {
				return core.NewError("FairPlay output and report paths must be distinct")
			}
		}
		destinations = append(destinations, resolved)
		if fi, err := os.Lstat(p); err == nil {
			if !fi.Mode().IsRegular() {
				return core.Errorf("FairPlay destination is not a regular file: %s", p)
			}
			if !force {
				return core.Errorf("refusing to replace %s", p)
			}
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOENT) {
			return RustIOError(err)
		}
	}
	return nil
}

func publishNoClobberErrno(from, to string) syscall.Errno {
	if err := core.RenameNoReplace(from, to); err != nil {
		if code := coreErrno(err); code != 0 {
			return syscall.Errno(code)
		}
		return syscall.EIO
	}
	return 0
}

var reportWarnings = [4]string{
	"Complete means every inventoried encrypted image was processed; plaintext_verified requires pre-encryption hash coverage for every image.",
	"Missing pre-encryption hash tables leave plaintext validation unavailable; present malformed or mismatching tables reject publication.",
	"Embedded page hash consistency does not establish Apple CMS signature trust; unencrypted pages are outside the plaintext audit.",
	"Analysis IPA requires recursive re-signing before installation.",
}

// PublishStaged publishes every staged file or none, using rename-based
// backups when force replaces existing files.
func PublishStaged(files []StagedFile, force bool) error {
	identities := make([]fileID, len(files))
	for i, f := range files {
		id, err := getFileIdentity(f.Staged)
		if err != nil {
			return err
		}
		identities[i] = id
	}
	type backupEntry struct {
		dir  *core.TempDir
		path string
	}
	backups := make([]*backupEntry, len(files))
	cleanupBackups := func() {
		for _, b := range backups {
			if b != nil && b.dir != nil {
				b.dir.Close()
			}
		}
	}
	defer cleanupBackups()

	for i, f := range files {
		if force && pathExists(f.Destination) {
			parent := PathParentOrDot(f.Destination)
			dir, err := core.CreateTempDirIn(parent, ".fairplay-backup-")
			if err != nil {
				return mapRustIO(err)
			}
			backupPath := joinPath(dir.Path(), "previous")
			if errno := renameErrno(f.Destination, backupPath); errno != 0 {
				dir.Close()
				for j := 0; j < i; j++ {
					if backups[j] != nil && !pathExists(files[j].Destination) {
						_ = renameErrno(backups[j].path, files[j].Destination)
					}
				}
				return ThrowRustIOError(errno)
			}
			backups[i] = &backupEntry{dir: dir, path: backupPath}
		}
	}
	type publishedEntry struct {
		path string
		id   fileID
	}
	published := make([]publishedEntry, 0, len(files))
	for i, f := range files {
		var outcome syscall.Errno
		if force {
			outcome = renameErrno(f.Staged, f.Destination)
		} else {
			outcome = publishNoClobberErrno(f.Staged, f.Destination)
		}
		if outcome != 0 {
			if backups[i] != nil && !pathExists(f.Destination) {
				_ = renameErrno(backups[i].path, f.Destination)
			}
			for pending := i + 1; pending < len(files); pending++ {
				if backups[pending] != nil && !pathExists(files[pending].Destination) {
					_ = renameErrno(backups[pending].path, files[pending].Destination)
				}
			}
			for back := len(published) - 1; back >= 0; back-- {
				p := published[back]
				backupPath := ""
				if backups[back] != nil {
					backupPath = backups[back].path
				}
				rollbackPublishedFile(p.path, p.id, backupPath)
			}
			return core.WithContext(fmt.Sprintf("publish %s", f.Destination), ThrowRustIOError(outcome))
		}
		published = append(published, publishedEntry{path: f.Destination, id: identities[i]})
	}
	return nil
}

// MachOArchitecture returns the canonical human-readable name for a Mach-O
// cpu_type/cpu_subtype pair.
func MachOArchitecture(cpuType, cpuSubtype uint32) string {
	switch cpuType {
	case cpuARM:
		switch cpuSubtype & 0xff {
		case 6:
			return "armv6"
		case 9:
			return "armv7"
		case 10:
			return "armv7f"
		case 11:
			return "armv7s"
		case 12:
			return "armv7k"
		case 13:
			return "armv8"
		default:
			return "arm"
		}
	case cpuARM64:
		if (cpuSubtype & 0xff) == 2 {
			return "arm64e"
		}
		return "arm64"
	case cpuARM6432:
		return "arm64_32"
	default:
		return fmt.Sprintf("cpu-%#x", cpuType)
	}
}

// EmptyDirectoryMarker reports whether a central-directory record represents a
// zero-byte directory entry (including ZIP64 sizes).
func EmptyDirectoryMarker(name []byte, header [42]byte, extra []byte) (bool, error) {
	if len(name) == 0 || name[len(name)-1] != '/' {
		return false, nil
	}
	size := core.LE32(header[20:])
	if size != 0xffffffff {
		return size == 0, nil
	}
	remaining := extra
	hasSize64 := false
	var size64 uint64
	for len(remaining) > 0 {
		if len(remaining) < 4 {
			return false, core.NewError("truncated directory ZIP extra field")
		}
		id := core.LE16(remaining)
		length := int(core.LE16(remaining[2:]))
		if len(remaining)-4 < length {
			return false, core.NewError("invalid directory ZIP extra extent")
		}
		payload := remaining[4 : 4+length]
		if id == 1 {
			if hasSize64 || len(payload) < 8 {
				return false, core.NewError("ambiguous directory ZIP64 size")
			}
			size64 = core.LE64(payload)
			hasSize64 = true
		}
		remaining = remaining[4+length:]
	}
	if !hasSize64 {
		return false, core.NewError("missing directory ZIP64 size")
	}
	return size64 == 0, nil
}

// WithoutZip64 strips ZIP64 (0x0001) extra fields while validating field bounds.
func WithoutZip64(extra []byte) ([]byte, error) {
	var result []byte
	cursor := 0
	for cursor < len(extra) {
		if len(extra)-cursor < 4 {
			return nil, core.NewError("IPA ZIP extra field is truncated")
		}
		id := core.LE16(extra[cursor:])
		length := int(core.LE16(extra[cursor+2:]))
		end := cursor + 4 + length
		if end > len(extra) {
			return nil, core.NewError("IPA ZIP extra field has invalid length")
		}
		if id != 0x0001 {
			result = append(result, extra[cursor:end]...)
		}
		cursor = end
	}
	return result, nil
}

// DecryptIpaTrusted decrypts every encrypted Mach-O image in input into output
// using licenseSource and the supplied keyfile Trust policy.
func DecryptIpaTrusted(ctx context.Context, input, output string, licenseSource LicenseSource, report string, force bool, trust *Trust) (IpaDecryptResult, error) {
	if err := core.EnterStage(ctx, core.StageDecrypting); err != nil {
		return IpaDecryptResult{}, err
	}
	if err := validateDestinations(input, output, licenseSource, report, force); err != nil {
		return IpaDecryptResult{}, err
	}
	source, err := core.OpenFileRandomAccess(input)
	if err != nil {
		return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("open IPA %s", input), err)
	}
	defer source.Close()

	archive, err := core.OpenZipArchive(source)
	if err != nil {
		return IpaDecryptResult{}, core.WithContext("open IPA ZIP archive", err)
	}
	z := &ipaZip{raw: source, archive: archive}
	indexMembers(z)
	if err := validateUniqueZipMembers(z); err != nil {
		return IpaDecryptResult{}, err
	}
	inv, err := preflightEncryptedImages(ctx, z, trust)
	if err != nil {
		return IpaDecryptResult{}, err
	}
	wantReport := report != ""
	inputSHA256 := ""
	if wantReport {
		inputSHA256, err = sha256File(ctx, input)
		if err != nil {
			return IpaDecryptResult{}, err
		}
	}
	keys, err := loadLicenseKeys(ctx, licenseSource)
	if err != nil {
		return IpaDecryptResult{}, err
	}
	defer keys.wipe()

	licenses, licenseReports, err := resolveLicenses(ctx, inv, z, keys, inputSHA256)
	if err != nil {
		return IpaDecryptResult{}, err
	}
	defer func() {
		for _, lic := range licenses {
			lic.wipe()
		}
	}()

	parent := PathParentOrDot(output)
	if err := rustCreateDirAll(parent); err != nil {
		return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("create %s", parent), err)
	}
	temporary, err := core.CreateTempFileIn(parent, ".tmp")
	if err != nil {
		return IpaDecryptResult{}, core.WithContext("create temporary IPA", mapRustIO(err))
	}
	defer temporary.Close()

	images := 0
	pages := 0
	allPlaintextVerified := true
	var imageReports []core.JSON

	writer := core.NewZipWriter(temporary.File())
	count := len(z.members)
	for pos := 0; pos < count; pos++ {
		if err := core.CheckOp(ctx); err != nil {
			return IpaDecryptResult{}, err
		}
		total := uint64(count)
		core.ReportProgress(ctx, core.StageDecrypting, uint64(pos), &total)

		index := z.members[pos]
		name := z.names[pos]
		binding, isEncrypted := inv.images[name]
		if !isEncrypted {
			if err := writer.RawCopy(z.archive, index, ""); err != nil {
				return IpaDecryptResult{}, err
			}
			continue
		}
		member, err := z.openMember(pos)
		if err != nil {
			return IpaDecryptResult{}, core.WithContext("read IPA member", err)
		}
		entry := z.archive.Entry(index)
		local, err := localExtra(z, pos)
		if err != nil {
			_ = member.Close()
			return IpaDecryptResult{}, err
		}
		central := entry.CentralExtra
		hasExtra := len(local) > 0 || len(central) > 0
		if entry.Size < 4 {
			_ = member.Close()
			return IpaDecryptResult{}, core.Errorf("encrypted Mach-O IPA member %s is truncated", name)
		}
		var prefix [4]byte
		if err := readExact(member, prefix[:]); err != nil {
			_ = member.Close()
			return IpaDecryptResult{}, err
		}
		if !IsMachO(prefix[:]) {
			_ = member.Close()
			return IpaDecryptResult{}, core.Errorf("encrypted Mach-O IPA member %s changed during processing", name)
		}
		blob, err := readRest(ctx, member, prefix[:], entry.Size)
		_ = member.Close()
		if err != nil {
			return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("read Mach-O IPA member %s", name), err)
		}
		slices, err := ParseMachOSlices(blob)
		if err != nil {
			return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("inspect %s", name), err)
		}
		hasCrypt := false
		for _, slice := range slices {
			if slice.Layout.CryptID != 0 {
				hasCrypt = true
				break
			}
		}
		if !hasCrypt {
			return IpaDecryptResult{}, core.Errorf("encrypted Mach-O IPA member %s changed during processing", name)
		}
		var opts core.ZipFileOptions
		if hasExtra {
			opts, err = fullOptions(entry, local, central)
			if err != nil {
				return IpaDecryptResult{}, err
			}
		} else {
			opts = memberOptions(entry)
		}
		license := licenses[binding.sinfMember]
		supf := binding.table
		var before []scopeDigest
		for _, slice := range slices {
			if slice.Layout.CryptID == 0 {
				continue
			}
			before = append(before, computeScopeDigest(blob[slice.Offset:slice.Offset+slice.Size], slice.Layout))
		}
		reports, err := DecryptMachOInPlace(ctx, blob, supf, license.deriver, wantReport)
		if err != nil {
			return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("decrypt %s", name), err)
		}
		if len(blob) > (2 << 20) {
			threads := runtime.NumCPU()
			if threads < 2 {
				threads = 2
			}
			opts.Threads = threads
		}
		if err := writer.StartFile(name, opts); err != nil {
			return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("create decrypted IPA member %s", name), err)
		}
		if _, err := writer.Write(blob); err != nil {
			return IpaDecryptResult{}, core.WithContext(fmt.Sprintf("write decrypted IPA member %s", name), err)
		}
		images += len(reports)
		for _, item := range reports {
			pages += item.Pages
		}
		if len(reports) != binding.encryptedSlices {
			return IpaDecryptResult{}, core.Errorf("%s: encrypted slice inventory changed during decryption", name)
		}
		rctx := imageReportContext{
			member:           name,
			supfMember:       binding.supfMember,
			sinfMember:       binding.sinfMember,
			logicalKeySHA256: license.logicalKeySHA256,
			supf:             supf,
			deriver:          license.deriver,
			appMaskSHA256:    license.appMaskSHA256,
		}
		reportIdx := 0
		for _, slice := range slices {
			if slice.Layout.CryptID == 0 {
				continue
			}
			if reportIdx >= len(reports) {
				return IpaDecryptResult{}, core.Errorf("%s: encrypted slice inventory changed during decryption", name)
			}
			after := blob[slice.Offset : slice.Offset+slice.Size]
			allPlaintextVerified = allPlaintextVerified && reports[reportIdx].PlaintextVerified
			if wantReport {
				item, err := buildImageReport(ctx, rctx, slice, after, before[reportIdx], reports[reportIdx])
				if err != nil {
					return IpaDecryptResult{}, err
				}
				imageReports = append(imageReports, item)
			} else {
				if err := verifyMutationScope(name, slice.Layout, after, before[reportIdx]); err != nil {
					return IpaDecryptResult{}, err
				}
			}
			reportIdx++
		}
	}
	inventoriedSlices := 0
	for _, image := range inv.images {
		inventoriedSlices += image.encryptedSlices
	}
	if images == 0 || images != inventoriedSlices {
		return IpaDecryptResult{}, core.NewError("IPA encrypted image inventory changed during processing")
	}
	if err := writer.Finish(""); err != nil {
		return IpaDecryptResult{}, err
	}
	if err := temporary.File().Sync(); err != nil {
		return IpaDecryptResult{}, core.WithContext("sync decrypted IPA", mapRustIO(err))
	}
	outputSHA256, err := sha256File(ctx, temporary.Path())
	if err != nil {
		return IpaDecryptResult{}, err
	}
	plaintextVerified := allPlaintextVerified

	var reportStage *core.TempFile
	if wantReport {
		defer func() {
			if reportStage != nil {
				reportStage.Close()
			}
		}()
		first := licenseReports[0]
		sameModel := true
		sameProvider := true
		for _, lic := range licenseReports {
			if lic.modelBuild != first.modelBuild {
				sameModel = false
			}
			if lic.provider != first.provider {
				sameProvider = false
			}
		}
		modelName := "multiple"
		if sameModel {
			modelName = first.modelBuild
		}
		provider := "multiple"
		if sameProvider {
			provider = first.provider
		}
		var oracle core.JSON
		if len(licenseReports) == 1 {
			oracle = first.oracle.toJSON()
		} else {
			oracle = core.JSONObjectValue(
				core.JSONMember{Key: "request_ipa_sha256", Value: core.JSONStringValue(inputSHA256)},
			)
		}
		inputPath, err := rustCanonicalize(input)
		if err != nil {
			return IpaDecryptResult{}, err
		}
		inputInfo, err := os.Stat(input)
		if err != nil {
			return IpaDecryptResult{}, rustOSError(err)
		}
		outputCanonical, err := canonicalTarget(output)
		if err != nil {
			return IpaDecryptResult{}, err
		}
		licensesJSON := make([]core.JSON, len(licenseReports))
		for i, lic := range licenseReports {
			licensesJSON[i] = lic.toJSON()
		}
		warningsJSON := make([]core.JSON, len(reportWarnings))
		for i, w := range reportWarnings {
			warningsJSON[i] = core.JSONStringValue(w)
		}
		doc := core.JSONObjectValue(
			core.JSONMember{Key: "schema", Value: core.JSONStringValue("ipatool-fairplay-decryption-v2")},
			core.JSONMember{Key: "model_build", Value: core.JSONStringValue(modelName)},
			core.JSONMember{Key: "input", Value: core.JSONObjectValue(
				core.JSONMember{Key: "path", Value: core.JSONStringValue(inputPath)},
				core.JSONMember{Key: "sha256", Value: core.JSONStringValue(inputSHA256)},
				core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(uint64(inputInfo.Size()))},
			)},
			core.JSONMember{Key: "output", Value: core.JSONObjectValue(
				core.JSONMember{Key: "path", Value: core.JSONStringValue(outputCanonical)},
				core.JSONMember{Key: "sha256", Value: core.JSONStringValue(outputSHA256)},
				core.JSONMember{Key: "mode", Value: core.JSONStringValue("0600")},
			)},
			core.JSONMember{Key: "provider", Value: core.JSONStringValue(provider)},
			core.JSONMember{Key: "oracle", Value: oracle},
			core.JSONMember{Key: "licenses", Value: core.JSONArrayValue(licensesJSON...)},
			core.JSONMember{Key: "encrypted_image_count", Value: core.JSONUIntValue(uint64(images))},
			core.JSONMember{Key: "decrypted_page_count", Value: core.JSONUIntValue(uint64(pages))},
			core.JSONMember{Key: "images", Value: core.JSONArrayValue(imageReports...)},
			core.JSONMember{Key: "complete", Value: core.JSONBoolValue(true)},
			core.JSONMember{Key: "plaintext_verified", Value: core.JSONBoolValue(plaintextVerified)},
			core.JSONMember{Key: "signature_verified", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "warnings", Value: core.JSONArrayValue(warningsJSON...)},
		)
		reportParent := PathParentOrDot(report)
		if err := rustCreateDirAll(reportParent); err != nil {
			return IpaDecryptResult{}, err
		}
		staged, err := core.CreateTempFileIn(reportParent, ".tmp")
		if err != nil {
			return IpaDecryptResult{}, mapRustIO(err)
		}
		text := doc.DumpPretty(2) + "\n"
		if _, err := staged.File().WriteString(text); err != nil {
			staged.Close()
			return IpaDecryptResult{}, rustOSError(err)
		}
		if err := staged.File().Sync(); err != nil {
			staged.Close()
			return IpaDecryptResult{}, rustOSError(err)
		}
		reportStage = staged
	}

	if err := validateDestinations(input, output, licenseSource, report, force); err != nil {
		return IpaDecryptResult{}, err
	}
	stagedFiles := []StagedFile{{Staged: temporary.Path(), Destination: output}}
	if reportStage != nil {
		stagedFiles = append(stagedFiles, StagedFile{Staged: reportStage.Path(), Destination: report})
	}
	if err := core.Publish(ctx, func(context.Context) error {
		return PublishStaged(stagedFiles, force)
	}); err != nil {
		return IpaDecryptResult{}, err
	}
	temporary.Keep()
	if reportStage != nil {
		reportStage.Keep()
	}
	return IpaDecryptResult{
		EncryptedImages:   images,
		DecryptedPages:    pages,
		OutputSHA256:      outputSHA256,
		PlaintextVerified: plaintextVerified,
	}, nil
}
