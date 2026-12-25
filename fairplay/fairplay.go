package fairplay

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"iosstore/core"
)

const (
	kModelV1Bytes       = 8 + 4 + 4 + 32 + 16 + 16 + 16*256
	kModelV2Bytes       = 8 + 4 + 4 + 32 + 4 + 4 + 16 + 16 + 16*256
	kModelV3SourceBytes = 27 * 16
	kModelV3Bytes       = 8 + 4 + 4 + 32 + 4 + 4 + 4 + 4 + 4 + 16 + 16*256 + kModelV3SourceBytes + 16*256
)

// SinfSelector identifies a SINF enrollment selector.
type SinfSelector struct {
	User uint32
	Key  uint32
}

func (s SinfSelector) Identifier() string { return fmt.Sprintf("%08x:%08x", s.User, s.Key) }

// SinfDiagnostic describes an inspected SINF.
type SinfDiagnostic struct {
	Path           *string
	SHA256         string
	Bytes          int
	Selector       SinfSelector
	SelectorID     string
	PrivateBytes   int
	Atoms          []string
	CurrentLayout  bool
	LegacyMarkers  bool
}

// EnrollmentModelDiagnostic describes a current SINF model.
type EnrollmentModelDiagnostic struct {
	Path              string
	SHA256            string
	Bytes             int
	Version           uint32
	FairplaydSHA256   string
	Selector          *SinfSelector
	SelectorID        *string
}

type sinfAtom struct {
	typ     [4]byte
	payload []byte
}

func parseAtoms(bytes []byte) ([]sinfAtom, error) {
	var result []sinfAtom
	for len(bytes) > 0 {
		if len(bytes) < 8 {
			return nil, core.NewError("SINF atom list has a truncated header")
		}
		size := int(core.BE32(bytes))
		if size < 8 || size > len(bytes) {
			return nil, core.NewError("SINF atom has invalid bounds")
		}
		var atom sinfAtom
		copy(atom.typ[:], bytes[4:8])
		atom.payload = bytes[8:size]
		result = append(result, atom)
		bytes = bytes[size:]
	}
	return result, nil
}

func typeText(typ [4]byte) string { return Lossy(typ[:]) }

func uniqueAtom(list []sinfAtom, typ string) (sinfAtom, error) {
	var found sinfAtom
	count := 0
	for _, atom := range list {
		if string(atom.typ[:]) == typ {
			if count == 0 {
				found = atom
			}
			count++
		}
	}
	if count == 0 {
		return sinfAtom{}, core.Errorf("SINF requires one %s atom, found 0", DebugString(typ))
	}
	if count > 1 {
		return sinfAtom{}, core.Errorf("SINF requires one %s atom, found multiple", DebugString(typ))
	}
	return found, nil
}

func sinfFields(bytes []byte) ([]sinfAtom, error) {
	roots, err := parseAtoms(bytes)
	if err != nil {
		return nil, err
	}
	if len(roots) != 1 || string(roots[0].typ[:]) != "sinf" {
		return nil, core.NewError("SINF must contain one complete root atom")
	}
	children, err := parseAtoms(roots[0].payload)
	if err != nil {
		return nil, err
	}
	schi, err := uniqueAtom(children, "schi")
	if err != nil {
		return nil, err
	}
	return parseAtoms(schi.payload)
}

func selectorFromFields(fields []sinfAtom) (SinfSelector, error) {
	user, err := uniqueAtom(fields, "user")
	if err != nil {
		return SinfSelector{}, err
	}
	key, err := uniqueAtom(fields, "key ")
	if err != nil {
		return SinfSelector{}, err
	}
	if len(user.payload) != 4 || len(key.payload) != 4 {
		return SinfSelector{}, core.NewError("SINF user/key atom has invalid geometry")
	}
	return SinfSelector{User: core.BE32(user.payload), Key: core.BE32(key.payload)}, nil
}

func validatePermutationTables(kind string, bytes []byte) error {
	if len(bytes) == 0 || len(bytes)%256 != 0 {
		return core.Errorf("current SINF %s tables have invalid size", kind)
	}
	for index := 0; index < len(bytes)/256; index++ {
		var seen [256]bool
		for i := 0; i < 256; i++ {
			b := bytes[index*256+i]
			if seen[b] {
				return core.Errorf("current SINF %s table %d is not a permutation", kind, index)
			}
			seen[b] = true
		}
	}
	return nil
}

type modelDetails struct {
	version          uint32
	fairplaydSHA256  string
	selector         *SinfSelector
}

func inspectModelDetails(bytes []byte) (modelDetails, error) {
	if len(bytes) < 16 || int(core.LE32(bytes[12:])) != len(bytes) {
		return modelDetails{}, core.NewError("invalid current SINF model envelope")
	}
	magic := string(bytes[:8])
	version := core.LE32(bytes[8:])
	payloadOffset := 0
	var selector *SinfSelector
	modelSelector := func() *SinfSelector {
		return &SinfSelector{User: core.LE32(bytes[48:]), Key: core.LE32(bytes[52:])}
	}
	if len(bytes) == kModelV1Bytes && (magic == "FPS26A4\x00" || magic == "FPSENR1\x00") && version == 1 {
		payloadOffset = 48
	} else if len(bytes) == kModelV2Bytes && magic == "FPSENR2\x00" && version == 2 {
		payloadOffset = 56
		selector = modelSelector()
	} else if len(bytes) == kModelV3Bytes && magic == "FPSENR3\x00" && version == 3 {
		sourceOffset := int32(core.LE32(bytes[56:]))
		sourceBytes := core.LE32(bytes[60:])
		if bytes[65] != 0 || bytes[66] != 0 || bytes[67] != 0 || sourceOffset < 0 || sourceBytes != kModelV3SourceBytes {
			return modelDetails{}, core.NewError("invalid current SINF version 3 geometry")
		}
		payloadOffset = 68
		selector = modelSelector()
	} else {
		return modelDetails{}, core.NewError("invalid current SINF model envelope")
	}
	if version < 3 {
		if err := validatePermutationTables("input", bytes[payloadOffset+32:]); err != nil {
			return modelDetails{}, err
		}
	} else {
		outputStart := payloadOffset + 16
		if err := validatePermutationTables("output", bytes[outputStart:outputStart+4096]); err != nil {
			return modelDetails{}, err
		}
		postStart := outputStart + 4096 + kModelV3SourceBytes
		if err := validatePermutationTables("post-codec", bytes[postStart:]); err != nil {
			return modelDetails{}, err
		}
	}
	return modelDetails{version: version, fairplaydSHA256: Hex(bytes[16:48]), selector: selector}, nil
}

func checkPrivatePermissions(mode os.FileMode, kind string) error {
	if mode.Perm()&0o077 != 0 {
		return core.Errorf("FairPlay enrollment model %s must not be accessible by group or other users", kind)
	}
	return nil
}

// ParseSinfSelector extracts the selector from a SINF.
func ParseSinfSelector(bytes []byte) (SinfSelector, error) {
	fields, err := sinfFields(bytes)
	if err != nil {
		return SinfSelector{}, err
	}
	return selectorFromFields(fields)
}

// InspectSinf inspects a SINF blob.
func InspectSinf(bytes []byte) (SinfDiagnostic, error) {
	fields, err := sinfFields(bytes)
	if err != nil {
		return SinfDiagnostic{}, err
	}
	selector, err := selectorFromFields(fields)
	if err != nil {
		return SinfDiagnostic{}, err
	}
	var diagnostic SinfDiagnostic
	privateBytes := 0
	legacyMarkers := false
	for _, atom := range fields {
		t := string(atom.typ[:])
		if t == "priv" {
			privateBytes = len(atom.payload)
		}
		if t == "crdt" || t == "asdt" {
			legacyMarkers = true
		}
		diagnostic.Atoms = append(diagnostic.Atoms, typeText(atom.typ))
	}
	diagnostic.SHA256 = SHA256Hex(bytes)
	diagnostic.Bytes = len(bytes)
	diagnostic.Selector = selector
	diagnostic.SelectorID = selector.Identifier()
	diagnostic.PrivateBytes = privateBytes
	diagnostic.CurrentLayout = privateBytes >= 440 && privateBytes <= 616 && privateBytes%8 == 0
	diagnostic.LegacyMarkers = legacyMarkers
	return diagnostic, nil
}

// HasSinfExtension checks the name ends with ".sinf" under Go's simple lowercase (U+0130 -> 'i').
func HasSinfExtension(name string) bool {
	expected := []byte{'f', 'n', 'i', 's', '.'}
	end := len(name)
	for _, want := range expected {
		if end == 0 {
			return false
		}
		c := name[end-1]
		if c < 0x80 {
			lower := c
			if c >= 'A' && c <= 'Z' {
				lower = c - 'A' + 'a'
			}
			if lower != want {
				return false
			}
			end--
			continue
		}
		if want == 'i' && end >= 2 && c == 0xb0 && name[end-2] == 0xc4 {
			end -= 2
			continue
		}
		return false
	}
	return true
}

// DescribeModelBytes validates a current SINF model envelope and describes it.
func DescribeModelBytes(bytes []byte) (EnrollmentModelDiagnostic, error) {
	details, err := inspectModelDetails(bytes)
	if err != nil {
		return EnrollmentModelDiagnostic{}, err
	}
	diagnostic := EnrollmentModelDiagnostic{
		SHA256:          SHA256Hex(bytes),
		Bytes:           len(bytes),
		Version:         details.version,
		FairplaydSHA256: details.fairplaydSHA256,
		Selector:        details.selector,
	}
	if details.selector != nil {
		id := details.selector.Identifier()
		diagnostic.SelectorID = &id
	}
	return diagnostic, nil
}

func rustStat(path string) (os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, rustOSError(err)
	}
	return fi, nil
}

func rustOSError(err error) error {
	var errno syscall.Errno
	if pe, ok := err.(*os.PathError); ok {
		if en, ok := pe.Err.(syscall.Errno); ok {
			errno = en
		}
	}
	if errno != 0 {
		return ThrowRustIOError(errno)
	}
	if le, ok := err.(*os.LinkError); ok {
		if en, ok := le.Err.(syscall.Errno); ok {
			return ThrowRustIOError(en)
		}
	}
	if en, ok := err.(syscall.Errno); ok {
		return ThrowRustIOError(en)
	}
	return core.NewErrorKind(core.ErrorKindIo, err.Error())
}

// InspectEnrollmentModel validates and describes a private model file.
func InspectEnrollmentModel(path string) (EnrollmentModelDiagnostic, error) {
	fi, err := rustStat(path)
	if err != nil {
		return EnrollmentModelDiagnostic{}, core.WithContext("inspect FairPlay enrollment model", err)
	}
	if !fi.Mode().IsRegular() {
		return EnrollmentModelDiagnostic{}, core.NewError("FairPlay enrollment model is not a regular file")
	}
	if err := checkPrivatePermissions(fi.Mode(), "file"); err != nil {
		return EnrollmentModelDiagnostic{}, err
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		return EnrollmentModelDiagnostic{}, core.WithContext("read FairPlay enrollment model", rustOSError(err))
	}
	diagnostic, err := DescribeModelBytes(bytes)
	if err != nil {
		return EnrollmentModelDiagnostic{}, err
	}
	diagnostic.Path = path
	return diagnostic, nil
}

// InspectModelPath inspects a model file, or every *.bin model in a private directory.
func InspectModelPath(path string, registryRules bool) ([]EnrollmentModelDiagnostic, error) {
	fi, err := rustStat(path)
	if err != nil {
		return nil, core.WithContext("inspect FairPlay enrollment model path", err)
	}
	if !fi.IsDir() {
		d, err := InspectEnrollmentModel(path)
		if err != nil {
			return nil, err
		}
		return []EnrollmentModelDiagnostic{d}, nil
	}
	if err := checkPrivatePermissions(fi.Mode(), "directory"); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, core.WithContext("read FairPlay enrollment model directory", rustOSError(err))
	}
	var result []EnrollmentModelDiagnostic
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." {
			continue
		}
		entryPath := filepath.Join(path, name)
		dot := strings.LastIndexByte(name, '.')
		if dot < 0 || dot == 0 || !strings.EqualFold(name[dot+1:], "bin") {
			continue
		}
		link, err := os.Lstat(entryPath)
		if err != nil {
			return nil, rustOSError(err)
		}
		if registryRules && link.Mode()&os.ModeSymlink != 0 {
			return nil, core.Errorf("FairPlay enrollment model registry contains a symlink: %s", Lossy([]byte(name)))
		}
		if link.IsDir() {
			continue
		}
		if registryRules && len(result) == 256 {
			return nil, core.NewError("FairPlay enrollment model registry contains more than 256 models")
		}
		d, err := InspectEnrollmentModel(entryPath)
		if err != nil {
			return nil, err
		}
		result = append(result, d)
	}
	if len(result) == 0 {
		return nil, core.NewError("model directory contains no .bin models")
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

var _ = bytes.Equal
