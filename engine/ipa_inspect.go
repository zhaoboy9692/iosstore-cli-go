package engine

import (
	"io"
	"math"
	"sort"
	"strings"

	"iosstore/core"
)

const (
	lcEncryptionInfo   uint32 = 0x21
	lcEncryptionInfo64 uint32 = 0x2c
	sliceHeaderSize           = 64 * 1024
	maxInspectImages          = 1024
	maxInfoPlistBytes         = 8 << 20
)

func archName(cpu uint32) string {
	switch cpu {
	case 0x0100000c:
		return "arm64"
	case 0x0200000c:
		return "arm64_32"
	case 12:
		return "armv7"
	case 0x01000007:
		return "x86_64"
	default:
		return "other"
	}
}

func readFull(r io.Reader, buf []byte) int {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		if n > 0 {
			total += n
		}
		if err != nil {
			break
		}
	}
	return total
}

func skipBytes(r io.Reader, n uint64) error {
	if n == 0 {
		return nil
	}
	if n > math.MaxInt64 {
		return io.EOF
	}
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

func sliceState(header []byte, hasFatCPU bool, fatCPU uint32) (core.JSON, error) {
	if len(header) < 28 {
		return core.JSON{}, core.NewError("Mach-O header is truncated")
	}
	magic := core.LE32(header)
	var wide bool
	switch magic {
	case 0xfeedfacf:
		wide = true
	case 0xfeedface:
		wide = false
	default:
		return core.JSON{}, core.NewError("not a Mach-O slice")
	}
	cpu := core.LE32(header[4:])
	commands := int(core.LE32(header[16:]))
	if commands > 4096 {
		commands = 4096
	}
	offset := 28
	if wide {
		offset = 32
	}
	var cryptID core.JSON = core.JSONNullValue()
	for i := 0; i < commands; i++ {
		if offset < 0 || offset+8 > len(header) {
			break
		}
		command := core.LE32(header[offset:])
		size := uint64(core.LE32(header[offset+4:]))
		if size < 8 {
			break
		}
		if (command == lcEncryptionInfo || command == lcEncryptionInfo64) && offset+20 <= len(header) {
			cryptID = core.JSONUIntValue(uint64(core.LE32(header[offset+16:])))
			break
		}
		if size > uint64(len(header)-offset) {
			break
		}
		offset += int(size)
	}
	selected := cpu
	if hasFatCPU {
		selected = fatCPU
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "cpuType", Value: core.JSONUIntValue(uint64(selected))},
		core.JSONMember{Key: "arch", Value: core.JSONStringValue(archName(selected))},
		core.JSONMember{Key: "cryptid", Value: cryptID},
	), nil
}

type fatSlice struct {
	offset uint64
	cpu    uint32
}

// inspectCryptID 流式检查 Mach-O / Fat Mach-O 各切片的 cryptid。
func inspectCryptID(entry io.Reader) (core.JSON, error) {
	head := make([]byte, 4096)
	n := readFull(entry, head)
	head = head[:n]
	if len(head) < 8 {
		return core.JSON{}, core.NewError("executable is too short")
	}
	magicBE := core.BE32(head)
	slices := make(core.JSONArray, 0)

	if magicBE == 0xcafebabe || magicBE == 0xcafebabf {
		wide := magicBE == 0xcafebabf
		count := int(core.BE32(head[4:]))
		if count > 16 {
			count = 16
		}
		stride := 20
		if wide {
			stride = 32
		}
		offsets := make([]fatSlice, 0, count)
		for index := 0; index < count; index++ {
			base := 8 + index*stride
			if base+stride > len(head) {
				break
			}
			cpu := core.BE32(head[base:])
			var offset uint64
			if wide {
				offset = core.BE64(head[base+8:])
			} else {
				offset = uint64(core.BE32(head[base+8:]))
			}
			offsets = append(offsets, fatSlice{offset: offset, cpu: cpu})
		}
		sort.SliceStable(offsets, func(i, j int) bool {
			if offsets[i].offset != offsets[j].offset {
				return offsets[i].offset < offsets[j].offset
			}
			return offsets[i].cpu < offsets[j].cpu
		})

		position := uint64(len(head))
		buffered := head
		bufferedStart := uint64(0)
		for _, sl := range offsets {
			if sl.offset < bufferedStart {
				continue
			}
			var header []byte
			if sl.offset < position {
				inBuf := int(sl.offset - bufferedStart)
				take := len(buffered) - inBuf
				if take > sliceHeaderSize {
					take = sliceHeaderSize
				}
				header = make([]byte, take)
				copy(header, buffered[inBuf:inBuf+take])
				if len(header) < sliceHeaderSize {
					need := sliceHeaderSize - len(header)
					oldSize := len(header)
					grown := make([]byte, oldSize+need)
					copy(grown, header)
					got := readFull(entry, grown[oldSize:])
					header = grown[:oldSize+got]
					position += uint64(got)
					buffered = header
					bufferedStart = sl.offset
				}
			} else {
				if err := skipBytes(entry, sl.offset-position); err != nil {
					return core.JSON{}, core.NewError("Mach-O slice offset is out of range")
				}
				header = make([]byte, sliceHeaderSize)
				got := readFull(entry, header)
				header = header[:got]
				position = sl.offset + uint64(got)
				buffered = header
				bufferedStart = sl.offset
			}
			state, err := sliceState(header, true, sl.cpu)
			if err != nil {
				return core.JSON{}, err
			}
			slices = append(slices, state)
		}
	} else {
		header := make([]byte, len(head))
		copy(header, head)
		if len(header) == 4096 {
			more := make([]byte, sliceHeaderSize-4096)
			got := readFull(entry, more)
			header = append(header, more[:got]...)
		}
		state, err := sliceState(header, false, 0)
		if err != nil {
			return core.JSON{}, err
		}
		slices = append(slices, state)
	}

	encrypted := false
	for _, sl := range slices {
		if cid := sl.Get("cryptid"); cid != nil {
			if id, ok := cid.AsU64(); ok && id != 0 {
				encrypted = true
			}
		}
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "encrypted", Value: core.JSONBoolValue(encrypted)},
		core.JSONMember{Key: "slices", Value: core.JSONArrayValue(slices...)},
	), nil
}

func readInfoPlist(archive *core.ZipArchive, name string) (core.Plist, bool) {
	idx, ok := archive.Find(name)
	if !ok {
		return core.Plist{}, false
	}
	data, err := archive.Read(idx, maxInfoPlistBytes)
	if err != nil {
		return core.Plist{}, false
	}
	plist, err := core.ParsePlist(data)
	if err != nil {
		return core.Plist{}, false
	}
	if _, ok := plist.AsDict(); !ok {
		return core.Plist{}, false
	}
	return plist, true
}

// InspectIPA 检查 IPA 的顶层元数据及所有 Mach-O 镜像的 FairPlay 加密状态。
func InspectIPA(path string) (core.JSON, error) {
	archive, err := core.OpenZipFile(path)
	if err != nil {
		return core.JSON{}, core.WithContext("open "+path, err)
	}
	defer archive.Close()

	var appDir string
	for _, entry := range archive.Entries() {
		parts := core.SplitN(entry.Name, '/', 3)
		if len(parts) == 3 && parts[0] == "Payload" && len(parts[1]) > 4 && strings.HasSuffix(parts[1], ".app") {
			appDir = "Payload/" + parts[1] + "/"
			break
		}
	}
	if appDir == "" {
		return core.JSON{}, core.NewError("not an IPA: no Payload/*.app bundle")
	}

	info, hasInfo := readInfoPlist(archive, appDir+"Info.plist")
	textField := func(key string) core.JSON {
		if !hasInfo {
			return core.JSONNullValue()
		}
		v := info.Get(key)
		if v == nil {
			return core.JSONNullValue()
		}
		if s, ok := v.AsString(); ok {
			return core.JSONStringValue(s)
		}
		return core.JSONNullValue()
	}

	executable := textField("CFBundleExecutable")
	encryption := core.JSONNullValue()
	mainIndex := -1
	mainOK := false
	if execName, ok := executable.AsString(); ok {
		if idx, found := archive.Find(appDir + execName); found {
			mainIndex = idx
			reader, err := archive.Open(idx)
			if err != nil {
				encryption = core.JSONObjectValue(
					core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(err).Full())},
				)
			} else {
				state, cerr := inspectCryptID(reader)
				_ = reader.Close()
				if cerr != nil {
					encryption = core.JSONObjectValue(
						core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(cerr).Full())},
					)
				} else {
					encryption = state
					mainOK = true
				}
			}
		}
	}

	images := uint64(0)
	candidates := 0
	hasSinf := false
	encryptedImages := make(core.JSONArray, 0)
	for index := 0; index < archive.Len(); index++ {
		entry := archive.Entry(index)
		name := entry.Name
		if !strings.HasPrefix(name, appDir) {
			continue
		}
		if strings.HasSuffix(name, ".sinf") {
			hasSinf = true
		}
		if candidates >= maxInspectImages {
			continue
		}
		relative := name[len(appDir):]
		slash := strings.LastIndexByte(relative, '/')
		leaf := relative
		if slash >= 0 {
			leaf = relative[slash+1:]
		}
		if strings.HasSuffix(name, "/") ||
			strings.Contains(relative, "_CodeSignature/") ||
			leaf == "" ||
			(strings.Contains(leaf, ".") && !strings.HasSuffix(leaf, ".dylib")) {
			continue
		}
		candidates++
		if entry.Size < 4096 {
			continue
		}
		var state core.JSON
		if mainIndex >= 0 && index == mainIndex {
			if !mainOK {
				continue
			}
			state = encryption
		} else {
			reader, err := archive.Open(index)
			if err != nil {
				continue
			}
			var cerr error
			state, cerr = inspectCryptID(reader)
			_ = reader.Close()
			if cerr != nil {
				continue
			}
		}
		images++
		if enc := state.Get("encrypted"); enc != nil {
			if b, ok := enc.AsBool(); ok && b {
				encryptedImages = append(encryptedImages, core.JSONStringValue(relative))
			}
		}
	}

	var mainEncrypted bool
	hasMainEncrypted := false
	if enc := encryption.Get("encrypted"); enc != nil {
		if b, ok := enc.AsBool(); ok {
			mainEncrypted = b
			hasMainEncrypted = true
		}
	}

	encrypted := core.JSONNullValue()
	if images > 0 {
		encrypted = core.JSONBoolValue(len(encryptedImages) > 0 || mainEncrypted)
	} else if hasMainEncrypted {
		encrypted = core.JSONBoolValue(mainEncrypted)
	}

	_, hasMetadata := archive.Find("iTunesMetadata.plist")
	name := textField("CFBundleDisplayName")
	if name.IsNull() {
		name = textField("CFBundleName")
	}
	bundleDirectory := appDir[len("Payload/"):]
	bundleDirectory = strings.TrimSuffix(bundleDirectory, "/")

	return core.JSONObjectValue(
		core.JSONMember{Key: "bundleId", Value: textField("CFBundleIdentifier")},
		core.JSONMember{Key: "name", Value: name},
		core.JSONMember{Key: "shortVersion", Value: textField("CFBundleShortVersionString")},
		core.JSONMember{Key: "buildVersion", Value: textField("CFBundleVersion")},
		core.JSONMember{Key: "minimumOsVersion", Value: textField("MinimumOSVersion")},
		core.JSONMember{Key: "executable", Value: executable},
		core.JSONMember{Key: "bundleDirectory", Value: core.JSONStringValue(bundleDirectory)},
		core.JSONMember{Key: "encryption", Value: encryption},
		core.JSONMember{Key: "encrypted", Value: encrypted},
		core.JSONMember{Key: "machOImages", Value: core.JSONUIntValue(images)},
		core.JSONMember{Key: "encryptedImages", Value: core.JSONArrayValue(encryptedImages...)},
		core.JSONMember{Key: "hasSinf", Value: core.JSONBoolValue(hasSinf)},
		core.JSONMember{Key: "hasItunesMetadata", Value: core.JSONBoolValue(hasMetadata)},
	), nil
}
