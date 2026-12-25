package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"os"
	"strings"

	"iosstore/core"
)

const (
	zipSigLocal      uint32 = 0x04034b50
	zipSigCentral    uint32 = 0x02014b50
	zipSigDescriptor uint32 = 0x08074b50
	zipSigEnd        uint32 = 0x06054b50
	zipSigEnd64      uint32 = 0x06064b50
	zipSigLocator64  uint32 = 0x07064b50
	zipExtraZip64    uint16 = 1
)

func atLeastZipVersion(val uint16, minVer byte) uint16 {
	lo := byte(val)
	if minVer > lo {
		lo = minVer
	}
	return (val & 0xff00) | uint16(lo)
}

func appendZip64Extra(extra, payload []byte) ([]byte, error) {
	if len(payload) > math.MaxUint16 {
		return nil, core.NewError("ZIP64 extra field is too large")
	}
	extra = binary.LittleEndian.AppendUint16(extra, zipExtraZip64)
	extra = binary.LittleEndian.AppendUint16(extra, uint16(len(payload)))
	extra = append(extra, payload...)
	return extra, nil
}

func stripZip64Extra(extra []byte) ([]byte, error) {
	var out []byte
	rest := extra
	for len(rest) > 0 {
		if len(rest) < 4 {
			return nil, core.NewError("truncated ZIP extra field")
		}
		sz := int(binary.LittleEndian.Uint16(rest[2:4])) + 4
		if sz > len(rest) {
			return nil, core.NewError("invalid ZIP extra field length")
		}
		if binary.LittleEndian.Uint16(rest[:2]) != zipExtraZip64 {
			out = append(out, rest[:sz]...)
		}
		rest = rest[sz:]
	}
	return out, nil
}

func checkedZipLen(length int, what string) (uint16, error) {
	if length > math.MaxUint16 {
		return 0, core.NewError("out of range integral type conversion attempted").Context(what + " is too long for ZIP")
	}
	return uint16(length), nil
}

func rawCentralName(src core.RandomAccess, offset uint64) ([]byte, error) {
	var hdr [46]byte
	if err := core.ReadExactAt(src, offset, hdr[:]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(hdr[:4]) != zipSigCentral {
		return nil, core.NewError("invalid IPA ZIP central header")
	}
	return core.ReadBytesAt(src, offset+46, int(binary.LittleEndian.Uint16(hdr[28:30])))
}

type zipOutputStream struct {
	file *os.File
	pos  uint64
}

func newZipOutputStream(f *os.File) (*zipOutputStream, error) {
	pos, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, core.IOError("seek output", err)
	}
	return &zipOutputStream{file: f, pos: uint64(pos)}, nil
}

func (s *zipOutputStream) write(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	n, err := s.file.Write(data)
	if err != nil {
		return core.IOError("write output", err)
	}
	s.pos += uint64(n)
	return nil
}

func (s *zipOutputStream) writeLE16(v uint16) error {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	return s.write(b[:])
}

func (s *zipOutputStream) writeLE32(v uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return s.write(b[:])
}

func (s *zipOutputStream) writeLE64(v uint64) error {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return s.write(b[:])
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func copyZipMember(ctx context.Context, archive *core.ZipArchive, out *zipOutputStream, centralRecords *[]byte, index int) error {
	src := archive.Source()
	entry := archive.Entry(index)
	compressed := entry.CompressedSize
	uncompressed := entry.Size
	crc := entry.CRC32
	dataStart, err := archive.DataStart(index)
	if err != nil {
		return core.ToError(err).Context("locate IPA ZIP member data")
	}
	var central [46]byte
	if err := core.ReadExactAt(src, entry.CentralHeaderStart, central[:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(central[:4]) != zipSigCentral {
		return core.NewError("invalid IPA ZIP central header")
	}
	centralNameLen := int(binary.LittleEndian.Uint16(central[28:30]))
	centralExtraLen := int(binary.LittleEndian.Uint16(central[30:32]))
	commentLen := int(binary.LittleEndian.Uint16(central[32:34]))
	centralMeta, err := core.ReadBytesAt(src, entry.CentralHeaderStart+46, centralNameLen+centralExtraLen+commentLen)
	if err != nil {
		return err
	}
	name := centralMeta[:centralNameLen]

	var local [30]byte
	if err := core.ReadExactAt(src, entry.HeaderStart, local[:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(local[:4]) != zipSigLocal {
		return core.NewError("invalid IPA ZIP local header")
	}
	localNameLen := int(binary.LittleEndian.Uint16(local[26:28]))
	localExtraLen := int(binary.LittleEndian.Uint16(local[28:30]))
	localMeta, err := core.ReadBytesAt(src, entry.HeaderStart+30, localNameLen+localExtraLen)
	if err != nil {
		return err
	}
	if !bytes.Equal(localMeta[:localNameLen], name) {
		return core.NewError("IPA ZIP local name mismatch")
	}
	if entry.HeaderStart+30+uint64(len(localMeta)) != dataStart {
		return core.NewError("IPA ZIP data offset mismatch")
	}

	dir := len(name) > 0 && name[len(name)-1] == '/'
	method := binary.LittleEndian.Uint16(central[10:12])
	isStored := method == 0 || dir
	isDeflated := method == 8 && !dir
	flags := binary.LittleEndian.Uint16(central[8:10])
	if (flags & 1) != 0 {
		return core.NewError("ZIP-encrypted IPA members are unsupported")
	}
	if isStored {
		flags &^= 8
	} else if isDeflated {
		flags |= 8
	}
	usesDesc := (flags & 8) != 0
	binary.LittleEndian.PutUint16(local[6:8], flags)
	binary.LittleEndian.PutUint16(central[8:10], flags)

	largeSize := compressed >= math.MaxUint32 || uncompressed >= math.MaxUint32
	localExtra, err := stripZip64Extra(localMeta[localNameLen:])
	if err != nil {
		return err
	}
	if largeSize {
		var sizes [16]byte
		if !usesDesc {
			binary.LittleEndian.PutUint64(sizes[:8], uncompressed)
			binary.LittleEndian.PutUint64(sizes[8:], compressed)
		}
		localExtra, err = appendZip64Extra(localExtra, sizes[:])
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint16(local[4:6], atLeastZipVersion(binary.LittleEndian.Uint16(local[4:6]), 45))
	}
	leLen, err := checkedZipLen(len(localExtra), "local extra")
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint16(local[28:30], leLen)
	if usesDesc {
		binary.LittleEndian.PutUint32(local[14:18], 0)
		if largeSize {
			binary.LittleEndian.PutUint32(local[18:22], math.MaxUint32)
			binary.LittleEndian.PutUint32(local[22:26], math.MaxUint32)
		} else {
			binary.LittleEndian.PutUint32(local[18:22], 0)
			binary.LittleEndian.PutUint32(local[22:26], 0)
		}
	} else {
		binary.LittleEndian.PutUint32(local[14:18], crc)
		binary.LittleEndian.PutUint32(local[18:22], uint32(minU64(compressed, math.MaxUint32)))
		binary.LittleEndian.PutUint32(local[22:26], uint32(minU64(uncompressed, math.MaxUint32)))
	}

	offset := out.pos
	if err := out.write(local[:]); err != nil {
		return err
	}
	if err := out.write(name); err != nil {
		return err
	}
	if err := out.write(localExtra); err != nil {
		return err
	}
	buf := make([]byte, 64*1024)
	var copied uint64
	for copied < compressed {
		if err := core.CheckOp(ctx); err != nil {
			return err
		}
		want := int(minU64(uint64(len(buf)), compressed-copied))
		n, err := src.ReadAt(dataStart+copied, buf[:want])
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
		if err := out.write(buf[:n]); err != nil {
			return err
		}
		copied += uint64(n)
	}
	if copied != compressed {
		return core.NewError("truncated IPA ZIP member")
	}
	if usesDesc {
		if err := out.writeLE32(zipSigDescriptor); err != nil {
			return err
		}
		if err := out.writeLE32(crc); err != nil {
			return err
		}
		if largeSize {
			if err := out.writeLE64(compressed); err != nil {
				return err
			}
			if err := out.writeLE64(uncompressed); err != nil {
				return err
			}
		} else {
			if err := out.writeLE32(uint32(compressed)); err != nil {
				return err
			}
			if err := out.writeLE32(uint32(uncompressed)); err != nil {
				return err
			}
		}
	}

	centralExtra, err := stripZip64Extra(centralMeta[centralNameLen : centralNameLen+centralExtraLen])
	if err != nil {
		return err
	}
	var zip64 []byte
	if uncompressed >= math.MaxUint32 {
		zip64 = binary.LittleEndian.AppendUint64(zip64, uncompressed)
	}
	if compressed >= math.MaxUint32 {
		zip64 = binary.LittleEndian.AppendUint64(zip64, compressed)
	}
	if offset >= math.MaxUint32 {
		zip64 = binary.LittleEndian.AppendUint64(zip64, offset)
	}
	if len(zip64) > 0 {
		centralExtra, err = appendZip64Extra(centralExtra, zip64)
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint16(central[6:8], atLeastZipVersion(binary.LittleEndian.Uint16(central[6:8]), 45))
		binary.LittleEndian.PutUint16(central[4:6], atLeastZipVersion(binary.LittleEndian.Uint16(central[4:6]), 45))
	}
	ceLen, err := checkedZipLen(len(centralExtra), "central extra")
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint16(central[30:32], ceLen)
	binary.LittleEndian.PutUint32(central[16:20], crc)
	binary.LittleEndian.PutUint32(central[20:24], uint32(minU64(compressed, math.MaxUint32)))
	binary.LittleEndian.PutUint32(central[24:28], uint32(minU64(uncompressed, math.MaxUint32)))
	binary.LittleEndian.PutUint32(central[42:46], uint32(minU64(offset, math.MaxUint32)))
	*centralRecords = append(*centralRecords, central[:]...)
	*centralRecords = append(*centralRecords, name...)
	*centralRecords = append(*centralRecords, centralExtra...)
	*centralRecords = append(*centralRecords, centralMeta[centralNameLen+centralExtraLen:]...)
	return nil
}

// RepackIPA 使用源 ZIP 与替换成员 ZIP 重建新的 IPA ZIP 文件。
func RepackIPA(ctx context.Context, sourcePath, replacementsPath string, outputFile *os.File) error {
	source, err := core.OpenZipFile(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	replacements, err := core.OpenZipFile(replacementsPath)
	if err != nil {
		return err
	}
	defer replacements.Close()

	replacementNames := make(map[string]struct{}, replacements.Len())
	for i := 0; i < replacements.Len(); i++ {
		name, err := rawCentralName(replacements.Source(), replacements.Entry(i).CentralHeaderStart)
		if err != nil {
			return err
		}
		replacementNames[string(name)] = struct{}{}
	}
	out, err := newZipOutputStream(outputFile)
	if err != nil {
		return err
	}
	var centralRecords []byte
	var count uint64
	for i := 0; i < source.Len(); i++ {
		name, err := rawCentralName(source.Source(), source.Entry(i).CentralHeaderStart)
		if err != nil {
			return err
		}
		if _, replaced := replacementNames[string(name)]; replaced {
			continue
		}
		if err := copyZipMember(ctx, source, out, &centralRecords, i); err != nil {
			return err
		}
		count++
	}
	for i := 0; i < replacements.Len(); i++ {
		if err := copyZipMember(ctx, replacements, out, &centralRecords, i); err != nil {
			return err
		}
		count++
	}
	centralOffset := out.pos
	if err := out.write(centralRecords); err != nil {
		return err
	}
	centralSize := uint64(len(centralRecords))
	comment := source.ArchiveComment()
	commentLen, err := checkedZipLen(len(comment), "archive comment")
	if err != nil {
		return err
	}
	needsZip64 := count >= math.MaxUint16 || centralSize >= math.MaxUint32 || centralOffset >= math.MaxUint32
	if needsZip64 {
		end64Offset := out.pos
		if err := out.writeLE32(zipSigEnd64); err != nil {
			return err
		}
		if err := out.writeLE64(44); err != nil {
			return err
		}
		if err := out.writeLE16(45); err != nil {
			return err
		}
		if err := out.writeLE16(45); err != nil {
			return err
		}
		if err := out.writeLE32(0); err != nil {
			return err
		}
		if err := out.writeLE32(0); err != nil {
			return err
		}
		if err := out.writeLE64(count); err != nil {
			return err
		}
		if err := out.writeLE64(count); err != nil {
			return err
		}
		if err := out.writeLE64(centralSize); err != nil {
			return err
		}
		if err := out.writeLE64(centralOffset); err != nil {
			return err
		}
		if err := out.writeLE32(zipSigLocator64); err != nil {
			return err
		}
		if err := out.writeLE32(0); err != nil {
			return err
		}
		if err := out.writeLE64(end64Offset); err != nil {
			return err
		}
		if err := out.writeLE32(1); err != nil {
			return err
		}
	}
	if err := out.writeLE32(zipSigEnd); err != nil {
		return err
	}
	if err := out.writeLE16(0); err != nil {
		return err
	}
	if err := out.writeLE16(0); err != nil {
		return err
	}
	if err := out.writeLE16(uint16(minU64(count, math.MaxUint16))); err != nil {
		return err
	}
	if err := out.writeLE16(uint16(minU64(count, math.MaxUint16))); err != nil {
		return err
	}
	if err := out.writeLE32(uint32(minU64(centralSize, math.MaxUint32))); err != nil {
		return err
	}
	if err := out.writeLE32(uint32(minU64(centralOffset, math.MaxUint32))); err != nil {
		return err
	}
	if err := out.writeLE16(commentLen); err != nil {
		return err
	}
	return out.write(comment)
}

// ValidateIPAPlatform 校验下载的 IPA 是否声明支持目标平台。
func ValidateIPAPlatform(p string, platform Platform) error {
	var expected string
	switch platform {
	case PlatformIPhone, PlatformIPad:
		expected = "iPhoneOS"
	case PlatformAppleTV:
		expected = "AppleTVOS"
	case PlatformWatchOS:
		expected = "WatchOS"
	case PlatformVisionOS:
		expected = "XROS"
	default:
		return nil
	}
	if !core.FileExists(p) {
		return core.IOErrorCode("open "+p, 2).Context("open IPA " + p)
	}
	archive, err := core.OpenZipFile(p)
	if err != nil {
		return core.ToError(err).Context("open IPA ZIP")
	}
	defer archive.Close()
	for i := 0; i < archive.Len(); i++ {
		entry := archive.Entry(i)
		entryName := core.UTF8Lossy(string(entry.Name))
		parts := strings.Split(entryName, "/")
		if len(parts) != 3 || parts[0] != "Payload" || !strings.HasSuffix(parts[1], ".app") || parts[2] != "Info.plist" {
			continue
		}
		data, err := archive.Read(i, -1)
		if err != nil {
			return core.ToError(err).Context("read IPA Info.plist")
		}
		info, err := core.ParsePlist(data)
		if err != nil {
			return core.ToError(err).Context("decode IPA Info.plist")
		}
		if info.Type() != core.PlistDictType {
			return core.NewError("IPA Info.plist is not a dictionary")
		}
		declared, ok := plistGet(info, "CFBundleSupportedPlatforms")
		if !ok && expected == "iPhoneOS" {
			return nil
		}
		if ok && declared.Type() == core.PlistArrayType {
			for _, item := range plistArr(declared) {
				if s, isStr := item.AsString(); isStr && s == expected {
					return nil
				}
			}
		}
	}
	return core.Errorf("downloaded package does not declare %s support", expected)
}
