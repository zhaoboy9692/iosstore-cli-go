package fairplay

import (
	"fmt"
	"math"

	"iosstore/core"
)

const (
	mhMagic32   = 0xfeedface
	mhMagic64   = 0xfeedfacf
	mhCigam32   = 0xcefaedfe
	mhCigam64   = 0xcffaedfe
	fatMagic32  = 0xcafebabe
	fatCigam32  = 0xbebafeca
	fatMagic64  = 0xcafebabf
	fatCigam64  = 0xbfbafeca
	cpuARM      = 0x0c
	cpuARM64    = 0x0100000c
	cpuARM6432  = 0x0200000c
	maxIntValue = int(^uint(0) >> 1)
)

// FileRange is a file offset and size.
type FileRange struct {
	Offset int
	Size   int
}

// MachOLayout describes relevant load commands of a thin Mach-O.
type MachOLayout struct {
	CPUType          uint32
	CPUSubtype       uint32
	CryptOffset      int
	CryptSize        int
	CryptID          uint32
	CryptIDOffset    int
	SignatureOffset  int
	SignatureSize    int
	InstructionRanges []FileRange
}

// MachOSlice is one architecture slice in a Mach-O file.
type MachOSlice struct {
	Offset int
	Size   int
	Layout MachOLayout
}

func l32(b []byte, o int) uint32 { return core.LE32(b[o:]) }
func b32(b []byte, o int) uint32 { return core.BE32(b[o:]) }
func l64(b []byte, o int) uint64 { return core.LE64(b[o:]) }
func b64(b []byte, o int) uint64 { return core.BE64(b[o:]) }

func isThinMagic(magic uint32) bool {
	return magic == mhMagic32 || magic == mhMagic64 || magic == mhCigam32 || magic == mhCigam64
}

func isFatMagic(magic uint32) bool {
	return magic == fatMagic32 || magic == fatCigam32 || magic == fatMagic64 || magic == fatCigam64
}

func parseThin(bytes []byte, totalSize int) (MachOLayout, error) {
	if len(bytes) < 4 {
		return MachOLayout{}, core.NewError("Mach-O header is truncated")
	}
	magic := l32(bytes, 0)
	var headerSize int
	switch magic {
	case mhMagic32:
		headerSize = 28
	case mhMagic64:
		headerSize = 32
	case mhCigam32, mhCigam64:
		return MachOLayout{}, core.NewError("big-endian thin Mach-O is unsupported")
	default:
		return MachOLayout{}, core.NewError("expected thin little-endian Mach-O")
	}
	if len(bytes) < headerSize {
		return MachOLayout{}, core.NewError("Mach-O header is truncated")
	}
	commandCount := int(l32(bytes, 16))
	commandBytes := int(l32(bytes, 20))
	commandsEnd, ok := checkedAdd(headerSize, commandBytes)
	if !ok {
		return MachOLayout{}, core.NewError("Mach-O load-command size overflow")
	}
	if commandsEnd > len(bytes) || commandCount > commandBytes/8 {
		return MachOLayout{}, core.NewError("Mach-O load commands are truncated or inconsistent")
	}
	var layout MachOLayout
	layout.CPUType = l32(bytes, 4)
	layout.CPUSubtype = l32(bytes, 8)
	cursor := headerSize
	encryption := false
	signature := false
	for commandIndex := 0; commandIndex < commandCount; commandIndex++ {
		if commandsEnd-cursor < 8 {
			return MachOLayout{}, core.NewError("Mach-O load command header is truncated")
		}
		command := l32(bytes, cursor)
		size := int(l32(bytes, cursor+4))
		if size < 8 || size > commandsEnd-cursor {
			return MachOLayout{}, core.NewError("Mach-O load command has invalid size")
		}
		if command == 0x01 || command == 0x19 {
			is64 := command == 0x19
			header := 56
			sectionSize := 68
			countOffset := 48
			fileOffset := 40
			byteSize := 36
			flagsOffset := 56
			if is64 {
				header, sectionSize, countOffset, fileOffset, byteSize, flagsOffset = 72, 80, 64, 48, 40, 64
			}
			if size < header {
				return MachOLayout{}, core.NewError("Mach-O segment command is truncated")
			}
			count := int(l32(bytes, cursor+countOffset))
			if count > (size-header)/sectionSize || header+count*sectionSize != size {
				return MachOLayout{}, core.NewError("Mach-O segment section table is invalid")
			}
			for index := 0; index < count; index++ {
				section := bytes[cursor+header+index*sectionSize : cursor+header+(index+1)*sectionSize]
				if (l32(section, flagsOffset) & (0x80000000 | 0x400)) == 0 {
					continue
				}
				offset := int(l32(section, fileOffset))
				var length64 uint64
				if is64 {
					length64 = l64(section, byteSize)
				} else {
					length64 = uint64(l32(section, byteSize))
				}
				if length64 > uint64(maxIntValue) {
					return MachOLayout{}, core.NewError("Mach-O instruction section exceeds platform")
				}
				length := int(length64)
				if length == 0 {
					continue
				}
				end, ok := checkedAdd(offset, length)
				if !ok {
					return MachOLayout{}, core.NewError("Mach-O instruction section range overflow")
				}
				if end > totalSize {
					return MachOLayout{}, core.NewError("Mach-O instruction section exceeds file")
				}
				for _, previous := range layout.InstructionRanges {
					if offset < previous.Offset+previous.Size && previous.Offset < end {
						return MachOLayout{}, core.NewError("Mach-O instruction sections overlap")
					}
				}
				layout.InstructionRanges = append(layout.InstructionRanges, FileRange{Offset: offset, Size: length})
			}
		} else if command == 0x21 || command == 0x2c {
			minimum := 20
			if command == 0x2c {
				minimum = 24
			}
			if size < minimum || encryption {
				return MachOLayout{}, core.NewError("Mach-O encryption command is invalid")
			}
			layout.CryptOffset = int(l32(bytes, cursor+8))
			layout.CryptSize = int(l32(bytes, cursor+12))
			layout.CryptID = l32(bytes, cursor+16)
			layout.CryptIDOffset = cursor + 16
			encryption = true
		} else if command == 0x1d {
			if size < 16 || signature {
				return MachOLayout{}, core.NewError("Mach-O code-signature command is invalid")
			}
			layout.SignatureOffset = int(l32(bytes, cursor+8))
			layout.SignatureSize = int(l32(bytes, cursor+12))
			signature = true
		}
		cursor += size
	}
	if cursor != commandsEnd {
		return MachOLayout{}, core.NewError("Mach-O load commands do not fill header")
	}
	if !encryption || layout.CryptID == 0 {
		return layout, nil
	}
	if layout.CryptID != 1 ||
		(magic == mhMagic32 && layout.CPUType != cpuARM && layout.CPUType != cpuARM6432) ||
		(magic == mhMagic64 && layout.CPUType != cpuARM64) {
		return MachOLayout{}, core.NewError("unsupported encrypted Mach-O architecture or cryptid")
	}
	if !signature {
		return MachOLayout{}, core.NewError("Mach-O has no code-signature command")
	}
	cryptEnd, ok := checkedAdd(layout.CryptOffset, layout.CryptSize)
	if !ok {
		return MachOLayout{}, core.NewError("Mach-O encrypted range overflow")
	}
	signatureEnd, ok := checkedAdd(layout.SignatureOffset, layout.SignatureSize)
	if !ok {
		return MachOLayout{}, core.NewError("Mach-O signature range overflow")
	}
	if cryptEnd > totalSize || signatureEnd > totalSize {
		return MachOLayout{}, core.NewError("Mach-O range exceeds file")
	}
	if layout.CryptSize == 0 || layout.CryptSize%PageBytes != 0 || layout.CryptOffset%PageBytes != 0 {
		return MachOLayout{}, core.NewError("Mach-O encrypted range must be nonempty and 4 KiB aligned")
	}
	if layout.CryptOffset < commandsEnd || cryptEnd > layout.SignatureOffset {
		return MachOLayout{}, core.NewError("Mach-O encrypted range overlaps headers or signature")
	}
	return layout, nil
}

// IsMachO reports whether bytes start with a Mach-O or universal magic.
func IsMachO(bytes []byte) bool {
	if len(bytes) < 4 {
		return false
	}
	return isThinMagic(l32(bytes, 0)) || isFatMagic(b32(bytes, 0))
}

// ParseMachOSlices parses and validates every slice of a Mach-O image.
func ParseMachOSlices(bytes []byte) ([]MachOSlice, error) {
	if len(bytes) < 4 {
		return nil, core.NewError("Mach-O header is truncated")
	}
	if isThinMagic(l32(bytes, 0)) {
		layout, err := parseThin(bytes, len(bytes))
		if err != nil {
			return nil, err
		}
		return []MachOSlice{{Offset: 0, Size: len(bytes), Layout: layout}}, nil
	}
	magic := b32(bytes, 0)
	if !isFatMagic(magic) {
		return nil, core.NewError("expected Mach-O image")
	}
	if len(bytes) < 8 {
		return nil, core.NewError("universal Mach-O header is truncated")
	}
	little := magic == fatCigam32 || magic == fatCigam64
	is64 := magic == fatMagic64 || magic == fatCigam64
	entrySize := 20
	if is64 {
		entrySize = 32
	}
	read32 := func(blob []byte, offset int) uint32 {
		if little {
			return l32(blob, offset)
		}
		return b32(blob, offset)
	}
	read64 := func(blob []byte, offset int) uint64 {
		if little {
			return l64(blob, offset)
		}
		return b64(blob, offset)
	}
	count := int(read32(bytes, 4))
	if count == 0 || count > 32 || count > (len(bytes)-8)/entrySize {
		return nil, core.NewError("universal Mach-O architecture count is invalid")
	}
	tableEnd := 8 + count*entrySize
	var slices []MachOSlice
	for index := 0; index < count; index++ {
		entry := bytes[8+index*entrySize : 8+(index+1)*entrySize]
		cpuType := read32(entry, 0)
		cpuSubtype := read32(entry, 4)
		var offset64, size64 uint64
		if is64 {
			offset64 = read64(entry, 8)
			size64 = read64(entry, 16)
		} else {
			offset64 = uint64(read32(entry, 8))
			size64 = uint64(read32(entry, 12))
		}
		alignOffset := 16
		if is64 {
			alignOffset = 24
		}
		align := read32(entry, alignOffset)
		if offset64 > uint64(maxIntValue) {
			return nil, core.NewError("Mach-O slice offset exceeds platform")
		}
		if size64 > uint64(maxIntValue) {
			return nil, core.NewError("Mach-O slice size exceeds platform")
		}
		offset := int(offset64)
		size := int(size64)
		end, ok := checkedAdd(offset, size)
		if !ok {
			return nil, core.NewError("Mach-O slice range overflow")
		}
		if size == 0 || offset < tableEnd || end > len(bytes) {
			return nil, core.Errorf("universal Mach-O architecture %d has invalid bounds", index)
		}
		if align > 63 || (uint64(offset)&((uint64(1)<<align)-1)) != 0 {
			return nil, core.Errorf("universal Mach-O architecture %d is misaligned", index)
		}
		for _, previous := range slices {
			if offset < previous.Offset+previous.Size && previous.Offset < end {
				return nil, core.NewError("universal Mach-O architectures overlap")
			}
		}
		layout, err := parseThin(bytes[offset:offset+size], size)
		if err != nil {
			return nil, core.WithContext(fmt.Sprintf("universal Mach-O architecture %d", index), err)
		}
		if layout.CPUType != cpuType || layout.CPUSubtype != cpuSubtype {
			return nil, core.Errorf("universal Mach-O architecture %d does not match its slice", index)
		}
		slices = append(slices, MachOSlice{Offset: offset, Size: size, Layout: layout})
	}
	return slices, nil
}

// ParseMachOSlicesProbe inspects a thin Mach-O from its load commands without
// its encrypted pages; universal images must be complete.
func ParseMachOSlicesProbe(bytes []byte, totalSize int) ([]MachOSlice, error) {
	if len(bytes) < 4 {
		return nil, core.NewError("Mach-O header is truncated")
	}
	if len(bytes) > totalSize {
		return nil, core.NewError("Mach-O probe exceeds file")
	}
	if isThinMagic(l32(bytes, 0)) {
		layout, err := parseThin(bytes, totalSize)
		if err != nil {
			return nil, err
		}
		return []MachOSlice{{Offset: 0, Size: totalSize, Layout: layout}}, nil
	}
	if len(bytes) != totalSize {
		return nil, core.NewError("universal Mach-O must be read completely")
	}
	return ParseMachOSlices(bytes)
}

var _ = math.MaxInt
