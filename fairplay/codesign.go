package fairplay

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"

	"iosstore/core"
)

const (
	kEmbeddedSignature = 0xfade0cc0
	kCodeDirectory     = 0xfade0c02
)

// CodeDirectoryAudit reports source/signature hash coverage for one CodeDirectory.
type CodeDirectoryAudit struct {
	HashType     uint8
	HashSize     int
	PageSize     int
	FirstSlot    int
	SlotCount    int
	MatchedSlots int
}

// ToJSON renders the audit report with the original field names/order.
func (a CodeDirectoryAudit) ToJSON() core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "hash_type", Value: core.JSONUIntValue(uint64(a.HashType))},
		core.JSONMember{Key: "hash_size", Value: core.JSONUIntValue(uint64(a.HashSize))},
		core.JSONMember{Key: "page_size", Value: core.JSONUIntValue(uint64(a.PageSize))},
		core.JSONMember{Key: "first_slot", Value: core.JSONUIntValue(uint64(a.FirstSlot))},
		core.JSONMember{Key: "slot_count", Value: core.JSONUIntValue(uint64(a.SlotCount))},
		core.JSONMember{Key: "matched_slots", Value: core.JSONUIntValue(uint64(a.MatchedSlots))},
	)
}

// HashCodePage computes SHA-1 / SHA-256 / SHA-384 of a code page by CodeDirectory hash type.
func HashCodePage(hashType uint8, data []byte) ([]byte, error) {
	switch hashType {
	case 1:
		d := sha1.Sum(data)
		return d[:], nil
	case 2, 3:
		d := sha256.Sum256(data)
		return d[:], nil
	case 4:
		d := SHA384(data)
		return d[:], nil
	default:
		return nil, core.Errorf("unsupported CodeDirectory hash type %d", hashType)
	}
}

// SHA384 returns the 48-byte SHA-384 digest of data.
func SHA384(data []byte) [48]byte {
	return sha512.Sum384(data)
}

func matchCodePage(hashType uint8, data, expected []byte, hashSize int) (bool, error) {
	var digest []byte
	switch hashType {
	case 1:
		d := sha1.Sum(data)
		digest = d[:]
	case 2, 3:
		d := sha256.Sum256(data)
		digest = d[:]
	case 4:
		d := sha512.Sum384(data)
		digest = d[:]
	default:
		return false, core.Errorf("unsupported CodeDirectory hash type %d", hashType)
	}
	if len(expected) < hashSize || hashSize > len(digest) {
		return false, nil
	}
	return bytes.Equal(digest[:hashSize], expected[:hashSize]), nil
}

func auditDirectories(executable []byte, layout MachOLayout, preEncryption bool) ([]CodeDirectoryAudit, error) {
	signatureEnd, ok := checkedAdd(layout.SignatureOffset, layout.SignatureSize)
	if !ok {
		return nil, core.NewError("invalid Mach-O signature range")
	}
	cryptEnd, ok := checkedAdd(layout.CryptOffset, layout.CryptSize)
	if !ok {
		return nil, core.NewError("invalid Mach-O encrypted range")
	}
	if signatureEnd > len(executable) || cryptEnd > len(executable) || layout.CryptSize == 0 {
		return nil, core.NewError("invalid Mach-O audit ranges")
	}
	signature := executable[layout.SignatureOffset : layout.SignatureOffset+layout.SignatureSize]
	if len(signature) < 12 || b32(signature, 0) != kEmbeddedSignature {
		return nil, core.NewError("invalid embedded signature")
	}
	total := int(b32(signature, 4))
	count := int(b32(signature, 8))
	if total < 12 || total > len(signature) || count > (total-12)/8 {
		return nil, core.NewError("invalid embedded signature geometry")
	}
	var reports []CodeDirectoryAudit
	directories := 0
	for index := 0; index < count; index++ {
		offset := int(b32(signature, 16+index*8))
		if offset > total || total-offset < 8 {
			return nil, core.NewError("signature item exceeds superblob")
		}
		magic := b32(signature, offset)
		length := int(b32(signature, offset+4))
		if length < 8 || length > total-offset {
			return nil, core.NewError("signature item has invalid length")
		}
		if magic != kCodeDirectory {
			continue
		}
		directories++
		directory := signature[offset : offset+length]
		if len(directory) < 44 {
			return nil, core.NewError("CodeDirectory is truncated")
		}
		version := int(b32(directory, 8))
		headerSize := 44
		if version >= 0x20100 {
			headerSize = 48
			if len(directory) < headerSize || b32(directory, 44) != 0 {
				return nil, core.NewError("truncated or unsupported scattered CodeDirectory")
			}
		}
		if version >= 0x20200 {
			headerSize = 52
		}
		codeLimit := int(b32(directory, 32))
		if version >= 0x20300 {
			headerSize = 64
			if len(directory) < headerSize {
				return nil, core.NewError("extended CodeDirectory is truncated")
			}
			if codeLimit == 0 {
				limit64 := b64(directory, 56)
				if limit64 > uint64(maxIntValue) {
					return nil, core.NewError("CodeDirectory code limit exceeds platform")
				}
				codeLimit = int(limit64)
			}
		}
		if version >= 0x20400 {
			headerSize = 88
		}
		if version >= 0x20500 {
			headerSize = 96
		}
		if version >= 0x20600 {
			headerSize = 108
		}
		if len(directory) < headerSize {
			return nil, core.NewError("extended CodeDirectory is truncated")
		}
		hashOffset := int(b32(directory, 16))
		codeSlots := int(b32(directory, 28))
		hashSize := int(directory[36])
		hashType := directory[37]
		shift := directory[39]
		var expectedSize int
		switch hashType {
		case 1, 3:
			expectedSize = 20
		case 2:
			expectedSize = 32
		case 4:
			expectedSize = 48
		}
		if expectedSize == 0 || hashSize != expectedSize || shift > 30 {
			return nil, core.NewError("CodeDirectory geometry is invalid")
		}
		if codeLimit < cryptEnd || codeLimit > len(executable) {
			return nil, core.NewError("CodeDirectory does not cover encrypted range")
		}
		var pageSize int
		if shift == 0 {
			pageSize = codeLimit
		} else {
			pageSize = 1 << shift
		}
		if pageSize == 0 {
			return nil, core.NewError("CodeDirectory page size is zero")
		}
		firstSlot := layout.CryptOffset / pageSize
		lastSlot := cryptEnd / pageSize
		if cryptEnd%pageSize != 0 {
			lastSlot++
		}
		codeSlotNeed := codeLimit / pageSize
		if codeLimit%pageSize != 0 {
			codeSlotNeed++
		}
		tableEnd := func(start int) (int, bool) {
			length, ok := checkedMul(codeSlots, hashSize)
			if !ok {
				return 0, false
			}
			return checkedAdd(start, length)
		}
		mainEnd, ok := tableEnd(hashOffset)
		if codeSlots != codeSlotNeed || lastSlot > codeSlots || hashOffset < headerSize || !ok || mainEnd > len(directory) {
			return nil, core.NewError("CodeDirectory table is truncated")
		}
		if preEncryption {
			if version < 0x20500 {
				continue
			}
			preOffset := int(b32(directory, 92))
			if preOffset == 0 {
				continue
			}
			preEnd, ok := tableEnd(preOffset)
			if preOffset < headerSize || !ok || preEnd > len(directory) {
				return nil, core.NewError("CodeDirectory pre-encryption table is invalid or truncated")
			}
			hashOffset = preOffset
		}
		slotCount := lastSlot - firstSlot
		matchedSlots := 0
		for slot := firstSlot; slot < lastSlot; slot++ {
			start := slot * pageSize
			end := start + pageSize
			if end > codeLimit {
				end = codeLimit
			}
			if start > len(executable) || end > len(executable) || start > end {
				return nil, core.NewError("CodeDirectory slot exceeds image")
			}
			expectedStart := hashOffset + slot*hashSize
			expectedEnd := expectedStart + hashSize
			if expectedStart < 0 || expectedEnd > len(directory) {
				return nil, core.NewError("CodeDirectory table is truncated")
			}
			matched, err := matchCodePage(hashType, executable[start:end], directory[expectedStart:expectedEnd], hashSize)
			if err != nil {
				return nil, err
			}
			if matched {
				matchedSlots++
			}
		}
		reports = append(reports, CodeDirectoryAudit{
			HashType:     hashType,
			HashSize:     hashSize,
			PageSize:     pageSize,
			FirstSlot:    firstSlot,
			SlotCount:    slotCount,
			MatchedSlots: matchedSlots,
		})
	}
	if directories == 0 {
		return nil, core.NewError("embedded signature contains no CodeDirectory")
	}
	return reports, nil
}

// AuditCodeDirectories audits all CodeDirectory source-page hashes.
func AuditCodeDirectories(executable []byte, layout MachOLayout) ([]CodeDirectoryAudit, error) {
	return auditDirectories(executable, layout, false)
}

// AuditPreEncryptionCodeDirectories audits every available pre-encryption table
// over the encrypted range. Empty means coverage is unavailable.
func AuditPreEncryptionCodeDirectories(executable []byte, layout MachOLayout) ([]CodeDirectoryAudit, error) {
	return auditDirectories(executable, layout, true)
}

var _ = binary.BigEndian
