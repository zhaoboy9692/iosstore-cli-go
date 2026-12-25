package fairplay

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"

	"iosstore/core"
)

const PageBytes = 4096

type PageRecord [32]byte
type Sha1Digest [20]byte

// SupfArchitecture is one architecture's page-key table.
type SupfArchitecture struct {
	CPUType       uint32
	CPUSubtype    uint32
	Records       []PageRecord
	SignatureSha1 *Sha1Digest
}

// Supf is a parsed SUPF keyfile.
type Supf struct {
	Variant                uint8
	Architectures          []SupfArchitecture
	UniversalSignatureSha1 *Sha1Digest
}

// ParseSupf parses a SUPF keyfile.
func ParseSupf(blob []byte) (Supf, error) {
	if len(blob) < 12 {
		return Supf{}, core.NewError("SUPF is truncated")
	}
	variant := blob[0]
	if variant != 3 && variant != 5 {
		return Supf{}, core.Errorf("unsupported SUPF variant %d", variant)
	}
	outerLen := int(core.BE32(blob[4:]))
	outerEnd, ok := checkedAdd(8, outerLen)
	if !ok {
		return Supf{}, core.NewError("SUPF outer length overflow")
	}
	if outerEnd > len(blob) {
		return Supf{}, core.NewError("SUPF outer payload exceeds file")
	}
	count := int(core.BE32(blob[8:]))
	if count < 1 || count > 32 {
		return Supf{}, core.NewError("SUPF architecture count is invalid")
	}
	cursor := 12
	var result Supf
	result.Variant = variant
	for index := 0; index < count; index++ {
		remaining := 0
		if outerEnd > cursor {
			remaining = outerEnd - cursor
		}
		if remaining < 4 {
			return Supf{}, core.NewError("SUPF architecture length is truncated")
		}
		length := int(core.BE32(blob[cursor:]))
		start := cursor + 4
		end, ok := checkedAdd(start, length)
		if !ok {
			return Supf{}, core.NewError("SUPF architecture length overflow")
		}
		if length < 8 || end > outerEnd {
			return Supf{}, core.NewError("SUPF architecture has invalid geometry")
		}
		cpuType := core.BE32(blob[start:])
		cpuSubtype := core.BE32(blob[start+4:])
		offset := 8
		if variant == 3 {
			offset = 28
		}
		payload := start + offset
		payloadRemaining := 0
		if end > payload {
			payloadRemaining = end - payload
		}
		if payloadRemaining < 4 {
			return Supf{}, core.NewError("SUPF page count is truncated")
		}
		pages := int(core.BE32(blob[payload:]))
		keys := payload + 4
		recordBytes, ok := checkedMul(pages, 32)
		if !ok {
			return Supf{}, core.NewError("SUPF page count overflow")
		}
		keysEnd, ok := checkedAdd(keys, recordBytes)
		if !ok || keysEnd != end {
			return Supf{}, core.NewError("SUPF page-key table has inconsistent length")
		}
		for _, arch := range result.Architectures {
			if arch.CPUType == cpuType && arch.CPUSubtype == cpuSubtype {
				return Supf{}, core.NewError("SUPF contains duplicate architecture")
			}
		}
		arch := SupfArchitecture{CPUType: cpuType, CPUSubtype: cpuSubtype, Records: make([]PageRecord, pages)}
		for i := 0; i < pages; i++ {
			copy(arch.Records[i][:], blob[keys+i*32:keys+(i+1)*32])
		}
		if variant == 3 {
			var digest Sha1Digest
			copy(digest[:], blob[start+8:start+28])
			arch.SignatureSha1 = &digest
		}
		result.Architectures = append(result.Architectures, arch)
		cursor = end
	}
	if cursor != outerEnd {
		return Supf{}, core.NewError("SUPF records do not fill outer payload")
	}
	return result, nil
}

// RecordsFor returns the page records for cpu_type/cpu_subtype.
func (s Supf) RecordsFor(cpuType, cpuSubtype uint32) ([]PageRecord, error) {
	for _, arch := range s.Architectures {
		if arch.CPUType == cpuType && arch.CPUSubtype == cpuSubtype {
			return arch.Records, nil
		}
	}
	return nil, core.Errorf("SUPF has no matching architecture %#x/%#x", cpuType, cpuSubtype)
}

// ValidateSignatureBindings checks legacy SHA-1 bindings against complete LC_CODE_SIGNATURE payloads.
func (s Supf) ValidateSignatureBindings(executable []byte, slices []MachOSlice) error {
	signature := func(slice MachOSlice) ([]byte, error) {
		start, ok := checkedAdd(slice.Offset, slice.Layout.SignatureOffset)
		if !ok {
			return nil, core.NewError("key-table signature offset overflow")
		}
		end, ok := checkedAdd(start, slice.Layout.SignatureSize)
		if !ok {
			return nil, core.NewError("key-table signature extent overflow")
		}
		sliceEnd, ok := checkedAdd(slice.Offset, slice.Size)
		if !ok {
			return nil, core.NewError("key-table slice extent overflow")
		}
		if slice.Layout.SignatureSize == 0 || end > sliceEnd {
			return nil, core.NewError("key-table signature binding has invalid slice extent")
		}
		if end > len(executable) {
			return nil, core.NewError("key-table signature binding exceeds file")
		}
		return executable[start:end], nil
	}
	if s.UniversalSignatureSha1 != nil {
		if len(slices) == 0 {
			return core.NewError("SUPP universal signature binding has no slices")
		}
		h := sha1.New()
		for _, slice := range slices {
			sig, err := signature(slice)
			if err != nil {
				return err
			}
			h.Write(sig)
		}
		var digest Sha1Digest
		copy(digest[:], h.Sum(nil))
		if !bytes.Equal(digest[:], s.UniversalSignatureSha1[:]) {
			return core.NewError("SUPP universal signature binding mismatch")
		}
	}
	for _, slice := range slices {
		if slice.Layout.CryptID == 0 {
			continue
		}
		var arch *SupfArchitecture
		for i := range s.Architectures {
			candidate := &s.Architectures[i]
			if candidate.CPUType == slice.Layout.CPUType && candidate.CPUSubtype == slice.Layout.CPUSubtype {
				arch = candidate
				break
			}
		}
		if arch == nil {
			return core.NewError("key-table signature binding has no matching architecture")
		}
		if arch.SignatureSha1 != nil {
			sig, err := signature(slice)
			if err != nil {
				return err
			}
			digest := sha1.Sum(sig)
			if !bytes.Equal(digest[:], arch.SignatureSha1[:]) {
				return core.NewError("SUPF signature binding mismatch")
			}
		}
	}
	return nil
}

// DecryptPagesInPlace decrypts a validated image's page-aligned encrypted region in place.
func DecryptPagesInPlace(image []byte, cryptOffset, cryptSize int, sliceOffset uint64, records []PageRecord, deriver *PageKeyDeriver, orderedKeysSHA256 *[32]byte) error {
	return decryptPagesInPlaceCtx(context.Background(), image, cryptOffset, cryptSize, sliceOffset, records, deriver, orderedKeysSHA256)
}

func decryptPagesInPlaceCtx(ctx context.Context, image []byte, cryptOffset, cryptSize int, sliceOffset uint64, records []PageRecord, deriver *PageKeyDeriver, orderedKeysSHA256 *[32]byte) error {
	end, ok := checkedAdd(cryptOffset, cryptSize)
	if !ok {
		return core.NewError("FairPlay encrypted range overflow")
	}
	if end > len(image) || cryptSize == 0 || cryptSize%PageBytes != 0 || len(records) != cryptSize/PageBytes {
		return core.NewError("FairPlay encrypted range and SUPF page count differ")
	}
	absoluteOffset, ok := checkedAdd64(sliceOffset, uint64(cryptOffset))
	if !ok {
		return core.NewError("FairPlay crypt offset overflow")
	}
	if len(records) > 0 {
		lastDelta, ok := checkedMul64(uint64(len(records)-1), uint64(PageBytes))
		if !ok {
			return core.NewError("FairPlay page offset overflow")
		}
		if _, ok := checkedAdd64(absoluteOffset, lastDelta); !ok {
			return core.NewError("FairPlay page offset overflow")
		}
	}
	var allKeys []byte
	if orderedKeysSHA256 != nil {
		allKeys = make([]byte, len(records)*16)
	}
	for index := range records {
		if index&15 == 0 {
			if err := core.CheckOp(ctx); err != nil {
				return err
			}
		}
		pageOffset, ok := checkedAdd64(absoluteOffset, uint64(index)*uint64(PageBytes))
		if !ok {
			return core.NewError("FairPlay page offset overflow")
		}
		record := &records[index]
		key := deriver.PageKey(record[:16], pageOffset)
		if orderedKeysSHA256 != nil {
			copy(allKeys[index*16:(index+1)*16], key[:])
		}
		page := image[cryptOffset+index*PageBytes : cryptOffset+(index+1)*PageBytes]
		if err := core.AESCBCDecrypt(key[:], record[16:32], page); err != nil {
			return err
		}
		core.SecureZero(key[:])
	}
	if err := core.CheckOp(ctx); err != nil {
		return err
	}
	if orderedKeysSHA256 != nil {
		*orderedKeysSHA256 = sha256.Sum256(allKeys)
		core.SecureZero(allKeys)
	}
	return nil
}
