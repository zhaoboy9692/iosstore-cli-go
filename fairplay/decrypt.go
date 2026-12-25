package fairplay

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"

	"iosstore/core"
)

// DecryptedSlice reports one decrypted Mach-O slice.
type DecryptedSlice struct {
	CPUType                      uint32
	CPUSubtype                   uint32
	SliceOffset                  int
	Pages                        int
	EncryptedSHA256              string
	DecryptedSHA256              string
	FirstPlaintextPageSHA256     string
	OrderedPageKeysSHA256        *[32]byte
	CodeDirectories              []CodeDirectoryAudit
	PreEncryptionCodeDirectories []CodeDirectoryAudit
	PlaintextVerified            bool
}

// DecryptMachOInPlace validates every encrypted slice of image and decrypts it
// in place. On failure image may be partially decrypted and must be discarded.
func DecryptMachOInPlace(ctx context.Context, image []byte, supf Supf, deriver *PageKeyDeriver, computeReportDigests bool) ([]DecryptedSlice, error) {
	slices, err := ParseMachOSlices(image)
	if err != nil {
		return nil, err
	}
	if err := supf.ValidateSignatureBindings(image, slices); err != nil {
		return nil, err
	}
	encrypted := make([]MachOSlice, 0, len(slices))
	for _, slice := range slices {
		if slice.Layout.CryptID != 0 {
			encrypted = append(encrypted, slice)
		}
	}
	if len(encrypted) == 0 {
		return nil, core.NewError("Mach-O contains no supported encrypted slices")
	}
	audits := make([][]CodeDirectoryAudit, 0, len(encrypted))
	for _, slice := range encrypted {
		if err := core.CheckOp(ctx); err != nil {
			return nil, err
		}
		layout := slice.Layout
		if layout.CryptID != 1 {
			return nil, core.NewError("unsupported Mach-O FairPlay cryptid")
		}
		records, err := supf.RecordsFor(layout.CPUType, layout.CPUSubtype)
		if err != nil {
			return nil, err
		}
		if layout.CryptSize%PageBytes != 0 || len(records) != layout.CryptSize/PageBytes {
			return nil, core.NewError("SUPF page count differs from Mach-O encrypted region")
		}
		sliceEnd, ok := checkedAdd(slice.Offset, slice.Size)
		if !ok || slice.Offset < 0 || sliceEnd > len(image) {
			return nil, core.NewError("Mach-O slice extent is out of range")
		}
		sliceBytes := image[slice.Offset:sliceEnd]
		checks, err := AuditCodeDirectories(sliceBytes, layout)
		if err != nil {
			return nil, core.WithContext(fmt.Sprintf("audit Mach-O slice at %#x", slice.Offset), err)
		}
		for _, check := range checks {
			if check.MatchedSlots != check.SlotCount {
				return nil, core.NewError("encrypted Mach-O source fails CodeDirectory page hashes")
			}
		}
		audits = append(audits, checks)
	}
	reports := make([]DecryptedSlice, 0, len(encrypted))
	for index, slice := range encrypted {
		if err := core.CheckOp(ctx); err != nil {
			return nil, err
		}
		layout := slice.Layout
		sliceEnd, _ := checkedAdd(slice.Offset, slice.Size)
		sliceBytes := image[slice.Offset:sliceEnd]
		encryptedSHA := ""
		if computeReportDigests {
			encryptedSHA = SHA256Hex(sliceBytes)
		}
		records, err := supf.RecordsFor(layout.CPUType, layout.CPUSubtype)
		if err != nil {
			return nil, err
		}
		var orderedKeys [32]byte
		var orderedKeysPtr *[32]byte
		if computeReportDigests {
			orderedKeysPtr = &orderedKeys
		}
		if err := decryptPagesInPlaceCtx(ctx, sliceBytes, layout.CryptOffset, layout.CryptSize, uint64(slice.Offset), records, deriver, orderedKeysPtr); err != nil {
			return nil, err
		}
		firstPageSHA := ""
		if computeReportDigests {
			pageEnd, ok := checkedAdd(layout.CryptOffset, PageBytes)
			if !ok || layout.CryptOffset < 0 || pageEnd > len(sliceBytes) {
				return nil, core.NewError("FairPlay encrypted first page is out of range")
			}
			firstPageSHA = SHA256Hex(sliceBytes[layout.CryptOffset:pageEnd])
		}
		// Restore the pre-encryption header before auditing a hash page that can
		// intersect both the header and the encrypted range.
		idEnd, ok := checkedAdd(layout.CryptIDOffset, 4)
		if !ok || layout.CryptIDOffset < 0 || idEnd > len(sliceBytes) {
			return nil, core.NewError("FairPlay cryptid offset is out of range")
		}
		binary.LittleEndian.PutUint32(sliceBytes[layout.CryptIDOffset:], 0)
		preEncryption, err := AuditPreEncryptionCodeDirectories(sliceBytes, layout)
		if err != nil {
			return nil, err
		}
		for _, check := range preEncryption {
			if check.MatchedSlots != check.SlotCount {
				return nil, core.NewError("decrypted Mach-O fails CodeDirectory pre-encryption page hashes")
			}
		}
		report := DecryptedSlice{
			CPUType:                      layout.CPUType,
			CPUSubtype:                   layout.CPUSubtype,
			SliceOffset:                  slice.Offset,
			Pages:                        len(records),
			EncryptedSHA256:              encryptedSHA,
			FirstPlaintextPageSHA256:     firstPageSHA,
			CodeDirectories:              audits[index],
			PreEncryptionCodeDirectories: preEncryption,
			PlaintextVerified:            len(preEncryption) > 0,
		}
		if computeReportDigests {
			report.DecryptedSHA256 = SHA256Hex(sliceBytes)
			keys := orderedKeys
			report.OrderedPageKeysSHA256 = &keys
		}
		reports = append(reports, report)
	}
	return reports, nil
}

// DecryptMachOInPlaceWithKey decrypts every encrypted slice in place using a
// logical key and computes report digests.
func DecryptMachOInPlaceWithKey(ctx context.Context, image []byte, supf Supf, logicalKey Key16) ([]DecryptedSlice, error) {
	deriver, err := PageKeyDeriverFromLogicalKey(logicalKey)
	if err != nil {
		return nil, err
	}
	return DecryptMachOInPlace(ctx, image, supf, deriver, true)
}

// DecryptMachO returns a decrypted copy of source and its slice reports.
func DecryptMachO(ctx context.Context, source []byte, supf Supf, logicalKey Key16) ([]byte, []DecryptedSlice, error) {
	output := append([]byte(nil), source...)
	reports, err := DecryptMachOInPlaceWithKey(ctx, output, supf, logicalKey)
	if err != nil {
		return nil, nil, err
	}
	return output, reports, nil
}

var _ = os.ErrNotExist
