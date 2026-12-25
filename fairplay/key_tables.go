package fairplay

import (
	"bytes"
	"fmt"

	"iosstore/core"
)

// MemberNames is a set of archive member names.
type MemberNames map[string]struct{}

// MemberReader reads a member's secret bytes.
type MemberReader func(string) (*core.SecretBytes, error)

// Supp is a parsed legacy SUPP key table.
type Supp struct {
	Variant       uint8
	Records       []PageRecord
	SignatureSha1 *Sha1Digest
}

// ParseSupp parses and authenticates a SUPP keyfile.
func ParseSupp(data []byte, trust *Trust) (Supp, error) {
	variant, err := trust.Keyfile(data, true)
	if err != nil {
		return Supp{}, err
	}
	envelope, err := ParseEnvelope(data)
	if err != nil {
		return Supp{}, err
	}
	recordsStart := 8
	if variant == 1 {
		recordsStart = 28
	}
	if recordsStart > len(envelope.Prefix) {
		return Supp{}, core.NewError("SUPP page records have invalid bounds")
	}
	count := (len(envelope.Prefix) - recordsStart) / 32
	result := Supp{Variant: variant, Records: make([]PageRecord, count)}
	for i := 0; i < count; i++ {
		copy(result.Records[i][:], envelope.Prefix[recordsStart+i*32:recordsStart+(i+1)*32])
	}
	if variant == 1 {
		var digest Sha1Digest
		copy(digest[:], data[4:24])
		result.SignatureSha1 = &digest
	}
	return result, nil
}

// ForSlices maps SUPP records onto the encrypted Mach-O slices.
func (s Supp) ForSlices(slices []MachOSlice) (Supf, error) {
	if len(slices) == 0 {
		return Supf{}, core.NewError("SUPP has no Mach-O slices")
	}
	thin := len(slices) == 1 && slices[0].Offset == 0
	type sliceRange struct {
		slice *MachOSlice
		start int
		end   int
	}
	var ranges []sliceRange
	lastEnd := 0
	type archKey struct{ cpuType, cpuSubtype uint32 }
	seen := make(map[archKey]struct{})
	for i := range slices {
		slice := &slices[i]
		if slice.Layout.CryptID == 0 {
			continue
		}
		start, ok := checkedAdd(slice.Offset, slice.Layout.CryptOffset)
		if !ok {
			return Supf{}, core.NewError("SUPP encrypted offset overflow")
		}
		end, ok := checkedAdd(start, slice.Layout.CryptSize)
		if !ok {
			return Supf{}, core.NewError("SUPP encrypted extent overflow")
		}
		sliceEnd, ok := checkedAdd(slice.Offset, slice.Size)
		if !ok {
			return Supf{}, core.NewError("SUPP slice extent overflow")
		}
		if slice.Layout.CryptSize == 0 || start%PageBytes != 0 || end%PageBytes != 0 || end > sliceEnd {
			return Supf{}, core.NewError("SUPP encrypted range has invalid geometry")
		}
		key := archKey{slice.Layout.CPUType, slice.Layout.CPUSubtype}
		if _, dup := seen[key]; dup {
			return Supf{}, core.NewError("SUPP image has duplicate encrypted architecture")
		}
		seen[key] = struct{}{}
		ranges = append(ranges, sliceRange{slice: slice, start: start / PageBytes, end: end / PageBytes})
		if end/PageBytes > lastEnd {
			lastEnd = end / PageBytes
		}
	}
	if len(ranges) == 0 || len(s.Records) != lastEnd {
		return Supf{}, core.NewError("SUPP record count differs from encrypted ranges")
	}
	result := Supf{Variant: s.Variant}
	for _, r := range ranges {
		arch := SupfArchitecture{
			CPUType:    r.slice.Layout.CPUType,
			CPUSubtype: r.slice.Layout.CPUSubtype,
			Records:    append([]PageRecord(nil), s.Records[r.start:r.end]...),
		}
		if thin && s.SignatureSha1 != nil {
			digest := *s.SignatureSha1
			arch.SignatureSha1 = &digest
		}
		result.Architectures = append(result.Architectures, arch)
	}
	if !thin && s.SignatureSha1 != nil {
		digest := *s.SignatureSha1
		result.UniversalSignatureSha1 = &digest
	}
	return result, nil
}

func recordsEqual(a, b []PageRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func selectSupf(candidates [2]string, names MemberNames, read MemberReader) (string, Supf, error) {
	var parsed [2]*Supf
	for index := 0; index < 2; index++ {
		name := candidates[index]
		if _, ok := names[name]; !ok {
			continue
		}
		data, err := read(name)
		if err != nil {
			return "", Supf{}, err
		}
		if data.Len() == 0 && index == 0 {
			continue // Only a valid v5 companion can replace this placeholder.
		}
		table, err := ParseSupf(data.Bytes())
		if err != nil {
			return "", Supf{}, core.WithContextLazy(func() string { return fmt.Sprintf("parse %s", name) }, err)
		}
		data.Wipe()
		if table.Variant != uint8(3+2*index) {
			return "", Supf{}, core.NewError("SUPF suffix disagrees with its variant")
		}
		cp := table
		parsed[index] = &cp
	}
	if parsed[0] != nil && parsed[1] != nil {
		legacy := parsed[0]
		current := parsed[1]
		if len(legacy.Architectures) != len(current.Architectures) {
			return "", Supf{}, core.NewError("SUPF variants have different architecture sets")
		}
		for i := range current.Architectures {
			arch := &current.Architectures[i]
			var old *SupfArchitecture
			for j := range legacy.Architectures {
				candidate := &legacy.Architectures[j]
				if candidate.CPUType == arch.CPUType && candidate.CPUSubtype == arch.CPUSubtype {
					old = candidate
					break
				}
			}
			if old == nil {
				return "", Supf{}, core.NewError("SUPF variants have different architecture sets")
			}
			if !recordsEqual(old.Records, arch.Records) {
				return "", Supf{}, core.NewError("SUPF variants have different page records")
			}
			arch.SignatureSha1 = old.SignatureSha1
		}
	}
	index := 0
	if parsed[1] != nil {
		index = 1
	}
	if parsed[index] == nil {
		return "", Supf{}, core.NewError("empty legacy SUPF requires valid v5 SUPF")
	}
	return candidates[index], *parsed[index], nil
}

// SelectKeyTable deterministically selects the SUPF/SUPP key table for a Mach-O member.
func SelectKeyTable(member string, names MemberNames, slices []MachOSlice, read MemberReader, trust *Trust) (string, Supf, error) {
	adjacent, err := AdjacentSinf(member)
	if err != nil {
		return "", Supf{}, err
	}
	base := adjacent[:len(adjacent)-len(".sinf")]
	fNames := [2]string{base + ".supf", base + ".v5.supf"}
	_, has0 := names[fNames[0]]
	_, has1 := names[fNames[1]]
	if has0 || has1 {
		return selectSupf(fNames, names, read)
	}
	pNames := [2]string{base + ".supp", base + ".v4.supp"}
	var tables [2]*Supp
	for index := 0; index < 2; index++ {
		name := pNames[index]
		if _, ok := names[name]; !ok {
			continue
		}
		data, err := read(name)
		if err != nil {
			return "", Supf{}, err
		}
		table, err := ParseSupp(data.Bytes(), trust)
		if err != nil {
			return "", Supf{}, core.WithContextLazy(func() string { return fmt.Sprintf("parse %s", name) }, err)
		}
		data.Wipe()
		expected := uint8(1)
		if index == 1 {
			expected = 4
		}
		if table.Variant != expected {
			return "", Supf{}, core.NewError("SUPP suffix disagrees with its variant")
		}
		cp := table
		tables[index] = &cp
	}
	if tables[0] != nil && tables[1] != nil {
		if !recordsEqual(tables[0].Records, tables[1].Records) {
			return "", Supf{}, core.NewError("SUPP variants have different page records")
		}
		tables[1].SignatureSha1 = tables[0].SignatureSha1
	}
	index := 0
	if tables[1] != nil {
		index = 1
	}
	if tables[index] == nil {
		return "", Supf{}, core.NewError("encrypted image has no adjacent SUPF or SUPP")
	}
	table, err := tables[index].ForSlices(slices)
	if err != nil {
		return "", Supf{}, err
	}
	return pNames[index], table, nil
}

var _ = bytes.Equal
