package fairplay

import (
	"bytes"

	"iosstore/core"
)

const (
	KeyModelTableBytes = 16 * 256
	KeyModelV3SourceBytes = 27 * 16
	kV1BytesKey = 8 + 4 + 4 + 32 + 16 + 16 + KeyModelTableBytes
	kV2BytesKey = 8 + 4 + 4 + 32 + 4 + 4 + 16 + 16 + KeyModelTableBytes
	kV3BytesKey = 8 + 4 + 4 + 32 + 4 + 4 + 4 + 4 + 4 + 16 + KeyModelTableBytes + KeyModelV3SourceBytes + KeyModelTableBytes
)

type AtomSpan struct {
	Type  [4]byte
	Start int
	End   int
}

type modelSpan struct {
	Type  [4]byte
	Start int
	End   int
}

func keyModelSelectorFromBytes(bytes []byte) SinfSelector {
	return SinfSelector{User: core.LE32(bytes[48:]), Key: core.LE32(bytes[52:])}
}

func validateModelPermutations(tables []byte) error {
	for index := 0; index < len(tables)/256; index++ {
		var seen [256]bool
		for i := 0; i < 256; i++ {
			b := tables[index*256+i]
			if seen[b] {
				return core.Errorf("FairPlay model table %d is not a permutation", index)
			}
			seen[b] = true
		}
	}
	return nil
}

func modelAtomSpans(bytes []byte, start, end int) ([]modelSpan, error) {
	var result []modelSpan
	cursor := start
	for cursor < end {
		if end-cursor < 8 {
			return nil, core.NewError("SINF atom list has a truncated header")
		}
		size := int(core.BE32(bytes[cursor:]))
		if size < 8 || size > end-cursor {
			return nil, core.NewError("SINF atom has invalid bounds")
		}
		var span modelSpan
		copy(span.Type[:], bytes[cursor+4:cursor+8])
		span.Start = cursor + 8
		span.End = cursor + size
		result = append(result, span)
		cursor += size
	}
	return result, nil
}

func uniqueModelSpan(spans []modelSpan, typ string) (modelSpan, error) {
	var found modelSpan
	count := 0
	for _, span := range spans {
		if string(span.Type[:]) == typ {
			if count == 0 {
				found = span
			}
			count++
		}
	}
	if count != 1 {
		return modelSpan{}, core.Errorf("SINF does not contain exactly one %s atom", typ)
	}
	return found, nil
}

func validateLegacyPlaintext(plaintext []byte) (Key16, error) {
	type expectedAtom struct {
		typ  string
		size int // 0 = righ range rule
	}
	expected := []expectedAtom{{"key ", 24}, {"iviv", 24}, {"tmpr", 24}, {"righ", 0}, {"name", 264}}
	cursor := 0
	var key Key16
	for index := 0; index < 5; index++ {
		exp := expected[index]
		remaining := len(plaintext) - minInt(len(plaintext), cursor)
		if remaining < 8 {
			return Key16{}, core.NewError("FairPlay plaintext atom is truncated")
		}
		size := int(core.BE32(plaintext[cursor:]))
		validSize := size == exp.size
		if exp.size == 0 {
			validSize = size >= 88 && size <= 264 && size%8 == 0
		}
		if !validSize || size > len(plaintext)-cursor || string(plaintext[cursor+4:cursor+8]) != exp.typ {
			return Key16{}, core.NewError("FairPlay plaintext has invalid atom geometry")
		}
		if index == 0 {
			copy(key[:], plaintext[cursor+8:cursor+24])
		}
		cursor += size
	}
	if cursor != len(plaintext) {
		return Key16{}, core.NewError("FairPlay plaintext has trailing data")
	}
	return key, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func validateV3Plaintext(data []byte) error {
	if string(data[:4]) != "itun" || core.BE32(data[4:]) != 12 || string(data[8:12]) != "vers" || core.BE32(data[12:]) != 1 {
		return core.NewError("FairPlay version 3 plaintext has invalid header")
	}
	type atom struct {
		offset int
		size   uint32
		typ    string
	}
	atoms := []atom{{16, 24, "key "}, {40, 24, "iviv"}, {64, 24, "tmpr"}, {88, 88, "righ"}, {176, 264, "name"}}
	for _, a := range atoms {
		if core.BE32(data[a.offset:]) != a.size || string(data[a.offset+4:a.offset+8]) != a.typ {
			return core.NewError("FairPlay version 3 plaintext has invalid atom geometry")
		}
	}
	if 176+int(core.BE32(data[176:])) != KeyModelV3SourceBytes+8 {
		return core.NewError("FairPlay version 3 plaintext has invalid name geometry")
	}
	return nil
}

// CurrentSinfModel is a selector-bound FairPlay enrollment model.
type CurrentSinfModel struct {
	Version        uint32
	Selector       *SinfSelector
	key            [16]byte
	whitening      [16]byte
	inputDecode    [KeyModelTableBytes]byte
	sourceOffset   int
	outputEncode   [KeyModelTableBytes]byte
	outputMask     [KeyModelV3SourceBytes]byte
	postDecode     [KeyModelTableBytes]byte
	finalXor       byte
}

// ParseCurrentSinfModel parses a current SINF model envelope.
func ParseCurrentSinfModel(data []byte) (*CurrentSinfModel, error) {
	if len(data) < 16 || int(core.LE32(data[12:])) != len(data) {
		return nil, core.NewError("invalid current SINF model envelope")
	}
	version := core.LE32(data[8:])
	magic := string(data[:8])
	var payload int
	var selector *SinfSelector
	sourceOffset := 0
	var finalXor byte
	if len(data) == kV1BytesKey && (magic == "FPS26A4\x00" || magic == "FPSENR1\x00") && version == 1 {
		payload = 48
	} else if len(data) == kV2BytesKey && magic == "FPSENR2\x00" && version == 2 {
		payload = 56
		s := keyModelSelectorFromBytes(data)
		selector = &s
	} else if len(data) == kV3BytesKey && magic == "FPSENR3\x00" && version == 3 {
		offset := int32(core.LE32(data[56:]))
		length := core.LE32(data[60:])
		if offset < 0 || length != KeyModelV3SourceBytes || data[65] != 0 || data[66] != 0 || data[67] != 0 {
			return nil, core.NewError("invalid current SINF version 3 geometry")
		}
		payload = 68
		s := keyModelSelectorFromBytes(data)
		selector = &s
		sourceOffset = int(offset)
		finalXor = data[64]
	} else {
		return nil, core.NewError("invalid current SINF model envelope")
	}
	model := &CurrentSinfModel{
		Version:      version,
		Selector:     selector,
		sourceOffset: sourceOffset,
		finalXor:     finalXor,
	}
	copy(model.key[:], data[payload:payload+16])
	if version < 3 {
		copy(model.whitening[:], data[payload+16:payload+32])
		copy(model.inputDecode[:], data[payload+32:payload+32+KeyModelTableBytes])
		if err := validateModelPermutations(model.inputDecode[:]); err != nil {
			return nil, err
		}
	} else {
		cursor := payload + 16
		copy(model.outputEncode[:], data[cursor:cursor+KeyModelTableBytes])
		cursor += KeyModelTableBytes
		copy(model.outputMask[:], data[cursor:cursor+KeyModelV3SourceBytes])
		cursor += KeyModelV3SourceBytes
		copy(model.postDecode[:], data[cursor:cursor+KeyModelTableBytes])
		if err := validateModelPermutations(model.outputEncode[:]); err != nil {
			return nil, err
		}
		if err := validateModelPermutations(model.postDecode[:]); err != nil {
			return nil, err
		}
	}
	return model, nil
}

// Wipe zeroes secret model material.
func (m *CurrentSinfModel) Wipe() {
	if m == nil {
		return
	}
	core.SecureZero(m.key[:])
	core.SecureZero(m.whitening[:])
	core.SecureZero(m.inputDecode[:])
	core.SecureZero(m.outputEncode[:])
	core.SecureZero(m.outputMask[:])
	core.SecureZero(m.postDecode[:])
	m.finalXor = 0
}

func sinfPrivate(bytes []byte) (SinfSelector, AtomSpan, error) {
	roots, err := modelAtomSpans(bytes, 0, len(bytes))
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	if len(roots) != 1 || string(roots[0].Type[:]) != "sinf" {
		return SinfSelector{}, AtomSpan{}, core.NewError("SINF must contain one complete root atom")
	}
	children, err := modelAtomSpans(bytes, roots[0].Start, roots[0].End)
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	schi, err := uniqueModelSpan(children, "schi")
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	fields, err := modelAtomSpans(bytes, schi.Start, schi.End)
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	user, err := uniqueModelSpan(fields, "user")
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	key, err := uniqueModelSpan(fields, "key ")
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	if user.End-user.Start != 4 || key.End-key.Start != 4 {
		return SinfSelector{}, AtomSpan{}, core.NewError("SINF selector has invalid geometry")
	}
	selector := SinfSelector{User: core.BE32(bytes[user.Start:]), Key: core.BE32(bytes[key.Start:])}
	priv, err := uniqueModelSpan(fields, "priv")
	if err != nil {
		return SinfSelector{}, AtomSpan{}, err
	}
	return selector, AtomSpan{Type: priv.Type, Start: priv.Start, End: priv.End}, nil
}

// LogicalKey decodes the logical key for sinf using this model.
func (m *CurrentSinfModel) LogicalKey(sinf []byte) (Key16, error) {
	selector, priv, err := sinfPrivate(sinf)
	if err != nil {
		return Key16{}, err
	}
	if m.Selector != nil && *m.Selector != selector {
		return Key16{}, core.NewError("SINF selector does not match the FairPlay model")
	}
	var inner Key16
	if m.Version < 3 {
		inner, err = m.legacyInnerKey(sinf[priv.Start:priv.End])
	} else {
		inner, err = m.v3InnerKey(sinf, priv)
	}
	if err != nil {
		return Key16{}, err
	}
	logical := LogicalFromInner(inner)
	core.SecureZero(inner[:])
	return logical, nil
}

func (m *CurrentSinfModel) legacyInnerKey(source []byte) (Key16, error) {
	if len(source) < 48 {
		return Key16{}, core.NewError("SINF priv source is too short for selected model")
	}
	body := len(source) - 16
	trailer := body % 16
	ciphertext := body - trailer
	if ciphertext < 32 || (trailer != 0 && trailer != 8) {
		return Key16{}, core.NewError("SINF priv block geometry does not match selected model")
	}
	encoded := 16 + ciphertext
	for i := encoded; i < len(source); i++ {
		if source[i] != 0 {
			return Key16{}, core.NewError("SINF priv trailer does not match selected model")
		}
	}
	logical := make([]byte, encoded)
	for index := 0; index < encoded; index++ {
		position := index % 16
		logical[index] = m.inputDecode[position*256+int(source[index]^m.whitening[position])]
	}
	block, err := core.NewAESCipher(m.key[:])
	if err != nil {
		return Key16{}, err
	}
	plaintext := make([]byte, ciphertext+trailer)
	var previous [16]byte
	copy(previous[:], logical[:16])
	var decrypted [16]byte
	for index := 0; index < ciphertext/16; index++ {
		chunk := logical[16+index*16 : 16+(index+1)*16]
		block.Decrypt(decrypted[:], chunk)
		for offset := 0; offset < 16; offset++ {
			plaintext[index*16+offset] = decrypted[offset] ^ previous[offset]
		}
		copy(previous[:], chunk)
	}
	core.SecureZero(decrypted[:])
	core.SecureZero(previous[:])
	core.SecureZero(logical)
	return validateLegacyPlaintext(plaintext)
}

func (m *CurrentSinfModel) v3InnerKey(sinf []byte, priv AtomSpan) (Key16, error) {
	end, ok := checkedAdd(m.sourceOffset, KeyModelV3SourceBytes)
	if !ok {
		return Key16{}, core.NewError("FairPlay source offset overflow")
	}
	if m.sourceOffset < priv.Start || m.sourceOffset > priv.End || end > len(sinf) {
		return Key16{}, core.NewError("SINF version 3 source has invalid bounds")
	}
	source := sinf[m.sourceOffset : m.sourceOffset+KeyModelV3SourceBytes]
	block, err := core.NewAESCipher(m.key[:])
	if err != nil {
		return Key16{}, err
	}
	plaintext := make([]byte, KeyModelV3SourceBytes)
	var decrypted [16]byte
	for index := 0; index < KeyModelV3SourceBytes/16; index++ {
		block.Decrypt(decrypted[:], source[index*16:(index+1)*16])
		for position := 0; position < 16; position++ {
			byteIndex := index*16 + position
			external := m.outputEncode[position*256+int(decrypted[position])] ^ m.outputMask[byteIndex]
			plaintext[byteIndex] = m.postDecode[position*256+int(external)] ^ m.finalXor
		}
	}
	core.SecureZero(decrypted[:])
	if err := validateV3Plaintext(plaintext); err != nil {
		return Key16{}, err
	}
	var inner Key16
	copy(inner[:], plaintext[24:40])
	return inner, nil
}

// LogicalFromInner converts an inner key to the logical key.
func LogicalFromInner(inner Key16) Key16 {
	var result Key16
	for word := uint32(0); word < 4; word++ {
		decoded := core.BE32(inner[word*4:])
		logical := decoded + (13+word)*0xa6b13d89
		writer := result[word*4 : word*4+4]
		writer[0] = byte(logical)
		writer[1] = byte(logical >> 8)
		writer[2] = byte(logical >> 16)
		writer[3] = byte(logical >> 24)
	}
	return result
}

var _ = bytes.Equal
