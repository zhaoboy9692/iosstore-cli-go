package fairplay

import (
	"bytes"
	"math/bits"
	"sort"
	"strings"

	"iosstore/core"
)

const authorityModulusHex = "b2673c5d2ae78ff277cfef31bcd104fdea9fd08629900aa3ff644aef69f40ab9efc4c463ca3a2d213d528c238929aadb17dccb28c469cd7224c210c1f4781d3116c5e6ea191d2a33be80abdc1148062a1f0e6181cd799a5d12f48490c87cf6789b52f8faf1886e1072f85dcb88ecb6551497a44d0bc14f276799a6a4b3d7daad"

// Envelope is a parsed signed FairPlay keyfile envelope.
type Envelope struct {
	Variant     uint8
	Prefix      []byte
	Certificate []byte
	Signature   []byte
}

// --- strict DER ---

type tlv struct {
	tag     byte
	value   []byte
	encoded []byte
}

type derReader struct {
	data []byte
	pos  int
}

func newDerReader(data []byte) *derReader { return &derReader{data: data} }

func (r *derReader) empty() bool { return r.pos >= len(r.data) }

func (r *derReader) peekTag() (byte, bool) {
	if r.empty() {
		return 0, false
	}
	return r.data[r.pos], true
}

func (r *derReader) next() (tlv, error) {
	start := r.pos
	if len(r.data)-r.pos < 2 {
		return tlv{}, core.NewError("DER element is truncated")
	}
	tag := r.data[r.pos]
	r.pos++
	if tag&0x1f == 0x1f {
		return tlv{}, core.NewError("DER high tag numbers are unsupported")
	}
	first := r.data[r.pos]
	r.pos++
	var length int
	if first < 0x80 {
		length = int(first)
	} else {
		count := int(first & 0x7f)
		if count == 0 {
			return tlv{}, core.NewError("DER indefinite length")
		}
		if count > 4 || len(r.data)-r.pos < count {
			return tlv{}, core.NewError("DER length is invalid")
		}
		for i := 0; i < count; i++ {
			length = (length << 8) | int(r.data[r.pos])
			r.pos++
		}
		if r.data[start+2] == 0 || length < 0x80 {
			return tlv{}, core.NewError("DER length is not canonical")
		}
	}
	if len(r.data)-r.pos < length {
		return tlv{}, core.NewError("DER element exceeds its container")
	}
	out := tlv{
		tag:     tag,
		value:   r.data[r.pos : r.pos+length],
		encoded: r.data[start : r.pos+length],
	}
	r.pos += length
	return out, nil
}

func (r *derReader) expect(tag byte) (tlv, error) {
	actual, ok := r.peekTag()
	if !ok || actual != tag {
		return tlv{}, core.NewError("unexpected DER tag")
	}
	return r.next()
}

func (r *derReader) optional(tag byte) (tlv, bool, error) {
	actual, ok := r.peekTag()
	if !ok || actual != tag {
		return tlv{}, false, nil
	}
	v, err := r.next()
	if err != nil {
		return tlv{}, false, err
	}
	return v, true, nil
}

func (r *derReader) finish() error {
	if !r.empty() {
		return core.NewError("trailing DER data")
	}
	return nil
}

const (
	derBoolean         = 0x01
	derInteger         = 0x02
	derBitString       = 0x03
	derOctetString     = 0x04
	derNull            = 0x05
	derOID             = 0x06
	derUTF8String      = 0x0c
	derPrintableString = 0x13
	derTeletexString   = 0x14
	derIA5String       = 0x16
	derUTCTime         = 0x17
	derGeneralizedTime = 0x18
	derBMPString       = 0x1e
	derSequence        = 0x30
	derSet             = 0x31
)

func appendDERLength(out []byte, length int) []byte {
	if length < 0x80 {
		return append(out, byte(length))
	}
	var buffer [8]byte
	count := 0
	for v := length; v != 0; v >>= 8 {
		buffer[count] = byte(v)
		count++
	}
	out = append(out, byte(0x80|count))
	for count > 0 {
		count--
		out = append(out, buffer[count])
	}
	return out
}

func encodeTLV(tag byte, content []byte) []byte {
	out := make([]byte, 0, len(content)+6)
	out = append(out, tag)
	out = appendDERLength(out, len(content))
	out = append(out, content...)
	return out
}

func equalBytes(value []byte, expected ...byte) bool {
	return bytes.Equal(value, expected)
}

func validateOID(oid tlv) error {
	v := oid.value
	if len(v) == 0 || v[len(v)-1]&0x80 != 0 {
		return core.NewError("invalid OID encoding")
	}
	start := true
	for _, b := range v {
		if start && b == 0x80 {
			return core.NewError("invalid OID encoding")
		}
		start = b&0x80 == 0
	}
	return nil
}

func validateInteger(value []byte) error {
	if len(value) == 0 {
		return core.NewError("empty DER INTEGER")
	}
	if len(value) > 1 && ((value[0] == 0x00 && value[1] < 0x80) || (value[0] == 0xff && value[1] >= 0x80)) {
		return core.NewError("non-canonical DER INTEGER")
	}
	return nil
}

func unsignedInteger(value []byte) ([]byte, error) {
	if err := validateInteger(value); err != nil {
		return nil, err
	}
	if value[0] >= 0x80 {
		return nil, core.NewError("negative DER INTEGER")
	}
	if len(value) > 1 && value[0] == 0 {
		return value[1:], nil
	}
	return value, nil
}

func validateBitString(value []byte) error {
	if len(value) == 0 || value[0] > 7 || (value[0] != 0 && len(value) == 1) {
		return core.NewError("invalid DER BIT STRING")
	}
	return nil
}

func bitStringBytes(value []byte) ([]byte, bool) {
	if len(value) == 0 || value[0] != 0 {
		return nil, false
	}
	return value[1:], true
}

func decodeBoolean(value []byte) (bool, error) {
	if len(value) != 1 || (value[0] != 0 && value[0] != 0xff) {
		return false, core.NewError("invalid DER BOOLEAN")
	}
	return value[0] == 0xff, nil
}

func isLeap(year int) bool {
	return (year%4 == 0 && year%100 != 0) || year%400 == 0
}

func validateTime(time tlv) error {
	v := time.value
	digits := func(offset, count int) (int, error) {
		value := 0
		for i := 0; i < count; i++ {
			c := v[offset+i]
			if c < '0' || c > '9' {
				return 0, core.NewError("invalid DER time")
			}
			value = value*10 + int(c-'0')
		}
		return value, nil
	}
	var year int
	cursor := 0
	if time.tag == derUTCTime {
		if len(v) != 13 {
			return core.NewError("invalid DER UTCTime")
		}
		yy, err := digits(0, 2)
		if err != nil {
			return err
		}
		if yy >= 50 {
			year = 1900 + yy
		} else {
			year = 2000 + yy
		}
		cursor = 2
	} else {
		if len(v) != 15 {
			return core.NewError("invalid DER GeneralizedTime")
		}
		y, err := digits(0, 4)
		if err != nil {
			return err
		}
		year = y
		cursor = 4
	}
	month, err := digits(cursor, 2)
	if err != nil {
		return err
	}
	day, err := digits(cursor+2, 2)
	if err != nil {
		return err
	}
	hour, err := digits(cursor+4, 2)
	if err != nil {
		return err
	}
	minute, err := digits(cursor+6, 2)
	if err != nil {
		return err
	}
	second, err := digits(cursor+8, 2)
	if err != nil {
		return err
	}
	if v[len(v)-1] != 'Z' {
		return core.NewError("invalid DER time zone")
	}
	days := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	maxDay := 0
	if month >= 1 && month <= 12 {
		maxDay = days[month-1]
		if month == 2 && isLeap(year) {
			maxDay++
		}
	}
	if year < 1970 || month < 1 || month > 12 || day < 1 || day > maxDay || hour > 23 || minute > 59 || second > 59 {
		return core.NewError("invalid DER time value")
	}
	return nil
}

type algorithmIdentifier struct {
	oid        []byte
	parameters *tlv
	encoded    []byte
}

func parseAlgorithm(sequence tlv) (algorithmIdentifier, error) {
	reader := newDerReader(sequence.value)
	oid, err := reader.expect(derOID)
	if err != nil {
		return algorithmIdentifier{}, err
	}
	if err := validateOID(oid); err != nil {
		return algorithmIdentifier{}, err
	}
	result := algorithmIdentifier{oid: oid.value, encoded: sequence.encoded}
	if !reader.empty() {
		param, err := reader.next()
		if err != nil {
			return algorithmIdentifier{}, err
		}
		result.parameters = &param
	}
	if err := reader.finish(); err != nil {
		return algorithmIdentifier{}, err
	}
	return result, nil
}

func nameValue(value tlv) (string, error) {
	bytes := value.value
	text := string(bytes)
	switch value.tag {
	case derUTF8String:
		if !core.IsValidUTF8(text) {
			return "", core.NewError("invalid UTF-8 distinguished name")
		}
		return text, nil
	case derPrintableString:
		for i := 0; i < len(text); i++ {
			c := text[i]
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
				strings.IndexByte(" '()+,-./:=?", c) >= 0
			if !ok || c == 0 {
				return "", core.NewError("invalid PrintableString")
			}
		}
		return text, nil
	case derIA5String:
		for i := 0; i < len(bytes); i++ {
			if bytes[i] >= 0x80 {
				return "", core.NewError("invalid IA5String")
			}
		}
		return text, nil
	case derTeletexString:
		var out strings.Builder
		for _, c := range bytes {
			if c < 0x80 {
				out.WriteByte(c)
			} else {
				out.WriteByte(byte(0xc0 | (c >> 6)))
				out.WriteByte(byte(0x80 | (c & 0x3f)))
			}
		}
		return out.String(), nil
	case derBMPString:
		if len(bytes)%2 != 0 {
			return "", core.NewError("invalid BMP distinguished name")
		}
		var out strings.Builder
		for i := 0; i < len(bytes); i += 2 {
			unit := int(core.BE16(bytes[i:]))
			code := unit
			if unit >= 0xd800 && unit <= 0xdbff {
				if i+4 > len(bytes) {
					return "", core.NewError("invalid UTF-16 distinguished name")
				}
				low := int(core.BE16(bytes[i+2:]))
				if low < 0xdc00 || low > 0xdfff {
					return "", core.NewError("invalid UTF-16 distinguished name")
				}
				code = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
				i += 2
			} else if unit >= 0xdc00 && unit <= 0xdfff {
				return "", core.NewError("invalid UTF-16 distinguished name")
			}
			switch {
			case code < 0x80:
				out.WriteByte(byte(code))
			case code < 0x800:
				out.WriteByte(byte(0xc0 | (code >> 6)))
				out.WriteByte(byte(0x80 | (code & 0x3f)))
			case code < 0x10000:
				out.WriteByte(byte(0xe0 | (code >> 12)))
				out.WriteByte(byte(0x80 | ((code >> 6) & 0x3f)))
				out.WriteByte(byte(0x80 | (code & 0x3f)))
			default:
				out.WriteByte(byte(0xf0 | (code >> 18)))
				out.WriteByte(byte(0x80 | ((code >> 12) & 0x3f)))
				out.WriteByte(byte(0x80 | ((code >> 6) & 0x3f)))
				out.WriteByte(byte(0x80 | (code & 0x3f)))
			}
		}
		return out.String(), nil
	default:
		return "", core.NewError("unsupported FairPlay distinguished-name string")
	}
}

type certNames struct {
	common       []string
	organization []string
	unit         []string
}

type parsedName struct {
	names     certNames
	canonical []byte
}

type nameAttribute struct {
	oid     tlv
	value   tlv
	encoded []byte
}

func parseName(name tlv) (parsedName, error) {
	if name.tag != derSequence {
		return parsedName{}, core.NewError("unexpected DER tag")
	}
	rdns := newDerReader(name.value)
	var result parsedName
	var content []byte
	for !rdns.empty() {
		set, err := rdns.expect(derSet)
		if err != nil {
			return parsedName{}, err
		}
		attributes := newDerReader(set.value)
		var list []nameAttribute
		for !attributes.empty() {
			attribute, err := attributes.expect(derSequence)
			if err != nil {
				return parsedName{}, err
			}
			fields := newDerReader(attribute.value)
			oid, err := fields.expect(derOID)
			if err != nil {
				return parsedName{}, err
			}
			if err := validateOID(oid); err != nil {
				return parsedName{}, err
			}
			value, err := fields.next()
			if err != nil {
				return parsedName{}, err
			}
			if err := fields.finish(); err != nil {
				return parsedName{}, err
			}
			list = append(list, nameAttribute{oid: oid, value: value, encoded: attribute.encoded})
		}
		less := func(a, b nameAttribute) bool {
			if !bytes.Equal(a.oid.encoded, b.oid.encoded) {
				return bytes.Compare(a.oid.encoded, b.oid.encoded) < 0
			}
			return bytes.Compare(a.value.encoded, b.value.encoded) < 0
		}
		sort.SliceStable(list, func(i, j int) bool { return less(list[i], list[j]) })
		for i := 1; i < len(list); i++ {
			if !less(list[i-1], list[i]) {
				return parsedName{}, core.NewError("duplicate DER SET OF element")
			}
		}
		var setContent []byte
		for _, attribute := range list {
			setContent = append(setContent, attribute.encoded...)
			oid := attribute.oid.value
			var err error
			var val string
			switch {
			case equalBytes(oid, 0x55, 0x04, 0x03):
				val, err = nameValue(attribute.value)
				if err == nil {
					result.names.common = append(result.names.common, val)
				}
			case equalBytes(oid, 0x55, 0x04, 0x0a):
				val, err = nameValue(attribute.value)
				if err == nil {
					result.names.organization = append(result.names.organization, val)
				}
			case equalBytes(oid, 0x55, 0x04, 0x0b):
				val, err = nameValue(attribute.value)
				if err == nil {
					result.names.unit = append(result.names.unit, val)
				}
			}
			if err != nil {
				return parsedName{}, err
			}
		}
		content = append(content, encodeTLV(derSet, setContent)...)
	}
	result.canonical = encodeTLV(derSequence, content)
	return result, nil
}

type extensionPair struct {
	oid   tlv
	value []byte
}

type certificate struct {
	tbsDER             []byte
	signatureAlgorithm algorithmIdentifier
	tbsSignature       algorithmIdentifier
	issuer             certNames
	subject            certNames
	keyAlgorithm       algorithmIdentifier
	subjectPublicKey   []byte
	signature          []byte
	extensions         []extensionPair
}

func parseCertificate(der []byte) (certificate, error) {
	outer := newDerReader(der)
	ce, err := outer.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	if err := outer.finish(); err != nil {
		return certificate{}, err
	}
	fields := newDerReader(ce.value)
	tbs, err := fields.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	var result certificate
	sigAlgSeq, err := fields.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	result.signatureAlgorithm, err = parseAlgorithm(sigAlgSeq)
	if err != nil {
		return certificate{}, err
	}
	signature, err := fields.expect(derBitString)
	if err != nil {
		return certificate{}, err
	}
	if err := validateBitString(signature.value); err != nil {
		return certificate{}, err
	}
	result.signature = signature.value
	if err := fields.finish(); err != nil {
		return certificate{}, err
	}

	t := newDerReader(tbs.value)
	var tbsContent []byte
	if version, ok, err := t.optional(0xa0); err != nil {
		return certificate{}, err
	} else if ok {
		inner := newDerReader(version.value)
		integer, err := inner.expect(derInteger)
		if err != nil {
			return certificate{}, err
		}
		if err := inner.finish(); err != nil {
			return certificate{}, err
		}
		if err := validateInteger(integer.value); err != nil {
			return certificate{}, err
		}
		if len(integer.value) != 1 || integer.value[0] > 2 {
			return certificate{}, core.NewError("unsupported X.509 version")
		}
		if integer.value[0] != 0 {
			tbsContent = append(tbsContent, version.encoded...)
		}
	}
	serial, err := t.expect(derInteger)
	if err != nil {
		return certificate{}, err
	}
	if err := validateInteger(serial.value); err != nil {
		return certificate{}, err
	}
	if len(serial.value) > 21 {
		return certificate{}, core.NewError("X.509 serial number is too long")
	}
	tbsContent = append(tbsContent, serial.encoded...)
	tbsSigSeq, err := t.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	result.tbsSignature, err = parseAlgorithm(tbsSigSeq)
	if err != nil {
		return certificate{}, err
	}
	tbsContent = append(tbsContent, tbsSigSeq.encoded...)
	issuerSeq, err := t.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	issuer, err := parseName(issuerSeq)
	if err != nil {
		return certificate{}, err
	}
	result.issuer = issuer.names
	tbsContent = append(tbsContent, issuer.canonical...)
	validity, err := t.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	{
		times := newDerReader(validity.value)
		for i := 0; i < 2; i++ {
			tag, ok := times.peekTag()
			if !ok || (tag != derUTCTime && tag != derGeneralizedTime) {
				return certificate{}, core.NewError("invalid X.509 validity")
			}
			item, err := times.next()
			if err != nil {
				return certificate{}, err
			}
			if err := validateTime(item); err != nil {
				return certificate{}, err
			}
		}
		if err := times.finish(); err != nil {
			return certificate{}, err
		}
	}
	tbsContent = append(tbsContent, validity.encoded...)
	subjectSeq, err := t.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	subject, err := parseName(subjectSeq)
	if err != nil {
		return certificate{}, err
	}
	result.subject = subject.names
	tbsContent = append(tbsContent, subject.canonical...)
	spki, err := t.expect(derSequence)
	if err != nil {
		return certificate{}, err
	}
	{
		info := newDerReader(spki.value)
		keyAlgSeq, err := info.expect(derSequence)
		if err != nil {
			return certificate{}, err
		}
		result.keyAlgorithm, err = parseAlgorithm(keyAlgSeq)
		if err != nil {
			return certificate{}, err
		}
		key, err := info.expect(derBitString)
		if err != nil {
			return certificate{}, err
		}
		if err := validateBitString(key.value); err != nil {
			return certificate{}, err
		}
		result.subjectPublicKey = key.value
		if err := info.finish(); err != nil {
			return certificate{}, err
		}
	}
	tbsContent = append(tbsContent, spki.encoded...)
	for _, tag := range []byte{0x81, 0x82} {
		unique, ok, err := t.optional(tag)
		if err != nil {
			return certificate{}, err
		}
		if ok {
			if err := validateBitString(unique.value); err != nil {
				return certificate{}, err
			}
			tbsContent = append(tbsContent, unique.encoded...)
		}
	}
	if wrapper, ok, err := t.optional(0xa3); err != nil {
		return certificate{}, err
	} else if ok {
		inner := newDerReader(wrapper.value)
		list, err := inner.expect(derSequence)
		if err != nil {
			return certificate{}, err
		}
		if err := inner.finish(); err != nil {
			return certificate{}, err
		}
		items := newDerReader(list.value)
		var listContent []byte
		for !items.empty() {
			extension, err := items.expect(derSequence)
			if err != nil {
				return certificate{}, err
			}
			parts := newDerReader(extension.value)
			oid, err := parts.expect(derOID)
			if err != nil {
				return certificate{}, err
			}
			if err := validateOID(oid); err != nil {
				return certificate{}, err
			}
			extensionContent := append([]byte(nil), oid.encoded...)
			if critical, ok, err := parts.optional(derBoolean); err != nil {
				return certificate{}, err
			} else if ok {
				ca, err := decodeBoolean(critical.value)
				if err != nil {
					return certificate{}, err
				}
				if ca {
					extensionContent = append(extensionContent, critical.encoded...)
				}
			}
			value, err := parts.expect(derOctetString)
			if err != nil {
				return certificate{}, err
			}
			extensionContent = append(extensionContent, value.encoded...)
			if err := parts.finish(); err != nil {
				return certificate{}, err
			}
			result.extensions = append(result.extensions, extensionPair{oid: oid, value: value.value})
			listContent = append(listContent, encodeTLV(derSequence, extensionContent)...)
		}
		tbsContent = append(tbsContent, encodeTLV(0xa3, encodeTLV(derSequence, listContent))...)
	}
	if err := t.finish(); err != nil {
		return certificate{}, err
	}
	result.tbsDER = encodeTLV(derSequence, tbsContent)
	return result, nil
}

func basicConstraintsCA(cert certificate) (bool, error) {
	found := false
	hasFound := false
	for _, ext := range cert.extensions {
		if !equalBytes(ext.oid.value, 0x55, 0x1d, 0x13) {
			continue
		}
		if hasFound {
			return false, core.NewError("duplicate BasicConstraints extension")
		}
		outer := newDerReader(ext.value)
		sequence, err := outer.expect(derSequence)
		if err != nil {
			return false, err
		}
		if err := outer.finish(); err != nil {
			return false, err
		}
		fields := newDerReader(sequence.value)
		ca := false
		if flag, ok, err := fields.optional(derBoolean); err != nil {
			return false, err
		} else if ok {
			ca, err = decodeBoolean(flag.value)
			if err != nil {
				return false, err
			}
		}
		if length, ok, err := fields.optional(derInteger); err != nil {
			return false, err
		} else if ok {
			number, err := unsignedInteger(length.value)
			if err != nil {
				return false, err
			}
			if len(number) > 1 {
				return false, core.NewError("BasicConstraints path length exceeds u8")
			}
		}
		if err := fields.finish(); err != nil {
			return false, err
		}
		found = ca
		hasFound = true
	}
	if !hasFound {
		return false, nil
	}
	return found, nil
}

func rsaVerify(modulus, exponent []byte, hash string, message, signature []byte) bool {
	if len(modulus) == 0 || modulus[0] == 0 {
		return false
	}
	bitsCount := (len(modulus)-1)*8 + bits.Len8(modulus[0])
	if bitsCount < 1024 || bitsCount > 8192 || len(signature) != len(modulus) {
		return false
	}
	if len(exponent) == 0 || exponent[0] == 0 || len(exponent) > 5 || exponent[len(exponent)-1]&1 == 0 {
		return false
	}
	if len(exponent) == 1 && exponent[0] < 3 {
		return false
	}
	return core.RSAPKCS1Verify(modulus, exponent, hash, message, signature)
}

func scinfoWord(data []byte, cursor int) (int, error) {
	if cursor < 0 || cursor > len(data) || len(data)-cursor < 4 {
		return 0, core.NewError("truncated keyfile length")
	}
	return int(core.BE32(data[cursor:])), nil
}

func saturatingSub(a, b int) int {
	if a > b {
		return a - b
	}
	return 0
}

// Trust holds the RSA authority used to authenticate signed keyfiles.
type Trust struct {
	modulus  []byte
	exponent []byte
}

// PinnedTrust returns the fixed public FairPlay certification authority.
func PinnedTrust() *Trust {
	modulus, _ := core.FromHex(authorityModulusHex)
	return &Trust{modulus: modulus, exponent: []byte{1, 0, 1}}
}

// NewSyntheticTrust constructs an independent authority for signed test fixtures.
func NewSyntheticTrust(modulus, exponent []byte) *Trust {
	return &Trust{modulus: append([]byte(nil), modulus...), exponent: append([]byte(nil), exponent...)}
}

func (t *Trust) Verify(variant uint8, prefix, certificateDER, signature []byte) error {
	if len(certificateDER) > (1<<20) || len(signature) != 128 {
		return core.NewError("invalid FairPlay certificate or signature extent")
	}
	cert, err := parseCertificate(certificateDER)
	if err != nil {
		return core.WithContext("parse FairPlay certificate", err)
	}
	sha1WithRSA := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05}
	if !equalBytes(cert.signatureAlgorithm.oid, sha1WithRSA...) ||
		!bytes.Equal(cert.signatureAlgorithm.encoded, cert.tbsSignature.encoded) {
		return core.NewError("unsupported FairPlay authority signature algorithm")
	}
	issuer := cert.issuer
	if len(issuer.common) == 0 || issuer.common[len(issuer.common)-1] != "Apple FairPlay Certification Authority" ||
		len(issuer.organization) != 1 || issuer.organization[0] != "Apple Inc." ||
		len(issuer.unit) != 1 || issuer.unit[0] != "Apple Certification Authority" {
		return core.NewError("unexpected FairPlay certificate authority")
	}
	subject := cert.subject
	subjectOK := len(subject.organization) == 1 && subject.organization[0] == "Apple Inc." &&
		len(subject.unit) == 1 && subject.unit[0] == "Apple FairPlay" && len(subject.common) > 0 &&
		(strings.HasPrefix(subject.common[len(subject.common)-1], "SINF.") ||
			strings.HasPrefix(subject.common[len(subject.common)-1], "AP."))
	if !subjectOK {
		return core.NewError("unexpected FairPlay certificate subject")
	}
	ca, err := basicConstraintsCA(cert)
	if err != nil {
		return err
	}
	if ca {
		return core.NewError("unexpected FairPlay certificate subject")
	}
	authoritySignature, ok := bitStringBytes(cert.signature)
	if !ok {
		return core.NewError("invalid authority signature bit string")
	}
	if len(authoritySignature) != 128 {
		return core.NewError("invalid authority signature length")
	}
	if !rsaVerify(t.modulus, t.exponent, "sha1", cert.tbsDER, authoritySignature) {
		return core.NewError("FairPlay certificate authority signature failed")
	}
	rsaEncryption := []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
	params := cert.keyAlgorithm.parameters
	if !equalBytes(cert.keyAlgorithm.oid, rsaEncryption...) || params == nil || params.tag != derNull || len(params.value) != 0 {
		return core.NewError("unsupported FairPlay public key algorithm")
	}
	keyBytes, ok := bitStringBytes(cert.subjectPublicKey)
	if !ok {
		return core.NewError("invalid RSA public key bit string")
	}
	var modulus, exponent []byte
	{
		reader := newDerReader(keyBytes)
		sequence, err := reader.expect(derSequence)
		if err != nil {
			return err
		}
		values := newDerReader(sequence.value)
		modEl, err := values.expect(derInteger)
		if err != nil {
			return err
		}
		modulus, err = unsignedInteger(modEl.value)
		if err != nil {
			return err
		}
		expEl, err := values.expect(derInteger)
		if err != nil {
			return err
		}
		exponent, err = unsignedInteger(expEl.value)
		if err != nil {
			return err
		}
		if err := values.finish(); err != nil {
			return err
		}
		if err := reader.finish(); err != nil {
			return err
		}
	}
	if len(modulus) != 128 || modulus[0]&0x80 == 0 || !equalBytes(exponent, 1, 0, 1) {
		return core.NewError("unsupported FairPlay RSA key geometry")
	}
	var hash string
	if variant == 1 || variant == 3 {
		hash = "sha1"
	} else if variant == 4 || variant == 5 {
		hash = "sha256"
	} else {
		return core.NewError("unsupported FairPlay keyfile envelope variant")
	}
	if !rsaVerify(modulus, exponent, hash, prefix, signature) {
		return core.NewError("FairPlay signed keyfile prefix authentication failed")
	}
	return nil
}

// Keyfile authenticates a complete envelope including its keyfile class; returns the variant.
func (t *Trust) Keyfile(data []byte, supp bool) (uint8, error) {
	envelope, err := ParseEnvelope(data)
	if err != nil {
		return 0, err
	}
	if supp != (envelope.Variant == 1 || envelope.Variant == 4) {
		return 0, core.NewError("FairPlay keyfile variant disagrees with its file class")
	}
	if err := t.Verify(envelope.Variant, envelope.Prefix, envelope.Certificate, envelope.Signature); err != nil {
		return 0, err
	}
	return envelope.Variant, nil
}

// ParseEnvelope parses a signed keyfile envelope.
func ParseEnvelope(data []byte) (Envelope, error) {
	if len(data) < 12 || len(data) > 128*1024*1024 {
		return Envelope{}, core.NewError("FairPlay keyfile has an invalid size")
	}
	variant := data[0]
	var end, certificateStart, certificateEnd, signatureStart int
	if variant == 1 || variant == 4 {
		countOffset := 4
		if variant == 1 {
			countOffset = 24
		}
		pages, err := scinfoWord(data, countOffset)
		if err != nil {
			return Envelope{}, err
		}
		records := countOffset + 4
		if pages == 0 || pages > saturatingSub(len(data), records+132)/32 {
			return Envelope{}, core.NewError("SUPP page records have invalid bounds")
		}
		end = records + pages*32
		certificateBytes, err := scinfoWord(data, end)
		if err != nil {
			return Envelope{}, err
		}
		start := end + 4
		if certificateBytes == 0 || certificateBytes != saturatingSub(len(data), start+128) {
			return Envelope{}, core.NewError("SUPP certificate and signature have invalid bounds")
		}
		certificateStart = start
		certificateEnd = start + certificateBytes
		signatureStart = certificateEnd
	} else if variant == 3 || variant == 5 {
		if _, err := ParseSupf(data); err != nil {
			return Envelope{}, err
		}
		outerLen, err := scinfoWord(data, 4)
		if err != nil {
			return Envelope{}, err
		}
		end = 8 + outerLen
		if end > len(data) {
			return Envelope{}, core.NewError("FairPlay keyfile has an invalid size")
		}
		certificateBytes, err := scinfoWord(data, end)
		if err != nil {
			return Envelope{}, err
		}
		start := end + 4
		if certificateBytes == 0 || certificateBytes > saturatingSub(len(data), start+4) {
			return Envelope{}, core.NewError("SUPF certificate has invalid bounds")
		}
		certificateEnd = start + certificateBytes
		signatureBytes, err := scinfoWord(data, certificateEnd)
		if err != nil {
			return Envelope{}, err
		}
		signatureStart = certificateEnd + 4
		if signatureBytes != 128 || len(data)-signatureStart != signatureBytes {
			return Envelope{}, core.NewError("SUPF signature has invalid bounds")
		}
		certificateStart = start
	} else {
		return Envelope{}, core.NewError("unsupported FairPlay keyfile envelope variant")
	}
	return Envelope{
		Variant:     variant,
		Prefix:      data[:end],
		Certificate: data[certificateStart:certificateEnd],
		Signature:   data[signatureStart:],
	}, nil
}
