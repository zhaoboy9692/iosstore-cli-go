// Pure-Go, zero-CGO SAP setup certificate parsing and RSA-2048 chain
// verification. Pure-Go ASN.1 certificate parser and verifier.
// It slices bytes, parses ASN.1/DER, and runs
// the two PKCS#1 v1.5 SHA-1 verifications with math/big + crypto/sha1.
package sap

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// appleRootCAHex is the 1215-byte DER encoding of the Apple Root CA
// (CN=Apple Root CA, valid 2006-04-25 → 2035-02-09). AppleMediaServices
// embeds these exact bytes XOR-0x2d at file offset 0x99c4d7; this literal is
// the decoded result and yields the restored FairPlay root key.
const appleRootCAHex = "" +
	"308204bb308203a3a003020102020102300d06092a864886f70d010105050030" +
	"62310b300906035504061302555331133011060355040a130a4170706c652049" +
	"6e632e31263024060355040b131d4170706c652043657274696669636174696f" +
	"6e20417574686f72697479311630140603550403130d4170706c6520526f6f74" +
	"204341301e170d3036303432353231343033365a170d33353032303932313430" +
	"33365a3062310b300906035504061302555331133011060355040a130a417070" +
	"6c6520496e632e31263024060355040b131d4170706c65204365727469666963" +
	"6174696f6e20417574686f72697479311630140603550403130d4170706c6520" +
	"526f6f7420434130820122300d06092a864886f70d01010105000382010f0030" +
	"82010a0282010100e491a9091f91db1e4750eb05ed5e79842deb36a2574c55ec" +
	"8b1989def94b6cf507ab223002e8183ef85009d37f41a898f9d1ca669c246b11" +
	"d0a3bbe41b2ac31f959e7a0ca4478b5bd4163733cbc40f4dce1469d1c91972f5" +
	"5d0ed57f5f9bf22503ba558f4d5d0df1643523154b15591db394f7f69c9ecf50" +
	"bac15850678f08b420f7cbac2c206f70b63f01308cb743cf0f9d3df32b49281a" +
	"c8feceb5b90ed95e1cd6cb3db53aadf40f0e00920bb121162e74d53c0ddb6216" +
	"aba37192475355c1af2f41b3f8fbe370cde6a34c457e1f4c6b50964189c47462" +
	"0b10834187338a81b13058ec5a04328c68b38f1dde6573ff675e65bc49d8769f" +
	"331465a17794c92d0203010001a382017a30820176300e0603551d0f0101ff04" +
	"0403020106300f0603551d130101ff040530030101ff301d0603551d0e041604" +
	"142bd06947947609fef46b8d2e40a6f7474d7f085e301f0603551d2304183016" +
	"80142bd06947947609fef46b8d2e40a6f7474d7f085e308201110603551d2004" +
	"820108308201043082010006092a864886f7636405013081f2302a06082b0601" +
	"0505070201161e68747470733a2f2f7777772e6170706c652e636f6d2f617070" +
	"6c6563612f3081c306082b060105050702023081b61a81b352656c69616e6365" +
	"206f6e207468697320636572746966696361746520627920616e792070617274" +
	"7920617373756d657320616363657074616e6365206f6620746865207468656e" +
	"206170706c696361626c65207374616e64617264207465726d7320616e642063" +
	"6f6e646974696f6e73206f66207573652c20636572746966696361746520706f" +
	"6c69637920616e642063657274696669636174696f6e20707261637469636520" +
	"73746174656d656e74732e300d06092a864886f70d010105050003820101005c" +
	"36994c2d78b7ed8c9bdcf3779bf276d277304fc11f8583851b993d4737f2a99b" +
	"408e2cd4b19012d8bef4739beed2640fcb794f34d8a23ef978ff6bc807ec7d39" +
	"838b5320d338c4b1bf9a4f0a6bff2bfc59a705097c174056111e74d3b78b233b" +
	"47a3d56f24e2ebd1b770df0f45e127caf16d78ede7b51717a8dc7e2235ca25d5" +
	"d90fd66bd4a2242311f7a1ac8f738160c61b5b092f92b2f84448f060389e15f5" +
	"3d2667208a336af70d82cfdeeba32ff9536a5b64c0633377f73a072c56ebda0f" +
	"210edaba73194fb5d9367fc18755d9a799b93242fbd8d5719e7ea152b71bbd93" +
	"4224122ac70f1db64d9c5e63c84b801750aa8ad5dae4fcd0090737b0757521"

// appleRootCADER is the decoded embedded Apple Root CA certificate.
var appleRootCADER = mustDecodeHex(appleRootCAHex)

// pkcs1SHA1Prefix is the DER DigestInfo prefix (including the leading 0x00
// separator) of a PKCS#1 v1.5 SHA-1 signature block.
var pkcs1SHA1Prefix = []byte{
	0x00, 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
}

func mustDecodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("sap: invalid embedded root certificate hex: " + err.Error())
	}
	return b
}

// ParsedSetupCert is the result of parsing the SAP setup certificate bundle.
type ParsedSetupCert struct {
	Serial          []byte        // 8-byte leaf certificate serial number
	LeafPubKey      *rsa.PublicKey // 2048-bit leaf RSA public key (N, e)
	IntermediateDER []byte        // cert1: intermediate Apple Root CA, signed by the embedded root
	LeafDER         []byte        // cert2: leaf Apple System Integration CA, signed by cert1
}

// x509Parsed holds the fields of an X.509 DER certificate needed for chain
// verification.
type x509Parsed struct {
	tbs       []byte   // full TBS DER encoding, including the outer SEQUENCE header
	signature []byte   // signature bytes (BIT STRING unused-bits byte stripped)
	modulus   *big.Int // RSA modulus n
	exponent  int      // RSA public exponent e
	serial    []byte   // serial-number INTEGER content bytes
}

// readTLV reads one DER TLV at offset off and returns its tag, content start,
// content length, and the offset just past the value.
func readTLV(b []byte, off int) (tag byte, start, length, next int, err error) {
	if off < 0 || off >= len(b) {
		return 0, 0, 0, 0, errors.New("sap: DER offset out of range")
	}
	tag = b[off]
	off++
	if tag&0x1f == 0x1f {
		// High tag-number form; not present in these certificates, but handled
		// for completeness.
		for {
			if off >= len(b) {
				return 0, 0, 0, 0, errors.New("sap: truncated DER high-tag number")
			}
			c := b[off]
			off++
			if c&0x80 == 0 {
				break
			}
		}
	}
	if off >= len(b) {
		return 0, 0, 0, 0, errors.New("sap: truncated DER length")
	}
	l := int(b[off])
	off++
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 {
			return 0, 0, 0, 0, errors.New("sap: unsupported DER long-form length")
		}
		if off+n > len(b) {
			return 0, 0, 0, 0, errors.New("sap: truncated DER long-form length")
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[off+i])
		}
		off += n
	}
	if l < 0 || off+l > len(b) {
		return 0, 0, 0, 0, errors.New("sap: truncated DER value")
	}
	return tag, off, l, off + l, nil
}

// parseCertDER extracts the RSA fields needed for chain verification from a
// single X.509 DER certificate. It is a minimal, dependency-free port of the
// ASN.1 certificate parser.
func parseCertDER(der []byte) (*x509Parsed, error) {
	tag, s0, _, _, err := readTLV(der, 0)
	if err != nil {
		return nil, err
	}
	if tag != 0x30 {
		return nil, fmt.Errorf("sap: certificate outer element is 0x%02x, want SEQUENCE", tag)
	}

	_, ts, _, tbsEnd, err := readTLV(der, s0)
	if err != nil {
		return nil, err
	}
	// tbs spans the outer 30 82 .. header through the end of the TBS SEQUENCE.
	tbs := der[s0:tbsEnd]

	type kid struct {
		start int
		len   int
	}
	kids := make([]kid, 0, 8)
	off := ts
	for off < tbsEnd {
		_, cs, l, nx, err := readTLV(der, off)
		if err != nil {
			return nil, err
		}
		kids = append(kids, kid{start: cs, len: l})
		off = nx
	}
	if len(kids) < 7 {
		return nil, errors.New("sap: certificate TBS has too few fields")
	}

	serial := append([]byte(nil), der[kids[1].start:kids[1].start+kids[1].len]...)

	// subjectPublicKeyInfo (kids[6]): SEQUENCE { alg SEQUENCE, BIT STRING key }.
	spki0 := kids[6].start
	_, alg0, algl, _, err := readTLV(der, spki0)
	if err != nil {
		return nil, err
	}
	_, bs0, bsl, _, err := readTLV(der, alg0+algl)
	if err != nil {
		return nil, err
	}
	if bs0 >= len(der) || der[bs0] != 0x00 {
		return nil, errors.New("sap: subjectPublicKey BIT STRING has non-zero unused bits")
	}
	rsaDER := der[bs0+1 : bs0+bsl]

	_, r0, _, _, err := readTLV(rsaDER, 0)
	if err != nil {
		return nil, err
	}
	_, m0, ml, _, err := readTLV(rsaDER, r0)
	if err != nil {
		return nil, err
	}
	modulus := rsaDER[m0 : m0+ml]
	if len(modulus) == 0 {
		return nil, errors.New("sap: empty RSA modulus")
	}
	if modulus[0] == 0x00 {
		modulus = modulus[1:]
	}
	_, e0, el, _, err := readTLV(rsaDER, m0+ml)
	if err != nil {
		return nil, err
	}
	exponent := 0
	for _, c := range rsaDER[e0 : e0+el] {
		exponent = exponent<<8 | int(c)
	}

	// signatureAlgorithm SEQUENCE then BIT STRING signatureValue.
	_, sa0, sal, _, err := readTLV(der, tbsEnd)
	if err != nil {
		return nil, err
	}
	_, sg0, sgl, _, err := readTLV(der, sa0+sal)
	if err != nil {
		return nil, err
	}
	sig := der[sg0 : sg0+sgl]
	if len(sig) == 0 {
		return nil, errors.New("sap: empty signature BIT STRING")
	}
	if sig[0] == 0x00 {
		sig = sig[1:]
	}

	return &x509Parsed{
		tbs:       tbs,
		signature: sig,
		modulus:   new(big.Int).SetBytes(modulus),
		exponent:  exponent,
		serial:    serial,
	}, nil
}

// ParseSetupCertBundle parses the SAP setup certificate bundle:
//
//	01 02 00 00 | u16BE len1 | cert1 (len1 bytes) | u32BE len2 | cert2 (len2 bytes)
//
// It returns the leaf (cert2) 8-byte serial number, the leaf 2048-bit RSA
// public key, and the raw DER of the intermediate (cert1) and leaf (cert2)
// certificates.
func ParseSetupCertBundle(data []byte) (*ParsedSetupCert, error) {
	if len(data) < 10 {
		return nil, errors.New("sap: setup certificate bundle too short")
	}
	if data[0] != 0x01 || data[1] != 0x02 || data[2] != 0x00 || data[3] != 0x00 {
		return nil, errors.New("sap: unexpected setup certificate bundle header")
	}

	len1 := int(binary.BigEndian.Uint16(data[4:6]))
	off := 6
	if off+len1 > len(data) {
		return nil, fmt.Errorf("sap: truncated intermediate certificate (need %d bytes)", len1)
	}
	cert1 := data[off : off+len1]
	off += len1

	if off+4 > len(data) {
		return nil, errors.New("sap: truncated leaf certificate length")
	}
	len2 := int(binary.BigEndian.Uint32(data[off : off+4]))
	off += 4
	if off+len2 > len(data) {
		return nil, fmt.Errorf("sap: truncated leaf certificate (need %d bytes)", len2)
	}
	cert2 := data[off : off+len2]
	off += len2

	if off != len(data) {
		return nil, fmt.Errorf("sap: setup certificate bundle has %d trailing bytes", len(data)-off)
	}

	leaf, err := parseCertDER(cert2)
	if err != nil {
		return nil, fmt.Errorf("sap: leaf certificate: %w", err)
	}

	return &ParsedSetupCert{
		Serial:          append([]byte(nil), leaf.serial...),
		LeafPubKey:      &rsa.PublicKey{N: leaf.modulus, E: leaf.exponent},
		IntermediateDER: append([]byte(nil), cert1...),
		LeafDER:         append([]byte(nil), cert2...),
	}, nil
}

// VerifySetupCertChain verifies the two RSA-2048 PKCS#1 v1.5 SHA-1 signatures
// that bind the bundle's certificates:
//
//	cert1 (intermediate) is signed by the embedded Apple Root CA (N0), and
//	cert2 (leaf)         is signed by cert1 (N1).
//
// Both verifications hash the full TBS DER encoding, including the outer
// 30 82 ... SEQUENCE header.
func VerifySetupCertChain(p *ParsedSetupCert) error {
	if p == nil {
		return errors.New("sap: nil setup certificate bundle")
	}
	root, err := parseCertDER(appleRootCADER)
	if err != nil {
		return fmt.Errorf("sap: embedded root certificate: %w", err)
	}
	intermediate, err := parseCertDER(p.IntermediateDER)
	if err != nil {
		return fmt.Errorf("sap: intermediate certificate: %w", err)
	}
	leaf, err := parseCertDER(p.LeafDER)
	if err != nil {
		return fmt.Errorf("sap: leaf certificate: %w", err)
	}

	if err := verifyRSASHA1(intermediate.signature, root.modulus, root.exponent, intermediate.tbs); err != nil {
		return fmt.Errorf("sap: intermediate certificate signature (root -> cert1): %w", err)
	}
	if err := verifyRSASHA1(leaf.signature, intermediate.modulus, intermediate.exponent, leaf.tbs); err != nil {
		return fmt.Errorf("sap: leaf certificate signature (cert1 -> cert2): %w", err)
	}
	return nil
}

// verifyRSASHA1 performs a raw PKCS#1 v1.5 SHA-1 RSA verification:
// m = sig^e mod n, then checks the embedded SHA-1 digest equals sha1(tbs).
func verifyRSASHA1(sig []byte, n *big.Int, e int, tbs []byte) error {
	m := new(big.Int).Exp(
		new(big.Int).SetBytes(sig),
		big.NewInt(int64(e)),
		n,
	)
	block := make([]byte, 256)
	m.FillBytes(block)
	idx := bytes.Index(block, pkcs1SHA1Prefix)
	if idx < 0 {
		return errors.New("PKCS#1 v1.5 SHA-1 DigestInfo prefix not found")
	}
	if idx+36 > len(block) {
		return errors.New("PKCS#1 v1.5 SHA-1 digest out of range")
	}
	want := sha1.Sum(tbs)
	if !bytes.Equal(block[idx+16:idx+36], want[:]) {
		return errors.New("SHA-1 digest mismatch")
	}
	return nil
}
