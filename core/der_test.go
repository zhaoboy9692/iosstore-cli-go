package core

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func hxMust(t *testing.T, s string) []byte {
	t.Helper()
	var clean strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			clean.WriteByte(c)
		}
	}
	if clean.String() == `""` || clean.String() == "-" {
		return nil
	}
	b, err := FromHex(clean.String())
	if err != nil {
		t.Fatalf("FromHex(%q): %v", s, err)
	}
	return b
}

func TestDERReaderAndScalars(t *testing.T) {
	data := hxMust(t, "300e 020105 a004 04026162 810101 0500")
	top := NewDERReader(data)
	seq, err := top.Expect(DERTagSequence)
	if err != nil {
		t.Fatal(err)
	}
	if err := top.Finish(); err != nil {
		t.Fatal(err)
	}
	if !seq.Constructed() || len(seq.Encoded) != len(data) {
		t.Fatal("sequence metadata mismatch")
	}

	r := NewDERReader(seq.Value)
	if p, err := r.Peek(); err != nil || p.Tag != DERTagInteger {
		t.Fatal("peek failed")
	}
	if opt, err := r.Optional(DERTagOctetString); err != nil || opt != nil {
		t.Fatal("optional mismatch should leave cursor")
	}
	intEl, err := r.Expect(DERTagInteger)
	if err != nil {
		t.Fatal(err)
	}
	u, err := DERUnsignedInteger(intEl)
	if err != nil || HexLower(u) != "05" {
		t.Fatalf("unsigned int = %x, %v", u, err)
	}
	ctxEl, err := r.Next()
	if err != nil || ctxEl.ContextNumber() != 0 || !ctxEl.Constructed() {
		t.Fatal("context element mismatch")
	}
	if HexLower(ctxEl.Encoded) != "a00404026162" {
		t.Fatalf("ctx encoded = %x", ctxEl.Encoded)
	}
	imp, err := r.Optional(0x81)
	if err != nil || imp == nil || imp.ContextNumber() != 1 || imp.Constructed() {
		t.Fatal("implicit context mismatch")
	}
	if _, err := r.Expect(DERTagInteger); err == nil {
		t.Fatal("expected tag mismatch")
	}
	if _, err := r.Expect(DERTagNull); err != nil {
		t.Fatal(err)
	}
	if !r.Empty() {
		t.Fatal("expected empty")
	}
	if err := r.Finish(); err != nil {
		t.Fatal(err)
	}
}

func TestDERRejectsNonCanonical(t *testing.T) {
	badCases := []string{
		"3080020101 0000",     // indefinite length
		"30810102 01",         // long form for short length
		"3082007f 00",         // leading zero
		"0482000100",          // non-minimal
		"3003 0201",           // truncated value
		"30",                  // missing length
		"3082 01",             // truncated length bytes
		"1f2201 00",           // high tag number
		"0000",                // EOC
		"0485 0000000001 00",  // length too large
	}
	for _, tc := range badCases {
		r := NewDERReader(hxMust(t, tc))
		if _, err := r.Next(); err == nil {
			t.Fatalf("expected error for %s", tc)
		}
	}
}

func TestDEROIDToString(t *testing.T) {
	cases := [][2]string{
		{"2a864886f70d010105", "1.2.840.113549.1.1.5"},
		{"2a864886f70d010101", "1.2.840.113549.1.1.1"},
		{"2a8648ce3d030107", "1.2.840.10045.3.1.7"},
		{"2b0e03021a", "1.3.14.3.2.26"},
		{"551d13", "2.5.29.19"},
		{"8837", "2.999"},
		{"00", "0.0"},
		{"27", "0.39"},
		{"28", "1.0"},
		{"608648016503040201", "2.16.840.1.101.3.4.2.1"},
	}
	for _, tc := range cases {
		got, err := DEROIDToString(hxMust(t, tc[0]))
		if err != nil || got != tc[1] {
			t.Fatalf("OID(%s) = %q, %v (want %q)", tc[0], got, err, tc[1])
		}
	}
	for _, bad := range []string{"", "2a86", "2a8001", "2affffffffffffffffff7f"} {
		if _, err := DEROIDToString(hxMust(t, bad)); err == nil {
			t.Fatalf("expected error for bad OID %q", bad)
		}
	}
}

func TestDERX509ChainFixture(t *testing.T) {
	parseCert := func(b []byte) (tbsEncoded, sig, mod, exp []byte, sigOID string, err error) {
		top := NewDERReader(b)
		certSeq, err := top.Expect(DERTagSequence)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		if err := top.Finish(); err != nil {
			return nil, nil, nil, nil, "", err
		}
		cert := NewDERReader(certSeq.Value)
		tbsEl, err := cert.Expect(DERTagSequence)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		sigAlgEl, err := cert.Expect(DERTagSequence)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		sigBits, err := cert.Expect(DERTagBitString)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		if err := cert.Finish(); err != nil {
			return nil, nil, nil, nil, "", err
		}
		sig, err = DERBitString(sigBits)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		alg := NewDERReader(sigAlgEl.Value)
		oidEl, err := alg.Expect(DERTagOID)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		sigOID, err = DEROIDToString(oidEl.Value)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		tbs := NewDERReader(tbsEl.Value)
		_, _ = tbs.Optional(0xa0)
		if _, err := tbs.Expect(DERTagInteger); err != nil {
			return nil, nil, nil, nil, "", err
		}
		if _, err := tbs.Expect(DERTagSequence); err != nil {
			return nil, nil, nil, nil, "", err
		}
		if _, err := tbs.Expect(DERTagSequence); err != nil {
			return nil, nil, nil, nil, "", err
		}
		if _, err := tbs.Expect(DERTagSequence); err != nil {
			return nil, nil, nil, nil, "", err
		}
		if _, err := tbs.Expect(DERTagSequence); err != nil {
			return nil, nil, nil, nil, "", err
		}
		spkiEl, err := tbs.Expect(DERTagSequence)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		spki := NewDERReader(spkiEl.Value)
		if _, err := spki.Expect(DERTagSequence); err != nil {
			return nil, nil, nil, nil, "", err
		}
		kbEl, err := spki.Expect(DERTagBitString)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		kb, err := DERBitString(kbEl)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		outer := NewDERReader(kb)
		rsaEl, err := outer.Expect(DERTagSequence)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		rsaR := NewDERReader(rsaEl.Value)
		modEl, err := rsaR.Expect(DERTagInteger)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		expEl, err := rsaR.Expect(DERTagInteger)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		mod, err = DERUnsignedInteger(modEl)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		exp, err = DERUnsignedInteger(expEl)
		if err != nil {
			return nil, nil, nil, nil, "", err
		}
		return tbsEl.Encoded, sig, mod, exp, sigOID, nil
	}

	caDER, err := os.ReadFile(testDataPath("core/der_test_ca.der"))
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := os.ReadFile(testDataPath("core/der_test_leaf.der"))
	if err != nil {
		t.Fatal(err)
	}
	caTBS, caSig, caMod, caExp, _, err := parseCert(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTBS, leafSig, leafMod, leafExp, leafOID, err := parseCert(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if leafOID != "1.2.840.113549.1.1.5" {
		t.Fatalf("leafOID = %q", leafOID)
	}
	if HexLower(leafExp) != "010001" || len(leafMod) != 128 || len(leafSig) != 128 {
		t.Fatal("unexpected RSA parameters")
	}
	if !RSAPKCS1Verify(caMod, caExp, "sha1", leafTBS, leafSig) {
		t.Fatal("CA failed to verify leaf")
	}
	if !RSAPKCS1Verify(caMod, caExp, "sha1", caTBS, caSig) {
		t.Fatal("CA self-signature failed")
	}
	if RSAPKCS1Verify(leafMod, leafExp, "sha1", leafTBS, leafSig) {
		t.Fatal("leaf should not verify itself")
	}
	tampered := bytes.Clone(leafTBS)
	tampered[len(tampered)-1] ^= 1
	if RSAPKCS1Verify(caMod, caExp, "sha1", tampered, leafSig) {
		t.Fatal("tampered TBS should fail verification")
	}
}
