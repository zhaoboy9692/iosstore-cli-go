package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"iosstore/adi"
	"iosstore/sap"
)

// ---------------------------------------------------------------------------
// Import-isolation audit
// ---------------------------------------------------------------------------

// TestPureCryptoZeroRuntimeImportAudit parses every SAP/ADI *pure* Go source
// file and rejects direct imports of iosstore/runtime or C. The globs include
// the *_test.go files that match them; test-only dependencies are part of the
// isolation contract too.
func TestPureCryptoZeroRuntimeImportAudit(t *testing.T) {
	dirs := []string{
		filepath.Join("..", "sap"),
		filepath.Join("..", "adi"),
	}
	patterns := []string{"*_pure.go", "pure_*.go"}

	seen := make(map[string]bool)
	var files []string
	for _, dir := range dirs {
		for _, pattern := range patterns {
			matches, err := filepath.Glob(filepath.Join(dir, pattern))
			if err != nil {
				t.Fatalf("glob %s/%s: %v", dir, pattern, err)
			}
			for _, path := range matches {
				clean := filepath.Clean(path)
				if !seen[clean] {
					seen[clean] = true
					files = append(files, clean)
				}
			}
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("import audit matched no SAP/ADI pure source files")
	}

	fset := token.NewFileSet()
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Errorf("%s: invalid import literal %s: %v", path, spec.Path.Value, err)
				continue
			}
			if importPath == "iosstore/runtime" || importPath == "C" {
				pos := fset.Position(spec.Pos())
				t.Errorf("%s:%d imports forbidden package %q", path, pos.Line, importPath)
			}
		}
	}
	t.Logf("audited %d pure SAP/ADI files: no iosstore/runtime or C imports", len(files))
}

// ---------------------------------------------------------------------------
// SAP pure full-chain regression
// ---------------------------------------------------------------------------

func pureE2ERead(t *testing.T, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(parts...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("optional sample fixture %s not present: %v", path, err)
	}
	return raw
}

func pureE2EFill(n, mul, add int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i*mul + add)
	}
	return out
}

// TestPureSAPFullChainE2E exercises the deterministic pure-Go SAP chain:
// certificate verification -> step-1/step-2 handshake -> setup-reply acceptance
// -> sign bridge -> SSA tag -> canonical version-2 envelope construction.
//
// Fixture parity holds for the handshake request/reply, the reply trailer, and
// the bridge outputs (nonce, blob2, blob3, blob4) of signature.bin. The tag in
// signature.bin was captured from the first dynamic signing call, while the
// pure SSA tag API is deliberately fixed to the post-warmup snapshot session;
// the envelope assertion therefore compares the SSA tag against its own
// fixed-session golden and does not substitute the captured fixture tag.
func TestPureSAPFullChainE2E(t *testing.T) {
	const (
		r1     = uint32(0x11111111)
		r2     = uint32(0x22222222)
		r3     = uint32(0x33333333)
		tvSec  = uint32(1700000000)
		tvUsec = uint32(0)
	)

	certBundle := pureE2ERead(t, "..", "..", "analysis", "samples", "setup-cert.bin")
	wantRequest := pureE2ERead(t, "..", "..", "analysis", "samples", "setup-request.bin")
	setupReply := pureE2ERead(t, "..", "..", "analysis", "samples", "setup-reply.bin")
	signatureSample := pureE2ERead(t, "..", "..", "analysis", "samples", "signature.bin")

	// 1. Certificate chain verification.
	parsedCert, err := sap.ParseSetupCertBundle(certBundle)
	if err != nil {
		t.Fatalf("ParseSetupCertBundle: %v", err)
	}
	if err := sap.VerifySetupCertChain(parsedCert); err != nil {
		t.Fatalf("VerifySetupCertChain: %v", err)
	}

	// 2. Handshake setup request (354/354B fixture parity).
	h, err := sap.NewPureSAPHandshake(r1, r2, r3, tvSec, tvUsec)
	if err != nil {
		t.Fatalf("NewPureSAPHandshake: %v", err)
	}
	if err := h.VerifySetupCert(certBundle); err != nil {
		t.Fatalf("Handshake.VerifySetupCert: %v", err)
	}
	if !bytes.Equal(h.Req354[:], wantRequest) {
		t.Fatalf("Req354 differs from setup-request.bin")
	}

	// 3. Reply acceptance (1428B reply, 1248B p2/p3, post-pass and 159B trailer).
	if err := h.AcceptSetupReply(setupReply); err != nil {
		t.Fatalf("AcceptSetupReply: %v", err)
	}
	if len(h.P2) != 1248 || len(h.P3) != 1248 {
		t.Fatalf("P2/P3 lengths = (%d, %d), want (1248, 1248)", len(h.P2), len(h.P3))
	}
	if h.PostPass == nil {
		t.Fatal("AcceptSetupReply left PostPass nil")
	}
	wantBlob4 := setupReply[len(setupReply)-159:]
	if !bytes.Equal(h.Blob4[:], wantBlob4) {
		t.Fatal("handshake Blob4 differs from setup-reply trailer")
	}
	extractedBlob4, err := sap.ExtractBlob4FromReply(setupReply)
	if err != nil {
		t.Fatalf("ExtractBlob4FromReply: %v", err)
	}
	if !bytes.Equal(extractedBlob4, h.Blob4[:]) {
		t.Fatal("ExtractBlob4FromReply differs from handshake Blob4")
	}

	fixtureEnv, err := sap.ParseSignEnvelope(signatureSample)
	if err != nil {
		t.Fatalf("ParseSignEnvelope(signature.bin): %v", err)
	}
	if len(fixtureEnv.Blob2) != 256 || len(fixtureEnv.Blob3) != 25 || len(fixtureEnv.Blob4) != 159 {
		t.Fatalf("fixture blob lengths = (%d, %d, %d), want (256, 25, 159)",
			len(fixtureEnv.Blob2), len(fixtureEnv.Blob3), len(fixtureEnv.Blob4))
	}

	// 4. Sign bridge: nonce, blob2, blob3 and blob4 must match the fixture
	// captured from the first signing call.
	bridge, err := sap.DeriveSAPSignBridgePure(r1, r2, r3, tvSec, tvUsec, h.P3, h.PostKey, h.Blob4)
	if err != nil {
		t.Fatalf("DeriveSAPSignBridgePure: %v", err)
	}
	if !bytes.Equal(bridge.Blob2[:], fixtureEnv.Blob2) {
		t.Fatal("bridge Blob2 differs from signature.bin blob2")
	}
	if !bytes.Equal(bridge.Blob3, fixtureEnv.Blob3) {
		t.Fatal("bridge Blob3 differs from signature.bin blob3")
	}
	if !bytes.Equal(bridge.Blob4[:], fixtureEnv.Blob4) {
		t.Fatal("bridge Blob4 differs from signature.bin blob4")
	}
	nonce := bridge.NextNonce()
	if nonce != fixtureEnv.Nonce {
		t.Fatalf("first bridge nonce = %x, want fixture nonce %x", nonce, fixtureEnv.Nonce)
	}

	// 5. SSA tag computation for an arbitrary message in the fixed pure-Go
	// session snapshot. The expected tag is the fixed-session golden and is
	// independent of the captured first-call dynamic-session fixture tag.
	const ssaMsg = "hello"
	const wantSSATagHex = "13f14369315c30ce5f4ac1cb7f560463"
	tag := sap.ComputeSAPSignTag16SSAPure([]byte(ssaMsg))
	wantTagBytes, err := hex.DecodeString(wantSSATagHex)
	if err != nil {
		t.Fatalf("decode SSA golden tag: %v", err)
	}
	if !bytes.Equal(tag[:], wantTagBytes) {
		t.Fatalf("SSA tag(%q) = %x, want %s", ssaMsg, tag, wantSSATagHex)
	}
	if tag == fixtureEnv.Tag {
		t.Fatalf("unexpected: fixed-session SSA tag equals the dynamic first-call fixture tag")
	}
	if got := sap.ComputeSAPSignDigest20SSAPure([]byte(ssaMsg)); len(got) != 20 {
		t.Fatalf("digest20 length = %d, want 20", len(got))
	}

	// 6. Canonical version-2 envelope construction with the bridge outputs and
	// the freshly computed SSA tag. The non-tag bytes must match the fixture's
	// outer and body framing exactly.
	env := sap.SignEnvelope{
		Version: 2,
		Nonce:   nonce,
		Tag:     tag,
		Blob2:   append([]byte(nil), bridge.Blob2[:]...),
		Blob3:   append([]byte(nil), bridge.Blob3...),
		Blob4:   append([]byte(nil), bridge.Blob4[:]...),
	}
	built, err := sap.BuildSignEnvelope(env)
	if err != nil {
		t.Fatalf("BuildSignEnvelope: %v", err)
	}
	if len(built) != len(signatureSample) {
		t.Fatalf("built envelope length = %d, want fixture length %d", len(built), len(signatureSample))
	}
	if !bytes.Equal(built[1:17], signatureSample[1:17]) {
		t.Fatal("envelope nonce bytes differ from fixture")
	}
	if !bytes.Equal(built[17:33], tag[:]) {
		t.Fatal("envelope tag bytes do not equal computed SSA tag")
	}
	if !bytes.Equal(built[33:], signatureSample[33:]) {
		t.Fatal("envelope body/length/padding bytes differ from fixture")
	}
	if got := binary.BigEndian.Uint32(built[33:37]); got != 464 {
		t.Fatalf("envelope body length = %d, want 464", got)
	}
	roundTrip, err := sap.ParseSignEnvelope(built)
	if err != nil {
		t.Fatalf("ParseSignEnvelope(built): %v", err)
	}
	if roundTrip.Version != env.Version || roundTrip.Nonce != env.Nonce || roundTrip.Tag != env.Tag ||
		!bytes.Equal(roundTrip.Blob2, env.Blob2) || !bytes.Equal(roundTrip.Blob3, env.Blob3) ||
		!bytes.Equal(roundTrip.Blob4, env.Blob4) {
		t.Fatal("built envelope fields changed across ParseSignEnvelope round trip")
	}
	if got, err := sap.BuildSignEnvelope(*roundTrip); err != nil || !bytes.Equal(got, built) {
		t.Fatalf("envelope is not canonically stable: err=%v", err)
	}
	t.Logf("SAP chain verified: cert, request 354B, reply 1428B, bridge nonce/blob2/blob3/blob4 fixture parity, fixed-session SSA tag=%x; fixture tag=%x reflects first-call dynamic session", tag, fixtureEnv.Tag)
}

// ---------------------------------------------------------------------------
// ADI pure full-chain regression
// ---------------------------------------------------------------------------

func pureE2EADIPB(t *testing.T, seed byte) []byte {
	t.Helper()
	buf := make([]byte, 515)
	for i := range buf {
		buf[i] = byte(i*53 + int(seed)*29 + 17)
	}
	tag, err := adi.ComputeADIPBTag(buf)
	if err != nil {
		t.Fatalf("ComputeADIPBTag: %v", err)
	}
	copy(buf[len(buf)-len(tag):], tag[:])
	if err := adi.VerifyADIPBTag(buf); err != nil {
		t.Fatalf("VerifyADIPBTag(synthetic): %v", err)
	}
	return buf
}

func pureE2ESPIM(t *testing.T) ([]byte, *adi.SPIMPacket) {
	t.Helper()
	var key [adi.SPIMKeyBlockLen]byte
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	in := &adi.SPIMPacket{
		Header:     adi.SPIMHeaderMagic,
		Opaque:     pureE2EFill(240, 7, 3),
		KeyBlock:   key,
		SubKind:    4,
		SubPayload: pureE2EFill(52, 13, 5),
		Tail:       []byte{0x00, 0x00, 0x00},
	}
	raw, err := adi.BuildSPIM(in)
	if err != nil {
		t.Fatalf("BuildSPIM: %v", err)
	}
	if len(raw) != 347 {
		t.Fatalf("synthetic SPIM length = %d, want 347", len(raw))
	}
	if err := adi.VerifySPIMTag(raw); err != nil {
		t.Fatalf("VerifySPIMTag(synthetic): %v", err)
	}
	parsed, err := adi.ParseSPIM(raw)
	if err != nil {
		t.Fatalf("ParseSPIM(synthetic): %v", err)
	}
	rebuilt, err := adi.BuildSPIM(parsed)
	if err != nil {
		t.Fatalf("BuildSPIM(parsed): %v", err)
	}
	if !bytes.Equal(rebuilt, raw) {
		t.Fatal("SPIM parse/build round trip is not byte-identical")
	}
	return raw, parsed
}

func pureE2ECPIM(t *testing.T, sp *adi.SPIMPacket) ([]byte, *adi.CPIMPacket) {
	t.Helper()
	var nonce [adi.CPIMNonceLen]byte
	for i := range nonce {
		nonce[i] = byte(0x10 + i)
	}
	var mac [adi.CPIMMACLen]byte
	for i := range mac {
		mac[i] = byte(0x40 + i)
	}
	in := &adi.CPIMPacket{
		Header:     adi.CPIMHeaderMagic,
		Nonce:      nonce,
		P0:         pureE2EFill(adi.CPIMP0Len, 5, 1),
		P1:         pureE2EFill(adi.CPIMP1Len, 11, 2),
		P2:         pureE2EFill(adi.CPIMP2Len, 17, 3),
		MAC:        mac,
		SubLen:     sp.SubLen,
		SubKind:    sp.SubKind,
		SubPayload: append([]byte(nil), sp.SubPayload...),
	}
	raw, err := adi.BuildCPIM(in)
	if err != nil {
		t.Fatalf("BuildCPIM: %v", err)
	}
	if len(raw) != adi.CPIMReferenceLen {
		t.Fatalf("synthetic CPIM length = %d, want %d", len(raw), adi.CPIMReferenceLen)
	}
	parsed, err := adi.ParseCPIM(raw)
	if err != nil {
		t.Fatalf("ParseCPIM(synthetic): %v", err)
	}
	rebuilt, err := adi.BuildCPIM(parsed)
	if err != nil {
		t.Fatalf("BuildCPIM(parsed): %v", err)
	}
	if !bytes.Equal(rebuilt, raw) {
		t.Fatal("CPIM parse/build round trip is not byte-identical")
	}
	return raw, parsed
}

func pureE2ECheckSPIMTag(t *testing.T, raw []byte) {
	t.Helper()
	sp, err := adi.ParseSPIM(raw)
	if err != nil {
		t.Fatalf("ParseSPIM: %v", err)
	}
	tag, err := adi.ComputeSPIMTag(raw[adi.SPIMHeaderSize:])
	if err != nil {
		t.Fatalf("ComputeSPIMTag: %v", err)
	}
	if !bytes.Equal(tag[:], raw[sp.TagOffset:sp.TagOffset+adi.SPIMTagLen]) {
		t.Fatalf("recomputed SPIM tag %x differs from encoded tag %x", tag, raw[sp.TagOffset:sp.TagOffset+adi.SPIMTagLen])
	}
	if err := adi.VerifySPIMTag(raw); err != nil {
		t.Fatalf("VerifySPIMTag: %v", err)
	}
}

// TestPureADIFullChainE2E covers SPIM tag computation, SPIM/CPIM parse/build
// round trips, ADIPB tag verification, and PureADIHeadersProvider. Synthetic
// bytes are generated in-test. Real dump validation is opt-in through
// IOSSTORE_REAL_DUMP_DIR and never embeds captured bytes.
func TestPureADIFullChainE2E(t *testing.T) {
	// 1. SPIM tag computation against a known golden vector (27-byte body).
	body := pureE2EFill(27, 29, 11)
	wantTag, err := hex.DecodeString("f66bd6a7fafb48088e1619122164867f0f34da6b")
	if err != nil {
		t.Fatalf("decode SPIM tag golden: %v", err)
	}
	gotTag, err := adi.ComputeSPIMTag(body)
	if err != nil {
		t.Fatalf("ComputeSPIMTag(golden): %v", err)
	}
	if !bytes.Equal(gotTag[:], wantTag) {
		t.Fatalf("SPIM tag golden = %x, want %s", gotTag, wantTag)
	}

	// 2. Synthetic SPIM and CPIM parse/build round trips + SPIM tag verify.
	spimRaw, sp := pureE2ESPIM(t)
	pureE2ECheckSPIMTag(t, spimRaw)
	if !bytes.Equal(sp.SubRecord, spimRaw[sp.SubOffset:sp.TagOffset]) {
		t.Fatal("SPIM SubRecord is not the verbatim sub-record slice")
	}
	cpimRaw, cp := pureE2ECPIM(t, sp)
	if !bytes.Equal(cp.SubRecord, sp.SubRecord) {
		t.Fatal("CPIM sub-record differs from SPIM sub-record")
	}
	if !bytes.Equal(cpimRaw[cp.SubOffset:], sp.SubRecord) {
		t.Fatal("CPIM sub-record framing differs from SPIM sub-record")
	}
	if cp.SubKind != sp.SubKind {
		t.Fatalf("CPIM sub_kind = %d, want %d", cp.SubKind, sp.SubKind)
	}

	// Tampering inside the SPIM tag domain must fail verification.
	tampered := append([]byte(nil), spimRaw...)
	tampered[sp.TagOffset-1] ^= 0x01
	if err := adi.VerifySPIMTag(tampered); err == nil {
		t.Fatal("VerifySPIMTag accepted tampered SPIM")
	}

	// 3. ADIPB tag verification and rejection of tampered trailer.
	adiPB := pureE2EADIPB(t, 1)
	tamperedADI := append([]byte(nil), adiPB...)
	tamperedADI[len(tamperedADI)-1] ^= 0x01
	if err := adi.VerifyADIPBTag(tamperedADI); err == nil {
		t.Fatal("VerifyADIPBTag accepted a tampered trailer")
	}

	// 4. PureADIHeadersProvider from synthetic adi.pb: deterministic headers
	// must match the direct pure-Go generator and decode to 24/60 bytes.
	provider, err := adi.NewPureADIHeadersProvider(adiPB)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProvider: %v", err)
	}
	const tsec int64 = 1700000000
	amd, amdm, err := provider.HeadersAt(tsec)
	if err != nil {
		t.Fatalf("HeadersAt(%d): %v", tsec, err)
	}
	amd24, amdm60, err := adi.GenerateStoreAMDHeadersPure(adiPB, tsec)
	if err != nil {
		t.Fatalf("GenerateStoreAMDHeadersPure: %v", err)
	}
	if amd != base64.StdEncoding.EncodeToString(amd24) {
		t.Fatal("provider amd differs from GenerateStoreAMDHeadersPure")
	}
	if amdm != base64.StdEncoding.EncodeToString(amdm60) {
		t.Fatal("provider amdm differs from GenerateStoreAMDHeadersPure")
	}
	decodedAMD, err := base64.StdEncoding.DecodeString(amd)
	if err != nil {
		t.Fatalf("decode amd: %v", err)
	}
	decodedAMDM, err := base64.StdEncoding.DecodeString(amdm)
	if err != nil {
		t.Fatalf("decode amdm: %v", err)
	}
	if len(decodedAMD) != 24 || len(decodedAMDM) != 60 {
		t.Fatalf("decoded header lengths = (%d, %d), want (24, 60)", len(decodedAMD), len(decodedAMDM))
	}

	// 5. Optional real-dump cross-check selected only by environment.
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Log("IOSSTORE_REAL_DUMP_DIR unset; skipping optional real-dump cross-check")
		return
	}
	t.Run("real_dump", func(t *testing.T) {
		realADIPB := pureE2ERead(t, dir, "adi.pb")
		if err := adi.VerifyADIPBTag(realADIPB); err != nil {
			t.Fatalf("VerifyADIPBTag(real adi.pb): %v", err)
		}
		realProvider, err := adi.NewPureADIHeadersProviderFromFile(filepath.Join(dir, "adi.pb"))
		if err != nil {
			t.Fatalf("NewPureADIHeadersProviderFromFile: %v", err)
		}
		var meta struct {
			Timestamp int64 `json:"timestamp"`
		}
		if err := json.Unmarshal(pureE2ERead(t, dir, "meta.json"), &meta); err != nil {
			t.Fatalf("parse meta.json: %v", err)
		}
		var headers struct {
			AMD  string `json:"amd"`
			AMDM string `json:"amdm"`
		}
		if err := json.Unmarshal(pureE2ERead(t, dir, "headers_after.json"), &headers); err != nil {
			t.Fatalf("parse headers_after.json: %v", err)
		}
		if headers.AMD == "" || headers.AMDM == "" {
			t.Fatal("headers_after.json missing amd/amdm")
		}
		gotAMD, gotAMDM, err := realProvider.HeadersAt(meta.Timestamp)
		if err != nil {
			t.Fatalf("HeadersAt(%d): %v", meta.Timestamp, err)
		}
		if gotAMD != headers.AMD || gotAMDM != headers.AMDM {
			t.Fatalf("real provider headers mismatch at tsec=%d", meta.Timestamp)
		}

		realSPIM := pureE2ERead(t, dir, "spim.bin")
		realSP, err := adi.ParseSPIM(realSPIM)
		if err != nil {
			t.Fatalf("ParseSPIM(real spim.bin): %v", err)
		}
		if err := adi.VerifySPIMTag(realSPIM); err != nil {
			t.Fatalf("VerifySPIMTag(real spim.bin): %v", err)
		}
		pureE2ECheckSPIMTag(t, realSPIM)
		rebuiltSPIM, err := adi.BuildSPIM(realSP)
		if err != nil {
			t.Fatalf("BuildSPIM(real spim.bin): %v", err)
		}
		if !bytes.Equal(rebuiltSPIM, realSPIM) {
			t.Fatal("real SPIM rebuild is not byte-identical")
		}

		realCPIM := pureE2ERead(t, dir, "cpim.bin")
		realCP, err := adi.ParseCPIM(realCPIM)
		if err != nil {
			t.Fatalf("ParseCPIM(real cpim.bin): %v", err)
		}
		if !bytes.Equal(realCP.SubRecord, realSP.SubRecord) || realCP.SubKind != realSP.SubKind {
			t.Fatal("real CPIM sub-record/sub_kind disagrees with real SPIM")
		}
		rebuiltCPIM, err := adi.BuildCPIM(realCP)
		if err != nil {
			t.Fatalf("BuildCPIM(real cpim.bin): %v", err)
		}
		if !bytes.Equal(rebuiltCPIM, realCPIM) {
			t.Fatal("real CPIM rebuild is not byte-identical")
		}
		realBad := append([]byte(nil), realSPIM...)
		realBad[realSP.TagOffset-1] ^= 0x01
		if err := adi.VerifySPIMTag(realBad); err == nil {
			t.Fatal("VerifySPIMTag accepted tampered real spim.bin")
		}
		t.Logf("real dump verified: headers exact, SPIM 347B/tag, CPIM 260B, ADIPB tag")
	})
}
