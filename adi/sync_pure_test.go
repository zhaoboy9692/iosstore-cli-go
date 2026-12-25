package adi

import (
	"bytes"
	"encoding/hex"
	"io"
	"math"
	"testing"
)

// Synthetic regression vector copied from the Apache-2.0 Appleseum fixture
// (applekit/internal/testfixture/testdata/device.json, AMD entry). The fixture
// describes itself as frozen regression outputs with synthetic inputs, not an
// independent native oracle.
const (
	syncFixtureN1   = "34e9947b8b955fd891d60475e25fe351e51602a129e868a79479fe0f6764b6d4a21f1b62dce93d979e80777bc5d83d29f0d6fd4407b0ce705ba766b0"
	syncFixtureN2   = "0229e1762e94a93fbd183df4bd32b95ee958ba4c96fa88c72645af9419b285ee"
	syncFixtureN3   = "d0dfc2c7ace0a6a7861cb88a56652adfb702ec0bfdd4c0e192158538cdabd1ab3fa4d97d58120a74db7aa07e128900c036eec3cc1e680fcbc30415aa6f24ed73d9bd1192761cb61bdcefacfb350d8faa0d451aac82ff7a94f846d67b1bb380aefce6a7cbc96db6b3003067ef8bea43ed4837ca32701f64d48b0c6b32a10838cb6dfbfd8f00d9945da2131c054d4742d568e375d44415bbe01ca8067946390eb5bd3764fe522a9920d2ef078fedcd098b5cf93460f0a70dde2ffa2c6d48902b249beadd3e4d2f7f3dc8429f643c1ec8fc1deea8100d66839df7c9cabc05ba8c3ecfccbec783b282d563b36bb61e163ecf6b8aa4f0d6612d9d3b3d3ebfd3b46153b0891c3a202bedcc956df6d5ecb6b0b2"
	syncFixtureSIM  = "000000040eae0f51b7a582293a1d66cd661d7dd090748c8fd246731db7ebca80"
	syncFixtureSRM  = "00000004000000107b5b3c0c829d08747eca9b2ee585f08800000010b0de9a6cd3fbe0c85b25da2c7a76fd4b00000020000000040eae0f51b7a582293a1d66cd661d7dd090748c8fd246731db7ebca806553f100e421a5aca32c5ba563ab506b7af0b80aab4d9be935353535353535353535353535"
	syncFixtureTime = int64(1700000000)
)

func mustSyncHex(t *testing.T, name, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return b
}

func TestComputeAMDSyncSyntheticFixture(t *testing.T) {
	n1 := mustSyncHex(t, "N1", syncFixtureN1)
	n2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	sim := mustSyncHex(t, "SIM", syncFixtureSIM)
	want := mustSyncHex(t, "SRM", syncFixtureSRM)
	if len(n1) != 60 || len(n2) != 32 || len(n3) != 272 || len(sim) != 32 || len(want) != 117 {
		t.Fatal("fixture vector has unexpected field lengths")
	}

	entropy := bytes.NewReader(bytes.Repeat([]byte{0x35}, 13))
	got, err := ComputeAMDSync(n2, n3, sim, syncFixtureTime, entropy)
	if err != nil {
		t.Fatalf("ComputeAMDSync: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("ComputeAMDSync mismatch:\n got %x\nwant %x", got, want)
	}

	// The fixture stores the machine identifier as N1 verbatim.
	provider, err := NewPureADIHeadersProviderFromN123(
		[60]byte(n1), [32]byte(n2), [272]byte(n3),
	)
	if err != nil {
		t.Fatalf("NewPureADIHeadersProviderFromN123: %v", err)
	}
	client := &PureADIStoreClient{provider: provider, sessions: make(map[uint32]struct{})}
	mid, srm, err := client.Synchronize(sim)
	if err != nil {
		t.Fatalf("Synchronize: %v", err)
	}
	// Synchronize returns the computed 60-byte machine identifier (matching X-Apple-AMD-M).
	wantMID := ComputeMID(n1, provider.pre, provider.tables)
	if !bytes.Equal(mid, wantMID) {
		t.Fatalf("Synchronize machine id = %x, want ComputeMID %x", mid, wantMID)
	}
	if len(srm) != 117 || srm[0] != 0 || srm[1] != 0 || srm[2] != 0 || srm[3] != 4 {
		t.Fatalf("Synchronize client data header/length invalid: len=%d", len(srm))
	}
	// Client Synchronize uses CoreADI whitened (n2, n3) via ComputeOTPF2.
	if !bytes.Equal(srm[44:80], want[44:80]) {
		t.Fatalf("Synchronize SIM echo mismatch:\n got %x\nwant %x", srm[44:80], want[44:80])
	}
}

func TestComputeAMDSyncPaddingZeroHandling(t *testing.T) {
	n2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	sim := mustSyncHex(t, "SIM", syncFixtureSIM)

	direct, err := ComputeAMDSync(n2, n3, sim, syncFixtureTime, bytes.NewReader(bytes.Repeat([]byte{0x41}, 13)))
	if err != nil {
		t.Fatalf("ComputeAMDSync direct padding: %v", err)
	}
	// A leading zero byte is rejected and redrawn from the next byte in the stream.
	zeroFirst := append([]byte{0x00}, bytes.Repeat([]byte{0x41}, 13)...)
	redrawn, err := ComputeAMDSync(n2, n3, sim, syncFixtureTime, bytes.NewReader(zeroFirst))
	if err != nil {
		t.Fatalf("ComputeAMDSync redrawn padding: %v", err)
	}
	if !bytes.Equal(redrawn[104:], bytes.Repeat([]byte{0x41}, 13)) {
		t.Fatalf("padding bytes = %x, want 13x41", redrawn[104:])
	}
	if len(direct) != 117 || !bytes.Equal(direct[:104], redrawn[:104]) {
		t.Fatal("padding source changed the deterministic portion of client data")
	}
}

func TestComputeAMDSyncErrors(t *testing.T) {
	n2 := mustSyncHex(t, "N2", syncFixtureN2)
	n3 := mustSyncHex(t, "N3", syncFixtureN3)
	sim := mustSyncHex(t, "SIM", syncFixtureSIM)

	cases := []struct {
		name string
		n2   []byte
		n3   []byte
		sim  []byte
		tsec int64
		ent  io.Reader
	}{
		{"short n2", n2[:31], n3, sim, syncFixtureTime, nil},
		{"short n3", n2, n3[:271], sim, syncFixtureTime, nil},
		{"nil n2", nil, n3, sim, syncFixtureTime, nil},
		{"nil n3", n2, nil, sim, syncFixtureTime, nil},
		{"nil sim", n2, n3, nil, syncFixtureTime, nil},
		{"short sim", n2, n3, sim[:31], syncFixtureTime, nil},
		{"bad sim kind", n2, n3, append([]byte{0, 0, 0, 5}, sim[4:]...), syncFixtureTime, nil},
		{"negative time", n2, n3, sim, -1, nil},
		{"time overflow", n2, n3, sim, math.MaxUint32 + 1, nil},
		{"missing entropy", n2, n3, sim, syncFixtureTime, bytes.NewReader(nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srm, err := ComputeAMDSync(tc.n2, tc.n3, tc.sim, tc.tsec, tc.ent)
			if err == nil {
				t.Fatalf("expected error, got %d-byte result", len(srm))
			}
		})
	}
}

func TestPureADIStoreClientSynchronizeUnprovisioned(t *testing.T) {
	client := &PureADIStoreClient{}
	if _, _, err := client.Synchronize(make([]byte, 32)); err == nil {
		t.Fatal("expected error for unprovisioned client without adi.pb path")
	}
	var nilClient *PureADIStoreClient
	if _, _, err := nilClient.Synchronize(make([]byte, 32)); err == nil {
		t.Fatal("expected error for nil client")
	}
}
