package adi

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// makeSynthStartSPIM builds a valid, purely synthetic 347B SPIM whose 240B
// opaque block decrypts to invertible Dual-AES row matrices (identity A[0..3])
// and whose 20B tag is computed via ComputeSPIMTag.
func makeSynthStartSPIM() []byte {
	b := make([]byte, sfSpimLen)
	binary.BigEndian.PutUint32(b[0:4], 4)
	binary.BigEndian.PutUint32(b[4:8], 240)

	var p [240]byte
	for i := 0; i < 176; i++ {
		p[i] = byte((i*37 + 13) & 0xFF)
	}
	for r := 0; r < 4; r++ {
		mInv, ok := efInvertGF2Mat(efMF86[r])
		if !ok {
			panic("efMF86 not invertible")
		}
		for c := 0; c < 8; c++ {
			wantCol := byte(1<<c) ^ efAZero[r][c]
			rotVal := efApplyGF2Mat(mInv, wantCol)
			p[176+efAIdxMap[r][c]] = efRotR8(rotVal, uint(c))
		}
	}
	blk, err := aes.NewCipher(efKA9F0[:])
	if err != nil {
		panic(err)
	}
	cipher.NewCBCEncrypter(blk, efIVA9F0[:]).CryptBlocks(b[8:248], p[:])

	for i := 0; i < 16; i++ {
		b[248+i] = byte(0xA0 + i)
	}
	binary.BigEndian.PutUint32(b[264:268], 52)
	binary.BigEndian.PutUint32(b[268:272], 4)
	for i := 0; i < 48; i++ {
		b[272+i] = byte(0x30 + i)
	}
	binary.BigEndian.PutUint32(b[320:324], sfSpimHardConstraint)
	tag, err := ComputeSPIMTag(b[4:])
	if err != nil {
		panic(err)
	}
	copy(b[324:344], tag[:])
	return b
}

func makeSynthDeviceID() [16]byte {
	var dev [16]byte
	for i := range dev {
		dev[i] = byte(0x10 + i)
	}
	return dev
}

func countByteDiff(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	d := 0
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			d++
		}
	}
	return d
}

func TestADIStartFullPureCryptoInvariants(t *testing.T) {
	t.Parallel()
	// Verify Dual-AES key extraction works cleanly on our synthetic SPIM.
	spim := makeSynthStartSPIM()
	if err := verifyStartSpimShape(spim); err != nil {
		t.Fatalf("verifyStartSpimShape(synth): %v", err)
	}
	rks, err := sfExtractDualAESRoundKeys(spim[8:248])
	if err != nil {
		t.Fatalf("sfExtractDualAESRoundKeys: %v", err)
	}
	var zero [16]byte
	if rks[0] == zero && rks[10] == zero {
		t.Fatal("extracted round keys unexpectedly all-zero")
	}

	// Verify typed session state exported for EndProvisioningPure.
	dev := makeSynthDeviceID()
	seeds := [5]uint32{0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555}
	_, cpim, provSess, err := StartProvisioningWithSessionPure(spim, dev, seeds, 1700000000)
	if err != nil {
		t.Fatalf("StartProvisioningWithSessionPure: %v", err)
	}
	if len(cpim) != sfCpimLen {
		t.Fatalf("cpim len = %d, want %d", len(cpim), sfCpimLen)
	}
	// Verify MAC matches SHA-256(cpim[24:168] || AES_Dec(sfKKeyBlock, spim[248:264]) || sfMACConst24).
	blkKB, _ := aes.NewCipher(sfKKeyBlock[:])
	var x16 [16]byte
	blkKB.Decrypt(x16[:], spim[248:264])
	h := sha256.New()
	h.Write(cpim[24:168])
	h.Write(x16[:])
	h.Write(sfMACConst24[:])
	if !bytes.Equal(cpim[168:200], h.Sum(nil)) {
		t.Fatal("CPIM 32B MAC verification failed")
	}
	if provSess == nil || !bytes.Equal(provSess.SPIMBody[:], spim[8:248]) {
		t.Fatal("exported ADIProvisionSession SPIMBody mismatch")
	}
	if provSess.Digest == ([32]byte{}) || provSess.SerN1 == ([60]byte{}) || provSess.N2 == ([32]byte{}) {
		t.Fatal("exported ADIProvisionSession has zero digest/SerN1/N2")
	}
}

func TestADIStartFullPureShapeValidation(t *testing.T) {
	t.Parallel()
	spim := makeSynthStartSPIM()
	dev := makeSynthDeviceID()
	seeds := [5]uint32{0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555}

	badHeader := append([]byte(nil), spim...)
	binary.BigEndian.PutUint32(badHeader[0:4], 3)

	badSegLen := append([]byte(nil), spim...)
	binary.BigEndian.PutUint32(badSegLen[4:8], 241)

	badSubLen := append([]byte(nil), spim...)
	binary.BigEndian.PutUint32(badSubLen[264:268], 51)

	badConstraint := append([]byte(nil), spim...)
	badConstraint[320] ^= 0x01

	badTag := append([]byte(nil), spim...)
	badTag[324] ^= 0x01

	cases := []struct {
		name string
		spim []byte
	}{
		{"empty", nil},
		{"short", spim[:len(spim)-1]},
		{"long", append(append([]byte(nil), spim...), 0)},
		{"bad_header", badHeader},
		{"bad_seg_len", badSegLen},
		{"bad_sub_len", badSubLen},
		{"bad_constraint", badConstraint},
		{"bad_tag", badTag},
	}

	for _, tc := range cases {
		if _, _, err := StartProvisioningPure(tc.spim, dev, seeds, 1700000000); err == nil {
			t.Errorf("StartProvisioningPure(%s): expected error, got nil", tc.name)
		}
		if _, _, err := StartProvisioningRandomPure(tc.spim, dev); err == nil {
			t.Errorf("StartProvisioningRandomPure(%s): expected error, got nil", tc.name)
		}
	}
}

func TestADIStartFullPureSyntheticGoldenAndSensitivity(t *testing.T) {
	t.Parallel()
	spim0 := makeSynthStartSPIM()
	dev0 := makeSynthDeviceID()
	seeds0 := [5]uint32{0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555}
	const timeSec0 = int64(1700000000)

	// 1. Determinism & call isolation
	sess0, cpim0, err := StartProvisioningPure(spim0, dev0, seeds0, timeSec0)
	if err != nil {
		t.Fatalf("StartProvisioningPure: %v", err)
	}
	if sess0 == 0 || len(cpim0) != sfCpimLen {
		t.Fatalf("unexpected sess=0x%08x len=%d", sess0, len(cpim0))
	}
	sess0b, cpim0b, err := StartProvisioningPure(spim0, dev0, seeds0, timeSec0)
	if err != nil {
		t.Fatalf("StartProvisioningPure repeat: %v", err)
	}
	if sess0b != sess0 || !bytes.Equal(cpim0b, cpim0) {
		t.Fatal("StartProvisioningPure is not deterministic across repeated calls")
	}

	// 2. Fixed CPIM wire-format invariants
	if binary.BigEndian.Uint32(cpim0[0:4]) != 4 {
		t.Fatalf("cpim header = %d, want 4", binary.BigEndian.Uint32(cpim0[0:4]))
	}
	if binary.BigEndian.Uint32(cpim0[20:24]) != 144 {
		t.Fatalf("cpim blob_len = %d, want 144", binary.BigEndian.Uint32(cpim0[20:24]))
	}
	if !bytes.Equal(cpim0[200:260], spim0[264:324]) {
		t.Fatal("cpim 60B subrecord [200:260] does not match spim [264:324]")
	}

	// 3. Seed sensitivity
	seeds1 := [5]uint32{0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE}
	sess1, cpim1, err := StartProvisioningPure(spim0, dev0, seeds1, timeSec0)
	if err != nil {
		t.Fatalf("StartProvisioningPure(seeds1): %v", err)
	}
	dSeed := countByteDiff(cpim0, cpim1)
	if sess1 == sess0 || bytes.Equal(cpim1[4:20], cpim0[4:20]) || dSeed < 150 || !bytes.Equal(cpim1[200:], cpim0[200:]) {
		t.Fatalf("seed sensitivity failed: sess1=0x%08x diff=%d/260", sess1, dSeed)
	}

	// 4. Device ID sensitivity (serN1[0:20] starts at plain144[72:92] -> block 4..8 + MAC)
	var dev1 [16]byte
	for i := range dev0 {
		dev1[i] = dev0[i] ^ 0x5A
	}
	sessD, cpimD, err := StartProvisioningPure(spim0, dev1, seeds0, timeSec0)
	if err != nil {
		t.Fatalf("StartProvisioningPure(dev1): %v", err)
	}
	dDev := countByteDiff(cpim0, cpimD)
	if sessD != sess0 || !bytes.Equal(cpimD[:24], cpim0[:24]) || dDev < 80 || !bytes.Equal(cpimD[200:], cpim0[200:]) {
		t.Fatalf("device_id sensitivity failed: sessD=0x%08x diff=%d/260", sessD, dDev)
	}

	// 5. Timestamp sensitivity (plain144[140:144] -> block 8 + MAC = 48 bytes)
	sessT, cpimT, err := StartProvisioningPure(spim0, dev0, seeds0, 1700001234)
	if err != nil {
		t.Fatalf("StartProvisioningPure(timeSec1): %v", err)
	}
	dTime := countByteDiff(cpim0, cpimT)
	if sessT != sess0 || !bytes.Equal(cpimT[:24], cpim0[:24]) || dTime < 32 || !bytes.Equal(cpimT[200:], cpim0[200:]) {
		t.Fatalf("timeSec sensitivity failed: sessT=0x%08x diff=%d/260", sessT, dTime)
	}

	// 6. Random wrapper sanity
	sessR1, cpimR1, err := StartProvisioningRandomPure(spim0, dev0)
	if err != nil {
		t.Fatalf("StartProvisioningRandomPure #1: %v", err)
	}
	sessR2, cpimR2, err := StartProvisioningRandomPure(spim0, dev0)
	if err != nil {
		t.Fatalf("StartProvisioningRandomPure #2: %v", err)
	}
	if len(cpimR1) != sfCpimLen || len(cpimR2) != sfCpimLen {
		t.Fatalf("random cpim lengths = %d/%d, want %d", len(cpimR1), len(cpimR2), sfCpimLen)
	}
	if !bytes.Equal(cpimR1[200:260], spim0[264:324]) || !bytes.Equal(cpimR2[200:260], spim0[264:324]) {
		t.Fatal("random cpim subrecord mismatch")
	}
	if sessR1 == sessR2 && bytes.Equal(cpimR1[4:20], cpimR2[4:20]) {
		t.Fatal("StartProvisioningRandomPure produced identical session and nonce on consecutive calls")
	}
}

func TestADIStartFullPureConcurrentSafety(t *testing.T) {
	t.Parallel()
	const workers = 4
	spim0 := makeSynthStartSPIM()

	type baseline struct {
		dev     [16]byte
		seeds   [5]uint32
		timeSec int64
		sess    uint32
		cpim    []byte
	}
	bases := make([]baseline, workers)
	for i := 0; i < workers; i++ {
		dev := makeSynthDeviceID()
		dev[0] ^= byte(i + 1)
		seeds := [5]uint32{
			0x11111111 + uint32(i)*0x1010101,
			0x22222222 + uint32(i)*0x2020202,
			0x33333333 + uint32(i)*0x3030303,
			0x44444444 + uint32(i)*0x4040404,
			0x55555555 + uint32(i)*0x5050505,
		}
		tsec := int64(1700000000 + i*100)
		sess, cpim, err := StartProvisioningPure(spim0, dev, seeds, tsec)
		if err != nil {
			t.Fatalf("baseline %d: %v", i, err)
		}
		bases[i] = baseline{dev: dev, seeds: seeds, timeSec: tsec, sess: sess, cpim: cpim}
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		b := bases[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 2; iter++ {
				sess, cpim, err := StartProvisioningPure(spim0, b.dev, b.seeds, b.timeSec)
				if err != nil {
					t.Errorf("worker %d iter %d: %v", i, iter, err)
					return
				}
				if sess != b.sess || !bytes.Equal(cpim, b.cpim) {
					t.Errorf("worker %d iter %d mismatch: sess=0x%08x (want 0x%08x)", i, iter, sess, b.sess)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestADIStartFullPureRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Parallel()

	spim, err := os.ReadFile(filepath.Join(dir, "spim.bin"))
	if err != nil {
		t.Fatalf("read spim.bin: %v", err)
	}
	devRaw, err := os.ReadFile(filepath.Join(dir, "device_id"))
	if err != nil {
		t.Fatalf("read device_id: %v", err)
	}
	if len(devRaw) != sfDeviceIDLen {
		t.Fatalf("device_id length = %d, want %d", len(devRaw), sfDeviceIDLen)
	}
	var dev [16]byte
	copy(dev[:], devRaw)

	cpimRef, err := os.ReadFile(filepath.Join(dir, "cpim.bin"))
	if err != nil {
		t.Fatalf("read cpim.bin: %v", err)
	}

	seeds := [5]uint32{0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555}
	sess, cpim, err := StartProvisioningPure(spim, dev, seeds, 1700000000)
	if err != nil {
		t.Fatalf("StartProvisioningPure(real dump): %v", err)
	}
	if len(cpim) != sfCpimLen {
		t.Fatalf("cpim length = %d, want %d", len(cpim), sfCpimLen)
	}
	if !bytes.Equal(cpim[0:4], cpimRef[0:4]) {
		t.Fatalf("cpim header %x != ref %x", cpim[0:4], cpimRef[0:4])
	}
	if !bytes.Equal(cpim[20:24], cpimRef[20:24]) {
		t.Fatalf("cpim blob_len %x != ref %x", cpim[20:24], cpimRef[20:24])
	}
	if !bytes.Equal(cpim[200:260], cpimRef[200:260]) || !bytes.Equal(cpim[200:260], spim[264:324]) {
		t.Fatal("cpim 60B subrecord [200:260] mismatch vs ref/spim")
	}

	// Independently verify real cpim.bin's 32B MAC using our recovered sfKKeyBlock & sfMACConst24!
	blkKB, _ := aes.NewCipher(sfKKeyBlock[:])
	var x16 [16]byte
	blkKB.Decrypt(x16[:], spim[248:264])
	macH := sha256.New()
	macH.Write(cpimRef[24:168])
	macH.Write(x16[:])
	macH.Write(sfMACConst24[:])
	if !bytes.Equal(cpimRef[168:200], macH.Sum(nil)) {
		t.Fatal("real cpim.bin 32B MAC mismatch vs recovered SHA-256(blob || AES_Dec(sfKKeyBlock, kb) || sfMACConst24)")
	}
	t.Logf("real dump OK: sess=0x%08x cpim_len=%d real_cpim_mac_verified=true", sess, len(cpim))
}
