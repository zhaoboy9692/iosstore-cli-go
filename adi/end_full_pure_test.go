package adi

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
)

func makeSynthEndSession() *ADIProvisionSession {
	// Build a deterministic, purely synthetic 240B SPIMBody whose extracted A[0..3]
	// matrices are all identity (invertible) and plain240[0:176] is a fixed pattern.
	var p [240]byte
	for i := 0; i < 176; i++ {
		p[i] = byte((i*17 + 0x23) & 0xff)
	}
	for r := 0; r < 4; r++ {
		mInv, _ := efInvertGF2Mat(efMF86[r])
		for c := 0; c < 8; c++ {
			wantCol := byte(1<<c) ^ efAZero[r][c]
			rotVal := efApplyGF2Mat(mInv, wantCol)
			p[176+efAIdxMap[r][c]] = efRotR8(rotVal, uint(c))
		}
	}
	var sess ADIProvisionSession
	blk, _ := aes.NewCipher(efKA9F0[:])
	cipher.NewCBCEncrypter(blk, efIVA9F0[:]).CryptBlocks(sess.SPIMBody[:], p[:])
	return &sess
}

func makeSynthEndPTM() []byte {
	b := make([]byte, efPTMLen)
	binary.BigEndian.PutUint32(b[0:4], 4)
	for i := 0; i < 16; i++ {
		b[4+i] = byte(0x20 + i)
	}
	binary.BigEndian.PutUint32(b[20:24], 320)
	for i := 0; i < 320; i++ {
		b[24+i] = byte((i*29 + 7) & 0xFF)
	}
	binary.BigEndian.PutUint32(b[344:348], 0x00000001)
	tag, err := hex.DecodeString("f25c8b6b31c53ecf6cd76399fcaba0dc00f833b7")
	if err != nil {
		panic(err)
	}
	copy(b[348:368], tag)
	return b
}

func makeSynthEndTK() [16]byte {
	var tk [16]byte
	for i := range tk {
		tk[i] = byte(0x30 + i)
	}
	return tk
}

func makeSynthEndDeviceID() [16]byte {
	var dev [16]byte
	for i := range dev {
		dev[i] = byte(0x10 + i)
	}
	return dev
}

func TestADIEndFullPureSMatrixInverses(t *testing.T) {
	t.Parallel()
	efSInvOnce.Do(efInitSInv)
	for r := 0; r < 4; r++ {
		for b := uint(0); b < 8; b++ {
			if got := efApplyGF2Mat(efSMat[r], efSInvMat[r][b]); got != byte(1<<b) {
				t.Fatalf("S[%d]*Sinv[%d] col %d = 0x%02x, want 0x%02x", r, r, b, got, byte(1<<b))
			}
		}
	}
}

func TestADIEndFullPureShapeValidation(t *testing.T) {
	t.Parallel()
	ptm := makeSynthEndPTM()
	tk := makeSynthEndTK()
	dev := makeSynthEndDeviceID()
	sess := makeSynthEndSession()

	cases := []struct {
		name string
		ptm  []byte
		sess *ADIProvisionSession
	}{
		{"nil_ptm", nil, sess},
		{"short_ptm", ptm[:len(ptm)-1], sess},
		{"long_ptm", append(append([]byte(nil), ptm...), 0), sess},
		{"nil_session", ptm, nil},
	}
	for _, tc := range cases {
		if _, _, _, err := EndProvisioningPure(tc.ptm, tk, dev, tc.sess, 1700000000, 0); err == nil {
			t.Errorf("EndProvisioningPure(%s): expected error, got nil", tc.name)
		}
	}
}

func TestADIEndFullPureSynthStage1AndTkSensitivity(t *testing.T) {
	t.Parallel()
	ptm := makeSynthEndPTM()
	tk0 := makeSynthEndTK()
	dev := makeSynthEndDeviceID()
	sess := makeSynthEndSession()

	runErr := func(tk [16]byte) string {
		_, _, _, err := EndProvisioningPure(ptm, tk, dev, sess, 1700000000, 0)
		if err == nil {
			return "NO_ERR"
		}
		return err.Error()
	}

	// Determinism & call isolation (pure-Go synthetic invertible session a9f0)
	err0a := runErr(tk0)
	err0b := runErr(tk0)
	const wantErr0 = "invalid decrypted allocation size: 2249936911"
	if !strings.HasPrefix(err0a, "invalid decrypted allocation size:") || err0a != err0b || err0a != wantErr0 {
		t.Fatalf("Stage 1 determinism/golden mismatch: err0a=%q err0b=%q want=%q", err0a, err0b, wantErr0)
	}

	// tk 1-bit flip sensitivity (must deterministically change decrypted allocation length)
	tk1 := tk0
	tk1[0] ^= 1
	err1a := runErr(tk1)
	err1b := runErr(tk1)
	if !strings.HasPrefix(err1a, "invalid decrypted allocation size:") || err1a != err1b || err1a == err0a {
		t.Fatalf("tk 1-bit flip sensitivity mismatch: err1a=%q err1b=%q (err0=%q)", err1a, err1b, err0a)
	}
}

func TestADIEndFullPureConcurrentSafety(t *testing.T) {
	t.Parallel()
	const workers = 4
	ptm := makeSynthEndPTM()
	dev := makeSynthEndDeviceID()
	sess := makeSynthEndSession()

	tks := make([][16]byte, workers)
	expected := make([]string, workers)
	for i := 0; i < workers; i++ {
		tk := makeSynthEndTK()
		tk[0] ^= byte(i)
		tks[i] = tk
		_, _, _, err := EndProvisioningPure(ptm, tk, dev, sess, int64(1700000000+i*10), 0)
		if err == nil || !strings.HasPrefix(err.Error(), "invalid decrypted allocation size:") {
			t.Fatalf("baseline worker %d unexpected err: %v", i, err)
		}
		expected[i] = err.Error()
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		i := i
		tk := tks[i]
		want := expected[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iter := 0; iter < 2; iter++ {
				_, _, _, err := EndProvisioningPure(ptm, tk, dev, sess, int64(1700000000+i*10), 0)
				if err == nil || err.Error() != want {
					t.Errorf("worker %d iter %d: got %v, want %q", i, iter, err, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestADIEndFullPureDiverseDeviceIDs(t *testing.T) {
	dumpDir := resolveRealDumpDir()
	if dumpDir == "" {
		t.Skip("real dump dir not available (set IOSSTORE_REAL_DUMP_DIR)")
	}
	t.Parallel()

	devs := [][16]byte{
		{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'},
		{'f', 'e', 'd', 'c', 'b', 'a', '9', '8', '7', '6', '5', '4', '3', '2', '1', '0'},
		{'a', '1', 'b', '2', 'c', '3', 'd', '4', 'e', '5', 'f', '6', '0', '7', '1', '8'},
		{'A', 'N', 'Y', 'F', '2', '_', 'D', 'E', 'V', 'I', 'C', 'E', '0', '0', '0', '1'},
		{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
		{0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a},
	}

	for idx, dev := range devs {
		pb493, wantN1, wantN2, wantN3, _ := build493FromEndProvisioning(t, dumpDir, dev)
		kL3, err := deriveADIPBKL3Pure(pb493, dev)
		if err != nil {
			t.Fatalf("dev[%d] (%q) deriveADIPBKL3Pure failed: %v", idx, string(dev[:]), err)
		}
		plain, err := decryptADIPBBody(pb493, kL3)
		if err != nil {
			t.Fatalf("dev[%d] (%q) decryptADIPBBody failed: %v", idx, string(dev[:]), err)
		}
		gotN1, gotN2, gotN3, err := UnpackPlainSer432Pure(plain[:])
		if err != nil {
			t.Fatalf("dev[%d] (%q) UnpackPlainSer432Pure failed: %v", idx, string(dev[:]), err)
		}
		if gotN1 != wantN1 || gotN2 != wantN2 || gotN3 != wantN3 {
			t.Fatalf("dev[%d] (%q) N1/N2/N3 mismatch (n1Eq=%v n2Eq=%v n3Eq=%v)", idx, string(dev[:]), gotN1 == wantN1, gotN2 == wantN2, gotN3 == wantN3)
		}
		pubN1, pubN2, pubN3, err := UnpackADIPBPure(pb493, dev)
		if err != nil {
			t.Fatalf("dev[%d] (%q) UnpackADIPBPure failed: %v", idx, string(dev[:]), err)
		}
		if pubN1 != wantN1 || pubN2 != wantN2 || pubN3 != wantN3 {
			t.Fatalf("dev[%d] (%q) UnpackADIPBPure N1/N2/N3 mismatch", idx, string(dev[:]))
		}
	}
}
