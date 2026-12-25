package adi

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestADIPBTagGPureG16Vectors(t *testing.T) {
	t.Parallel()
	vectors := []struct {
		name string
		in   string
		want string
	}{
		{"zero16", "00000000000000000000000000000000", "b5f34063d5454fc2955d25f2f9dc8ddf"},
		{"ff16", "ffffffffffffffffffffffffffffffff", "f0123434cc557b52e7f272bfd5b788ca"},
		{"seq00", "000102030405060708090a0b0c0d0e0f", "3be54ffbc721fae3b437379c6cf4cf3c"},
		{"aa16", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bd7b969923d765d4ebfcab0575938ad9"},
		{"5516", "55555555555555555555555555555555", "91e2d9411373b2bf7fda56874a3ab05b"},
		{"09af", "09af853236d923fe925d9fe6370487b9", "bedb82fd183ae76ed821afb7291349f1"},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			in, err := hex.DecodeString(vector.in)
			if err != nil {
				t.Fatal(err)
			}
			want, err := hex.DecodeString(vector.want)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ComputeADIPBTagG16(in)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got[:], want) {
				t.Fatalf("G16 = %x, want %x", got, want)
			}
		})
	}
}

func TestADIPBTagGPureFileAndMutation(t *testing.T) {
	t.Parallel()
	file := testADIPBFile(1, 60)
	want, err := hex.DecodeString("a45094268d8e5f83b94800d349eea219d6d599ed")
	if err != nil {
		t.Fatal(err)
	}
	tag, err := ComputeADIPBTag(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tag[:], want) {
		t.Fatalf("tag = %x, want %x", tag, want)
	}
	h := sha1.Sum(file[4 : len(file)-20])
	g, err := ComputeADIPBTagG16(h[:16])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tag[:16], g[:]) || !bytes.Equal(tag[16:], h[16:]) {
		t.Fatal("tag does not equal G(SHA1[0:16]) || SHA1[16:20]")
	}
	copy(file[len(file)-20:], tag[:])
	if err := VerifyADIPBTag(file); err != nil {
		t.Fatalf("VerifyADIPBTag(valid): %v", err)
	}
	mutated := append([]byte(nil), file...)
	mutated[60] ^= 1
	if err := VerifyADIPBTag(mutated); err == nil {
		t.Fatal("VerifyADIPBTag accepted body mutation")
	}
	newTag, err := ComputeADIPBTag(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if newTag == tag {
		t.Fatal("body mutation did not change tag")
	}
	mutated[len(mutated)-20] ^= 1
	if err := VerifyADIPBTag(mutated); err == nil {
		t.Fatal("VerifyADIPBTag accepted trailer mutation")
	}
}

func TestADIPBTagGPureLengthValidation(t *testing.T) {
	t.Parallel()
	for _, length := range []int{0, 1, 15, 17, 31} {
		if _, err := ComputeADIPBTagG16(make([]byte, length)); err == nil {
			t.Errorf("ComputeADIPBTagG16 accepted length %d", length)
		}
	}
	for _, length := range []int{0, 4, 63} {
		file := make([]byte, length)
		if _, err := ComputeADIPBTag(file); err == nil {
			t.Errorf("ComputeADIPBTag accepted length %d", length)
		}
		if err := VerifyADIPBTag(file); err == nil {
			t.Errorf("VerifyADIPBTag accepted length %d", length)
		}
	}
}

func TestADIPBTagGPureConcurrentIsolation(t *testing.T) {
	t.Parallel()
	vectors := []struct {
		in   string
		want string
	}{
		{"00000000000000000000000000000000", "b5f34063d5454fc2955d25f2f9dc8ddf"},
		{"ffffffffffffffffffffffffffffffff", "f0123434cc557b52e7f272bfd5b788ca"},
		{"000102030405060708090a0b0c0d0e0f", "3be54ffbc721fae3b437379c6cf4cf3c"},
		{"09af853236d923fe925d9fe6370487b9", "bedb82fd183ae76ed821afb7291349f1"},
	}
	var wg sync.WaitGroup
	for worker, vector := range vectors {
		worker, vector := worker, vector
		wg.Add(1)
		go func() {
			defer wg.Done()
			in, _ := hex.DecodeString(vector.in)
			want, _ := hex.DecodeString(vector.want)
			for iteration := 0; iteration < 2; iteration++ {
				got, err := ComputeADIPBTagG16(in)
				if err != nil {
					t.Errorf("worker %d: %v", worker, err)
					return
				}
				if !bytes.Equal(got[:], want) {
					t.Errorf("worker %d: got %x, want %x", worker, got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestADIPBTagGPureRealDump(t *testing.T) {
	dir := os.Getenv("IOSSTORE_REAL_DUMP_DIR")
	if dir == "" {
		t.Skip("IOSSTORE_REAL_DUMP_DIR is unset")
	}
	t.Parallel()
	file, err := os.ReadFile(filepath.Join(dir, "adi.pb"))
	if err != nil {
		t.Fatal(err)
	}
	if len(file) != 515 {
		t.Fatalf("real adi.pb length = %d, want 515", len(file))
	}
	tag, err := ComputeADIPBTag(file)
	if err != nil {
		t.Fatal(err)
	}
	stored := file[len(file)-20:]
	diff := 0
	for i := range tag {
		if tag[i] != stored[i] {
			diff++
		}
	}
	if diff != 0 {
		t.Fatalf("real adi.pb tag differs in %d/20 bytes", diff)
	}
	if err := VerifyADIPBTag(file); err != nil {
		t.Fatalf("real adi.pb verification failed: %v", err)
	}
	h := sha1.Sum(file[4 : len(file)-20])
	g, err := ComputeADIPBTagG16(h[:16])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(g[:], stored[:16]) {
		t.Fatal("real adi.pb G prefix mismatch")
	}
}

func testADIPBFile(seed, bodyLen int) []byte {
	file := make([]byte, 44+bodyLen+20)
	file[3] = 1
	file[7] = 39
	for i := 0; i < 36; i++ {
		file[8+i] = byte(i*7 + seed)
	}
	for i := 0; i < bodyLen; i++ {
		file[44+i] = byte(i*13 + seed*3 + 7)
	}
	return file
}
