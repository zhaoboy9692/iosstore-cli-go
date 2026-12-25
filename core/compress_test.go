package core

import (
	"bytes"
	"fmt"
	"io"
	"testing"
)

const compressSampleText = "hello hello hello hello, iDroid Store!"

func pseudoRandomBytes(size int, seed uint32, compressible bool) []byte {
	s := seed*2654435761 + 1
	out := make([]byte, size)
	for i := range out {
		s ^= s << 13
		s ^= s >> 17
		s ^= s << 5
		if compressible {
			out[i] = "abcdefgh"[s%8]
		} else {
			out[i] = byte(s)
		}
	}
	return out
}

func TestCompressVectorsAndCRC32(t *testing.T) {
	zlibVec, _ := FromHex("789ccb48cdc9c957c840277514325d8af2335314824bf28b521501106a0da6")
	rawVec, _ := FromHex("cb48cdc9c957c840277514325d8af2335314824bf28b521501")
	gzipVec, _ := FromHex("1f8b08000000000002ffcb48cdc9c957c840277514325d8af2335314824bf28b521501855a9c7f26000000")

	for _, tc := range []struct {
		name string
		data []byte
		fmt  CompressFormat
	}{
		{"zlib", zlibVec, CompressZlib},
		{"raw", rawVec, CompressRaw},
		{"gzip", gzipVec, CompressGzip},
		{"auto-gzip", gzipVec, CompressAuto},
		{"auto-zlib", zlibVec, CompressAuto},
	} {
		out, err := Inflate(tc.data, tc.fmt, 1024)
		if err != nil || string(out) != compressSampleText {
			t.Fatalf("%s: got %q, %v", tc.name, out, err)
		}
	}
	if CRC32Bytes([]byte("123456789")) != 0xCBF43926 {
		t.Fatal("CRC32 mismatch")
	}
	if CRC32Bytes(nil) != 0 {
		t.Fatal("empty CRC32 should be 0")
	}
	c := CRC32(0, []byte("1234"))
	c = CRC32(c, []byte("56789"))
	if c != 0xCBF43926 {
		t.Fatal("incremental CRC32 mismatch")
	}
}

func TestCompressRoundTripAndLimits(t *testing.T) {
	for _, f := range []CompressFormat{CompressRaw, CompressZlib, CompressGzip} {
		for _, sz := range []int{0, 1, 1000, 100000} {
			for _, comp := range []bool{true, false} {
				data := pseudoRandomBytes(sz, uint32(sz+7), comp)
				for _, lvl := range []int{0, 1, 6, 9} {
					packed, err := Deflate(data, f, lvl)
					if err != nil {
						t.Fatal(err)
					}
					back, err := Inflate(packed, f, int64(sz)+1)
					if err != nil || !bytes.Equal(back, data) {
						t.Fatalf("roundtrip fail fmt=%d sz=%d comp=%v lvl=%d err=%v", f, sz, comp, lvl, err)
					}
					if f != CompressRaw {
						backAuto, err := Inflate(packed, CompressAuto, int64(sz)+1)
						if err != nil || !bytes.Equal(backAuto, data) {
							t.Fatal("auto inflate failed")
						}
					}
				}
			}
		}
	}

	data := pseudoRandomBytes(50000, 3, true)
	packed, _ := Deflate(data, CompressRaw, 6)
	if _, err := Inflate(packed[:len(packed)/2], CompressRaw, -1); err == nil {
		t.Fatal("expected truncated error")
	}
	if _, err := Inflate([]byte{0xff, 0xff, 0xff, 0xff}, CompressRaw, -1); err == nil {
		t.Fatal("expected corrupt error")
	}
	if back, err := Inflate(packed, CompressRaw, int64(len(data))); err != nil || !bytes.Equal(back, data) {
		t.Fatal("exact limit should succeed")
	}
	if _, err := Inflate(packed, CompressRaw, int64(len(data)-1)); err == nil {
		t.Fatal("limit-1 should fail")
	}
}

func TestCompressStreamingAndParallel(t *testing.T) {
	data := pseudoRandomBytes(3*ParallelDeflateBlockSize+777, 11, true)
	var buf bytes.Buffer
	dw, err := NewDeflateWriter(&buf, 6, CompressRaw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := dw.Finish(); err != nil {
		t.Fatal(err)
	}
	if dw.TotalIn() != uint64(len(data)) || dw.TotalOut() != uint64(buf.Len()) {
		t.Fatal("TotalIn/TotalOut mismatch")
	}
	ir, err := NewInflateReader(bytes.NewReader(buf.Bytes()), CompressRaw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(ir)
	if err != nil || !bytes.Equal(out, data) {
		t.Fatalf("streaming inflate mismatch err=%v", err)
	}

	// 并行压缩确定性与解压回环
	runParallel := func(input []byte, threads, piece int) []byte {
		var pb bytes.Buffer
		pw := NewParallelDeflateWriter(&pb, 6, threads)
		for at := 0; at < len(input); at += piece {
			end := at + piece
			if end > len(input) {
				end = len(input)
			}
			if _, err := pw.Write(input[at:end]); err != nil {
				t.Fatal(err)
			}
		}
		if err := pw.Finish(); err != nil {
			t.Fatal(err)
		}
		return pb.Bytes()
	}

	for _, sz := range []int{0, 1, ParallelDeflateBlockSize - 1, ParallelDeflateBlockSize, ParallelDeflateBlockSize + 1, 2 * ParallelDeflateBlockSize, len(data)} {
		sub := data[:sz]
		two := runParallel(sub, 2, 4096)
		eight := runParallel(sub, 8, 300000)
		if !bytes.Equal(two, eight) {
			t.Fatalf("parallel deflate not deterministic at size %d", sz)
		}
		back, err := Inflate(two, CompressRaw, int64(sz)+1)
		if err != nil || !bytes.Equal(back, sub) {
			t.Fatalf("parallel inflate failed at size %d: %v", sz, err)
		}
	}
	_ = fmt.Sprintf
}
