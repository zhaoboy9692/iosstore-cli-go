package core

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestZipReadsRustViewFixtures(t *testing.T) {
	f, err := os.Open(testDataPath("core/zip/rust_view.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var (
		archive  *ZipArchive
		index    int
		archives int
		entries  int
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if cols[0] == "archive" {
			if archive != nil {
				if index != archive.Len() {
					t.Fatalf("entry count mismatch: %d != %d", index, archive.Len())
				}
				_ = archive.Close()
			}
			archive, err = OpenZipFile(testDataPath("core/zip/" + cols[1]))
			if err != nil {
				t.Fatalf("OpenZipFile(%s): %v", cols[1], err)
			}
			wantCount, _ := strconv.Atoi(cols[2])
			if archive.Len() != wantCount {
				t.Fatalf("%s: len=%d want %d", cols[1], archive.Len(), wantCount)
			}
			index = 0
			archives++
			continue
		}
		e := archive.Entry(index)
		if HexLower([]byte(e.Name)) != cols[1] {
			t.Fatalf("name mismatch at %d: %x != %s", index, []byte(e.Name), cols[1])
		}
		if fmt.Sprintf("%08x", e.CRC32) != cols[6] {
			t.Fatalf("%s crc mismatch: %08x != %s", e.Name, e.CRC32, cols[6])
		}
		wantComp, _ := strconv.ParseUint(cols[7], 10, 64)
		wantSize, _ := strconv.ParseUint(cols[8], 10, 64)
		if e.CompressedSize != wantComp || e.Size != wantSize {
			t.Fatalf("%s sizes mismatch", e.Name)
		}
		if mode, ok := e.UnixMode(); ok {
			if strconv.FormatUint(uint64(mode), 10) != cols[12] {
				t.Fatalf("%s unix_mode=%d want %s", e.Name, mode, cols[12])
			}
		} else if cols[12] != "-" {
			t.Fatalf("%s unix_mode missing, want %s", e.Name, cols[12])
		}
		if cols[17] != "error" {
			content, err := archive.Read(index, -1)
			if err != nil {
				t.Fatalf("Read(%s): %v", e.Name, err)
			}
			if fmt.Sprintf("%08x", CRC32Bytes(content)) != cols[17] {
				t.Fatalf("content crc mismatch for %s", e.Name)
			}
			if strconv.Itoa(len(content)) != cols[18] {
				t.Fatalf("content len mismatch for %s", e.Name)
			}
			rawR, err := archive.OpenRaw(index)
			if err != nil {
				t.Fatal(err)
			}
			rawBytes, err := io.ReadAll(rawR)
			if err != nil || uint64(len(rawBytes)) != e.CompressedSize {
				t.Fatalf("raw size mismatch for %s", e.Name)
			}
		}
		index++
		entries++
	}
	if archive != nil {
		_ = archive.Close()
	}
	if archives < 9 || entries < 50 {
		t.Fatalf("unexpected fixture counts: archives=%d entries=%d", archives, entries)
	}
	t.Logf("zip rust_view fixtures: archives=%d entries=%d", archives, entries)
}

func TestZipWriterRoundTripAndRawCopy(t *testing.T) {
	dir := t.TempDir()
	path := PathJoin(dir, "out.zip")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	zw := NewZipWriter(f)

	big := pseudoRandomBytes(1<<18, 3, true)
	randData := pseudoRandomBytes(20000, 4, false)

	dirOpts := DefaultZipFileOptions()
	dirOpts.UnixMode = 0o755
	if err := zw.AddDirectory("Payload", dirOpts); err != nil {
		t.Fatal(err)
	}

	execOpts := DefaultZipFileOptions()
	execOpts.UnixMode = 0o755
	if err := zw.StartFile("Payload/A.app/A", execOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(big); err != nil {
		t.Fatal(err)
	}

	pOpts := DefaultZipFileOptions()
	pOpts.Threads = 4
	if err := zw.StartFile("Payload/A.app/parallel.bin", pOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(big); err != nil {
		t.Fatal(err)
	}

	sOpts := DefaultZipFileOptions()
	sOpts.Method = ZipMethodStored
	if err := zw.StartFile("stored.bin", sOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(randData); err != nil {
		t.Fatal(err)
	}

	if err := zw.StartFile("Payload/A.app/空.txt", sOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write([]byte("你好")); err != nil {
		t.Fatal(err)
	}

	// 重复名称应报错
	if err := zw.StartFile("stored.bin", sOpts); err == nil {
		t.Fatal("expected duplicate entry error")
	}

	if err := zw.Finish("test comment"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	ar, err := OpenZipFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ar.Close()

	if string(ar.ArchiveComment()) != "test comment" {
		t.Fatalf("comment = %q", ar.ArchiveComment())
	}
	if got, err := ar.ReadByName("Payload/A.app/A", -1); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("A mismatch: err=%v", err)
	}
	if got, err := ar.ReadByName("Payload/A.app/parallel.bin", -1); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("parallel mismatch: err=%v", err)
	}
	if got, err := ar.ReadByName("stored.bin", -1); err != nil || !bytes.Equal(got, randData) {
		t.Fatalf("stored mismatch: err=%v", err)
	}
	if got, err := ar.ReadByName("Payload/A.app/空.txt", -1); err != nil || string(got) != "你好" {
		t.Fatalf("unicode entry mismatch: %q, %v", got, err)
	}

	// RawCopy 校验
	copyPath := PathJoin(dir, "copy.zip")
	cf, err := os.OpenFile(copyPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	czw := NewZipWriter(cf)
	if idx, ok := ar.Find("Payload/A.app/A"); ok {
		if err := czw.RawCopy(ar, idx, "Copied/A"); err != nil {
			t.Fatal(err)
		}
	}
	if err := czw.Finish(""); err != nil {
		t.Fatal(err)
	}
	_ = cf.Close()

	car, err := OpenZipFile(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer car.Close()
	if got, err := car.ReadByName("Copied/A", -1); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("RawCopy mismatch: err=%v", err)
	}
}
