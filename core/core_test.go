package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func testDataPath(rel string) string {
	return filepath.Join("testdata", strings.TrimPrefix(rel, "core/"))
}

func TestBytesHexAndBase64(t *testing.T) {
	data := []byte{0x00, 0x01, 0xfe, 0xff, 0x10}
	if got := HexLower(data); got != "0001feff10" {
		t.Fatalf("HexLower = %q", got)
	}
	if got := HexUpper(data); got != "0001FEFF10" {
		t.Fatalf("HexUpper = %q", got)
	}
	dec, err := FromHex("0001FEff10")
	if err != nil || !bytes.Equal(dec, data) {
		t.Fatalf("FromHex = %x, %v", dec, err)
	}
	if _, err := FromHex("abc"); err == nil {
		t.Fatal("expected odd hex length error")
	}
	if Base64Encode(nil) != "" || Base64Encode([]byte("f")) != "Zg==" ||
		Base64Encode([]byte("fo")) != "Zm8=" || Base64Encode([]byte("foobar")) != "Zm9vYmFy" {
		t.Fatal("Base64Encode mismatch")
	}
	b, err := Base64Decode("Zm9v\nYmE=")
	if err != nil || string(b) != "fooba" {
		t.Fatalf("Base64Decode = %q, %v", b, err)
	}
	if _, err := Base64Decode("Zm9v!"); err == nil {
		t.Fatal("expected invalid base64 char error")
	}
	if v, err := ReadLE32(data, 1); err != nil || v != 0x10fffe01 {
		t.Fatalf("ReadLE32 = 0x%x, %v", v, err)
	}
	if v, err := ReadBE16(data, 2); err != nil || v != 0xfeff {
		t.Fatalf("ReadBE16 = 0x%x, %v", v, err)
	}
	if _, err := ReadLE64(data, 0); err == nil {
		t.Fatal("expected truncated error")
	}
	sec := NewSecretBytes([]byte{1, 2, 3, 4})
	sec.Wipe()
	if !sec.Empty() {
		t.Fatal("SecretBytes not wiped")
	}
}

func TestErrorChainAndKinds(t *testing.T) {
	err := WithContext("outer", WithContext("middle", NewErrorKind(ErrorKindLicenseRequired, "root")))
	ce := ToError(err)
	if ce.Full() != "outer: middle: root" {
		t.Fatalf("Full = %q", ce.Full())
	}
	if ce.Message() != "outer" || ce.Root() != "root" {
		t.Fatalf("Message=%q Root=%q", ce.Message(), ce.Root())
	}
	if !ce.HasKind(ErrorKindLicenseRequired) || ce.HasKind(ErrorKindCancelled) {
		t.Fatal("kind mismatch")
	}
	if !ce.ChainStartsWith("midd") || !ce.ChainContains("oo") {
		t.Fatal("chain search mismatch")
	}
	ioErr := IOErrorCode("open x", syscall.ENOSPC)
	if !ioErr.HasKind(ErrorKindIo) || ioErr.OSError() != int(syscall.ENOSPC) || !strings.Contains(ioErr.Full(), "(os error") {
		t.Fatalf("IOError = %q", ioErr.Full())
	}
}

func TestStringsAndFmt(t *testing.T) {
	if TrimASCII(" \t\nabc\r\n ") != "abc" {
		t.Fatal("TrimASCII mismatch")
	}
	if !IContains("Hello World", "") || !IContains("Hello World", "hElLo") || !IContains("Hello World", "WORLD") {
		t.Fatal("IContains true mismatch")
	}
	if IContains("Hi", "High") || IContains("Hello World", "earth") {
		t.Fatal("IContains false mismatch")
	}
	if v, ok := ParseI64("+42"); !ok || v != 42 {
		t.Fatal("ParseI64 failed")
	}
	if _, ok := ParseU64("-1"); ok {
		t.Fatal("ParseU64 should reject negative")
	}
	if UTF8Lossy("ok\xff!") != "ok\xef\xbf\xbd!" {
		t.Fatal("UTF8Lossy mismatch")
	}
	d1 := DecomposeDouble(1234.5)
	if d1.Digits != "12345" || d1.Exponent != 3 {
		t.Fatalf("d1 = %+v", d1)
	}
	d2 := DecomposeDouble(0.000125)
	if d2.Digits != "125" || d2.Exponent != -4 {
		t.Fatalf("d2 = %+v", d2)
	}
	d3 := DecomposeDouble(5e-324)
	if d3.Digits != "5" || d3.Exponent != -324 {
		t.Fatalf("d3 = %+v", d3)
	}
}

func TestTimeutilFormats(t *testing.T) {
	ts, ok := ParseRFC3339("2026-12-17T09:36:14.320110819+08:00")
	if !ok || ts.Seconds != 1797471374 || ts.Nanos != 320110819 {
		t.Fatalf("ParseRFC3339 = %+v, %v", ts, ok)
	}
	if got := FormatRFC3339(ts, 9, 0, false); got != "2026-12-17T01:36:14.320110819Z" {
		t.Fatalf("FormatRFC3339 Z = %q", got)
	}
	if got := FormatRFC3339(ts, 9, 480, false); got != "2026-12-17T09:36:14.320110819+08:00" {
		t.Fatalf("FormatRFC3339 +08 = %q", got)
	}
	for _, s := range []string{
		"Sun, 06 Nov 1994 08:49:37 GMT",
		"Sunday, 06-Nov-94 08:49:37 GMT",
		"Sun Nov  6 08:49:37 1994",
	} {
		if v, ok := ParseHTTPDate(s); !ok || v != 784111777 {
			t.Fatalf("ParseHTTPDate(%q) = %d, %v", s, v, ok)
		}
	}
	if got := FormatHTTPDate(784111777); got != "Sun, 06 Nov 1994 08:49:37 GMT" {
		t.Fatalf("FormatHTTPDate = %q", got)
	}
	if _, ok := ParseHTTPDate("garbage"); ok {
		t.Fatal("expected invalid http date")
	}
}

func TestConfigAndLog(t *testing.T) {
	SetConfig(EngineConfig{StateDir: "/tmp/s", CacheDir: "/tmp/c", HardwareMAC: "02:11:22:33:44:55"})
	if !HasConfig() {
		t.Fatal("HasConfig should be true")
	}
	guid, err := HardwareGUID()
	if err != nil || guid != "021122334455" {
		t.Fatalf("HardwareGUID = %q, %v", guid, err)
	}
	SetConfig(EngineConfig{HardwareMAC: "01:11:22:33:44:55"})
	if _, err := HardwareMACAddress(); err == nil {
		t.Fatal("expected multicast MAC rejection")
	}
	SetConfig(EngineConfig{HardwareMAC: "zz"})
	if _, err := HardwareMACAddress(); err == nil {
		t.Fatal("expected malformed MAC rejection")
	}
	var buf bytes.Buffer
	SetLogOutput(&buf)
	defer SetLogOutput(nil)
	LogInfof("hello %d", 42)
	if !strings.Contains(buf.String(), "[ipaengine info] hello 42") {
		t.Fatalf("log output = %q", buf.String())
	}
}

func TestOperationLifecycle(t *testing.T) {
	var stages []string
	op := NewOperation(func(p Progress) {
		stages = append(stages, StageName(p.Stage))
	})
	err := op.Run(context.Background(), func(ctx context.Context) error {
		if err := EnterStage(ctx, StageMetadata); err != nil {
			return err
		}
		total := uint64(10)
		ReportProgress(ctx, StageDownloading, 5, &total)
		return Publish(ctx, func(pctx context.Context) error {
			if OperationFromContext(pctx) != nil {
				t.Fatal("Publish should clear operation from context")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(stages) != 3 || stages[0] != "Metadata" || stages[2] != "Publishing" {
		t.Fatalf("stages = %v", stages)
	}

	var calls atomic.Int32
	cancellable := NewOperation(nil)
	cancellable.AddCancelHook(func() { calls.Add(1) })
	cancellable.Cancel()
	if calls.Load() != 1 {
		t.Fatal("cancel hook did not run")
	}
	// 取消后注册必须立即执行一次
	cancellable.AddCancelHook(func() { calls.Add(1) })
	if calls.Load() != 2 {
		t.Fatal("late cancel hook did not run")
	}
	if err := cancellable.Check(); !IsCancellation(err) {
		t.Fatalf("expected cancellation error, got %v", err)
	}

	// Sleep 遇取消应迅速返回
	sleeper := NewOperation(nil)
	start := time.Now()
	go func() {
		time.Sleep(30 * time.Millisecond)
		sleeper.Cancel()
	}()
	_ = sleeper.Run(context.Background(), func(ctx context.Context) error {
		Sleep(ctx, 5*time.Second)
		return nil
	})
	if time.Since(start) > 2*time.Second {
		t.Fatal("Sleep did not wake up on cancel")
	}
}

func TestFSTempFilesAndNoReplace(t *testing.T) {
	dir := t.TempDir()
	target := PathJoin(dir, "out.bin")
	tmp, err := CreateTempFileIn(dir, ".tmp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.File().Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := tmp.PersistNoClobber(target); err != nil {
		t.Fatal(err)
	}
	txt, err := ReadTextLimit(target, 1024)
	if err != nil || txt != "abc" {
		t.Fatalf("read = %q, %v", txt, err)
	}

	tmp2, err := CreateTempFileIn(dir, ".tmp")
	if err != nil {
		t.Fatal(err)
	}
	err = tmp2.PersistNoClobber(target)
	tmp2.Close()
	if err == nil || ToError(err).OSError() != int(syscall.EEXIST) {
		t.Fatalf("expected EEXIST, got %v", err)
	}
	names, err := ListDir(dir)
	if err != nil || len(names) != 1 {
		t.Fatalf("expected 1 file left, got %v, %v", names, err)
	}

	if err := WriteFileAtomic(target, []byte("xyz"), 0o600); err != nil {
		t.Fatal(err)
	}
	if txt, _ := ReadTextLimit(target, 1024); txt != "xyz" {
		t.Fatalf("atomic write got %q", txt)
	}
	if PathParent("/a/b/c.ipa") != "/a/b" || PathFileName("/a/b/c.ipa") != "c.ipa" ||
		PathWithExtension("/a/b/c.ipa", "decrypted.ipa") != "/a/b/c.decrypted.ipa" ||
		PathExtension("x/y.tar.gz") != "gz" {
		t.Fatal("path helper mismatch")
	}
	if err := CreateDirAll(PathJoin(dir, "p/q/r"), 0o700); err != nil {
		t.Fatal(err)
	}
	meta, err := StatFile(PathJoin(dir, "p/q/r"))
	if err != nil || meta == nil || !meta.IsDir() {
		t.Fatal("expected dir metadata")
	}
	if meta, err := StatFile(PathJoin(dir, "missing")); err != nil || meta != nil {
		t.Fatal("expected nil for missing path")
	}
	td, err := CreateTempDirIn(dir, ".sub")
	if err != nil {
		t.Fatal(err)
	}
	_ = WriteFileMode(PathJoin(td.Path(), "f"), []byte("1"), 0o600)
	td.Close()
	if FileExists(td.Path()) {
		t.Fatal("TempDir was not removed")
	}
	pf, err := OpenPrivateFile(target, 100)
	if err != nil {
		t.Fatalf("OpenPrivateFile failed: %v", err)
	}
	_ = pf.Close()
	if _, err := os.Stat(target); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPHelpersAndGoClient(t *testing.T) {
	var h Headers
	h.Add("Set-Cookie", "a=1")
	h.Add("set-cookie", "b=2")
	h.Set("Content-Type", "x")
	if len(h.GetAll("SET-COOKIE")) != 2 {
		t.Fatal("GetAll mismatch")
	}
	if v, ok := h.Get("content-type"); !ok || v != "x" {
		t.Fatal("Get mismatch")
	}
	h.Remove("Set-Cookie")
	if h.Contains("set-cookie") {
		t.Fatal("Remove failed")
	}
	r, err := ParseContentRange("bytes 0-0/14189330432")
	if err != nil || r.Total != 14189330432 {
		t.Fatalf("ParseContentRange = %+v, %v", r, err)
	}
	if _, err := ParseContentRange("bytes 5-4/10"); err == nil {
		t.Fatal("expected invalid range error")
	}
	if _, err := ParseContentRange("items 0-1/10"); err == nil {
		t.Fatal("expected invalid unit error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/gz":
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("hello gzip"))
			_ = gz.Close()
		case "/redir":
			http.Redirect(w, req, "/gz", http.StatusFound)
		default:
			_, _ = w.Write([]byte("plain"))
		}
	}))
	defer srv.Close()

	client := NewGoHTTPClient()
	req := NewHTTPGetRequest(srv.URL + "/redir")
	resp, err := client.Send(context.Background(), req, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Success() || string(resp.Body) != "hello gzip" || !strings.HasSuffix(resp.URL, "/gz") {
		t.Fatalf("resp = %+v body=%q", resp.Status, string(resp.Body))
	}
	// maxBody 限制
	if _, err := client.Send(context.Background(), req, 5); err == nil {
		t.Fatal("expected maxBody error")
	}
	// 不跟随重定向
	noRedir := NewHTTPGetRequest(srv.URL + "/redir")
	noRedir.FollowRedirects = false
	resp2, err := client.Send(context.Background(), noRedir, 1024)
	if err != nil || resp2.Status != 302 {
		t.Fatalf("expected 302, got %v %v", resp2, err)
	}
	_ = math.Abs(0)
}
