package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"iosstore/core"
)

func createTestIPA(t *testing.T, dest string, supportedPlatform string, withManifest bool) {
	t.Helper()
	f, err := os.Create(dest)
	if err != nil {
		t.Fatalf("create test ipa: %v", err)
	}
	defer f.Close()
	w := core.NewZipWriter(f)
	opts := core.DefaultZipFileOptions()
	infoMembers := []core.PlistMember{
		{Key: "CFBundleExecutable", Value: core.PlistStringValue("DemoApp")},
		{Key: "CFBundleShortVersionString", Value: core.PlistStringValue("1.2.3")},
		{Key: "CFBundleSupportedPlatforms", Value: core.PlistArrayValue(core.PlistStringValue(supportedPlatform))},
		{Key: "releaseDate", Value: core.PlistStringValue("2024-05-01T00:00:00Z")},
	}
	infoXML, err := core.PlistDictValue(infoMembers...).ToXML()
	if err != nil {
		t.Fatalf("info xml: %v", err)
	}
	if err := w.StartFile("Payload/Demo.app/Info.plist", opts); err != nil {
		t.Fatalf("StartFile Info.plist: %v", err)
	}
	if _, err := w.Write(infoXML); err != nil {
		t.Fatalf("Write Info.plist: %v", err)
	}
	if err := w.StartFile("Payload/Demo.app/DemoApp", opts); err != nil {
		t.Fatalf("StartFile DemoApp: %v", err)
	}
	if _, err := w.Write([]byte("mach-o-binary")); err != nil {
		t.Fatalf("Write DemoApp: %v", err)
	}
	if withManifest {
		manifestXML, err := core.PlistDictValue(core.PlistMember{
			Key:   "SinfPaths",
			Value: core.PlistArrayValue(core.PlistStringValue("SC_Info/DemoApp.sinf")),
		}).ToXML()
		if err != nil {
			t.Fatalf("manifest xml: %v", err)
		}
		if err := w.StartFile("Payload/Demo.app/SC_Info/Manifest.plist", opts); err != nil {
			t.Fatalf("StartFile Manifest.plist: %v", err)
		}
		if _, err := w.Write(manifestXML); err != nil {
			t.Fatalf("Write Manifest.plist: %v", err)
		}
	}
	if err := w.Finish(""); err != nil {
		t.Fatalf("Finish zip: %v", err)
	}
}

func TestCatalogLookupAndVersionParsing(t *testing.T) {
	p := PlatformIPhone
	u, err := LookupURL(nil, "com.example.demo", "US", &p)
	if err != nil {
		t.Fatalf("LookupURL error: %v", err)
	}
	if !strings.Contains(u.String(), "bundleId=com.example.demo") || !strings.Contains(u.String(), "country=US") {
		t.Fatalf("unexpected lookup URL: %s", u.String())
	}

	raw, err := core.ParseJSON(`{"resultCount":1,"results":[{"trackId":1001,"bundleId":"com.example.demo","trackName":"Demo","version":"2.0","price":0,"supportedDevices":["iPhone15-iPhone15"]}]}`)
	if err != nil {
		t.Fatalf("ParseJSON error: %v", err)
	}
	app, err := SelectLookupApp(raw, &p)
	if err != nil {
		t.Fatalf("SelectLookupApp error: %v", err)
	}
	if app.ID != 1001 || app.BundleID != "com.example.demo" || !app.HasPlatforms || app.Platforms[0] != PlatformIPhone {
		t.Fatalf("unexpected app: %+v", app)
	}
	empty, _ := core.ParseJSON(`{"resultCount":0,"results":[]}`)
	if _, err := SelectLookupApp(empty, &p); err == nil || !core.ToError(err).HasKind(core.ErrorKindAppNotFound) {
		t.Fatalf("expected AppNotFound, got %v", err)
	}

	bp, err := ParseBuyParams("productType=C&appExtVrsId=987654&appExtVrsId=111")
	if err != nil || bp["appExtVrsId"] != "987654" {
		t.Fatalf("ParseBuyParams = (%v, %v)", bp, err)
	}

	mdmJSON, _ := core.ParseJSON(`{"results":{"1001":{"offers":[{"buyParams":"appExtVrsId=55555"}]}}}`)
	if id, ok, err := MDMVersionID(mdmJSON, 1001); err != nil || !ok || id != "55555" {
		t.Fatalf("MDMVersionID = (%q, %v, %v)", id, ok, err)
	}

	catJSON, _ := core.ParseJSON(`{"data":[{"id":"1001","type":"apps","attributes":{"deviceFamilies":["iphone"],"platformAttributes":{"ios":{"bundleId":"com.example.demo","externalVersionId":77777}}}}]}`)
	if id, err := IOSCatalogVersionID(catJSON, app, PlatformIPhone); err != nil || id != "77777" {
		t.Fatalf("IOSCatalogVersionID = (%q, %v)", id, err)
	}
}

func TestIPAPatchValidateAndMetadata(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.ipa")
	dst := filepath.Join(dir, "dst.ipa")
	createTestIPA(t, src, "iPhoneOS", true)

	if err := ValidateIPAPlatform(src, PlatformIPhone); err != nil {
		t.Fatalf("ValidateIPAPlatform iphone failed: %v", err)
	}
	if err := ValidateIPAPlatform(src, PlatformWatchOS); err == nil {
		t.Fatal("expected watchOS validation failure")
	}

	meta := core.PlistDictValue(core.PlistMember{Key: "itemId", Value: core.PlistIntValue(1001)})
	// 无 SINF 且 Manifest 要求时返回 LicenseRequired
	if err := PatchIPA(context.Background(), src, dst, meta, "user@example.com", nil, nil); err == nil || !core.ToError(err).HasKind(core.ErrorKindLicenseRequired) {
		t.Fatalf("expected LicenseRequired, got %v", err)
	}
	sinf := core.PlistDictValue(core.PlistMember{Key: "sinf", Value: core.PlistDataValue([]byte("fake-sinf"))})
	if err := PatchIPA(context.Background(), src, dst, meta, "user@example.com", []byte("png"), []core.Plist{sinf}); err != nil {
		t.Fatalf("PatchIPA error: %v", err)
	}
	ar, err := core.OpenZipFile(dst)
	if err != nil {
		t.Fatalf("open patched ipa: %v", err)
	}
	defer ar.Close()
	for _, want := range []string{"iTunesArtwork", "iTunesMetadata.plist", "Payload/Demo.app/SC_Info/DemoApp.sinf"} {
		if _, ok := ar.Find(want); !ok {
			t.Fatalf("patched IPA missing %s", want)
		}
	}

	// Range 读取 Info.plist
	data, _ := os.ReadFile(src)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		var start, end int
		_, _ = fmt.Sscanf(rng, "bytes=%d-%d", &start, &end)
		if end >= len(data) {
			end = len(data) - 1
		}
		chunk := data[start : end+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(chunk)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(chunk)
	}))
	defer srv.Close()
	core.SetHTTPClient(core.NewGoHTTPClient())
	vm, err := ReadVersionMetadataFromIPA(srv.URL + "/demo.ipa")
	if err != nil {
		t.Fatalf("ReadVersionMetadataFromIPA error: %v", err)
	}
	if vm.DisplayVersion != "1.2.3" || vm.ReleaseDate != "2024-05-01T00:00:00Z" {
		t.Fatalf("unexpected VersionMetadata: %+v", vm)
	}
}

func TestDownloadFileResume(t *testing.T) {
	payload := []byte("0123456789abcdef-complete-package")
	etag := `"v1-etag"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", etag)
		var start int
		_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-", &start)
		if start >= len(payload) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(payload)))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		chunk := payload[start:]
		if start > 0 {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(chunk)))
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(chunk)))
			w.WriteHeader(http.StatusOK)
		}
		_, _ = w.Write(chunk)
	}))
	defer srv.Close()
	core.SetHTTPClient(core.NewGoHTTPClient())

	dir := t.TempDir()
	dest := filepath.Join(dir, "app.ipa")
	partial := payload[:10]
	if err := os.WriteFile(dest, partial, 0o644); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	sum := sha256.Sum256(partial)
	total := uint64(len(payload))
	op := core.NewOperation(nil).WithTransferIdentity("scope-1")
	ctx := core.WithOperation(context.Background(), op)
	urlStr := srv.URL + "/app.ipa?token=fresh"
	id := ResumeIdentity("scope-1", urlStr)
	h := sha256.New()
	h.Write(partial)
	if err := SaveResumeCheckpoint(dest, id, etag, true, uint64(len(partial)), &total, h); err != nil {
		t.Fatalf("SaveResumeCheckpoint error: %v", err)
	}
	if cp, _, ok, err := LoadResumeCheckpoint(ctx, dest, id); err != nil || !ok || cp.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("LoadResumeCheckpoint = (%+v, %v, %v)", cp, ok, err)
	}
	n, err := DownloadFileWithTransport(ctx, NewTransport(), urlStr, dest)
	if err != nil || n != uint64(len(payload)) {
		t.Fatalf("DownloadFileWithTransport = (%d, %v), want %d", n, err, len(payload))
	}
	got, _ := os.ReadFile(dest)
	if string(got) != string(payload) {
		t.Fatalf("downloaded = %q, want %q", string(got), string(payload))
	}
}
