package store

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"iosstore/core"
)

func TestDMAPEncodeWalkAndFirstUint(t *testing.T) {
	var inner []byte
	inner = append(inner, DMAPUint32("mstt", 200)...)
	inner = append(inner, DMAPUint32("mlid", 42)...)
	inner = append(inner, DMAPUint8("mikd", 2)...)
	inner = append(inner, DMAPString("mque", "test-query")...)
	msg, err := DMAPTag("mlog", inner)
	if err != nil {
		t.Fatalf("DMAPTag error: %v", err)
	}
	v, ok, err := DMAPFirstUint(msg, "mlid")
	if err != nil || !ok || v != 42 {
		t.Fatalf("DMAPFirstUint(mlid) = (%d, %v, %v), want (42, true, nil)", v, ok, err)
	}
	v, ok, err = DMAPFirstUint(msg, "mstt")
	if err != nil || !ok || v != 200 {
		t.Fatalf("DMAPFirstUint(mstt) = (%d, %v, %v), want (200, true, nil)", v, ok, err)
	}
	// 未知 tag 不递归
	unk, _ := DMAPTag("unkn", []byte{0x01, 0x02, 0x03})
	if _, ok, err := DMAPFirstUint(unk, "mlid"); err != nil || ok {
		t.Fatalf("expected unknown tag payload not to be walked, got ok=%v err=%v", ok, err)
	}
	// 截断头部报错
	if err := DMAPWalk([]byte("abcd"), func(string, []byte) error { return nil }); err == nil {
		t.Fatal("expected error on truncated DMAP tag header")
	}
	// 长度越界报错
	var bad []byte
	bad = append(bad, "mlid"...)
	bad = binary.BigEndian.AppendUint32(bad, 10)
	bad = append(bad, 0x00, 0x01)
	if err := DMAPWalk(bad, func(string, []byte) error { return nil }); err == nil {
		t.Fatal("expected error on overflowing DMAP tag length")
	}
}

func TestStorefrontAndPlatform(t *testing.T) {
	if c, err := StorefrontCountry("143465-19,29"); err != nil || c != "CN" {
		t.Fatalf("StorefrontCountry CN = (%q, %v)", c, err)
	}
	if c, ok := CountryCodeFromStorefront("143441-1,29"); !ok || c != "US" {
		t.Fatalf("CountryCodeFromStorefront US = (%q, %v)", c, ok)
	}
	if _, err := StorefrontCountry("999999"); err == nil {
		t.Fatal("expected error for unknown storefront")
	}

	if p, err := ParsePlatform(""); err != nil || p != nil {
		t.Fatalf("ParsePlatform empty = (%v, %v)", p, err)
	}
	for raw, want := range map[string]Platform{
		"ios":           PlatformIPhone,
		"iPadOS":        PlatformIPad,
		"tvos":          PlatformAppleTV,
		"apple-watch":   PlatformWatchOS,
		"visionpro":     PlatformVisionOS,
		"osx":           PlatformMacOS,
	} {
		p, err := ParsePlatform(raw)
		if err != nil || p == nil || *p != want {
			t.Fatalf("ParsePlatform(%q) = (%v, %v), want %v", raw, p, err, want)
		}
	}
	if _, err := ParsePlatform("android"); err == nil {
		t.Fatal("expected error for invalid platform")
	}
	if got := LookupEntityFor(nil); got != "software,iPadSoftware" {
		t.Fatalf("LookupEntityFor(nil) = %q", got)
	}
	if got := SearchEntity(PlatformIPad); got != "iPadSoftware" {
		t.Fatalf("SearchEntity(ipad) = %q", got)
	}
}

func TestSerdeHelpers(t *testing.T) {
	p := core.PlistDictValue(
		core.PlistMember{Key: "str", Value: core.PlistStringValue("hello")},
		core.PlistMember{Key: "num", Value: core.PlistIntValue(12345)},
	)
	if s, err := PlistStringField(p, "str"); err != nil || s != "hello" {
		t.Fatalf("PlistStringField = (%q, %v)", s, err)
	}
	if s, err := PlistStringOrIntField(p, "num"); err != nil || s != "12345" {
		t.Fatalf("PlistStringOrIntField = (%q, %v)", s, err)
	}
	if _, err := PlistStringField(p, "num"); err == nil || !strings.Contains(err.Error(), "expected a string") {
		t.Fatalf("expected type mismatch error, got %v", err)
	}
	j := core.JSONObjectValue(
		core.JSONMember{Key: "k", Value: core.JSONStringValue("v")},
		core.JSONMember{Key: "n", Value: core.JSONNullValue()},
		core.JSONMember{Key: "u", Value: core.JSONUIntValue(9)},
		core.JSONMember{Key: "b", Value: core.JSONBoolValue(true)},
	)
	if s, err := JSONStringField(j, "n"); err != nil || s != "" {
		t.Fatalf("JSONStringField null = (%q, %v)", s, err)
	}
	if u, err := JSONRequiredU64(j, "u"); err != nil || u != 9 {
		t.Fatalf("JSONRequiredU64 = (%d, %v)", u, err)
	}
	if _, err := JSONRequired(j, "missing"); err == nil || !strings.Contains(err.Error(), "missing field `missing`") {
		t.Fatalf("expected missing field error, got %v", err)
	}
	if got := GuidFor([6]byte{0x01, 0x23, 0x45, 0xab, 0xcd, 0xef}); got != "012345ABCDEF" {
		t.Fatalf("GuidFor = %q", got)
	}
	if got := RustDebugStr("a\nb\x01\""); got != `"a\nb\u{1}\""` {
		t.Fatalf("RustDebugStr = %q", got)
	}
	if !ValidHeaderValue("abc\tdef") || ValidHeaderValue("bad\nval") {
		t.Fatal("ValidHeaderValue mismatch")
	}
	if got := CollapseWhitespace("  a\u3000\tb\n c  "); got != "a b c" {
		t.Fatalf("CollapseWhitespace = %q", got)
	}
	if v, ok := ParseRustU64("+42"); !ok || v != 42 {
		t.Fatalf("ParseRustU64(+42) = (%d, %v)", v, ok)
	}
	if _, ok := ParseRustU64("-1"); ok {
		t.Fatal("ParseRustU64 should reject negative")
	}
}

func TestCookiesParsingMatchingAndPersistence(t *testing.T) {
	if ps, ok := PublicSuffix("sub.example.co.uk"); !ok || ps != "co.uk" {
		t.Fatalf("PublicSuffix = (%q, %v)", ps, ok)
	}
	if !IsIPAddress("127.0.0.1") || !IsIPAddress("::1") || IsIPAddress("01.2.3.4") {
		t.Fatal("IsIPAddress mismatch")
	}
	sc, ok := ParseSetCookie(`sid="abc"; Domain=.apple.com; Path=/auth; Secure; HttpOnly; Max-Age=3600`)
	if !ok || sc.Name != "sid" || sc.Value != "abc" || sc.Domain != "apple.com" || sc.Path != "/auth" || !sc.Secure || !sc.HTTPOnly || sc.MaxAgeSeconds != 3600 {
		t.Fatalf("unexpected ParseSetCookie: %+v ok=%v", sc, ok)
	}
	if _, ok := ParseCookieDate("Wed, 09 Jun 2021 10:18:14 GMT"); !ok {
		t.Fatal("ParseCookieDate FMT1 failed")
	}
	if _, ok := ParseCookieDate("Sunday, 06-Nov-94 08:49:37 GMT"); !ok {
		t.Fatal("ParseCookieDate FMT2 failed")
	}
	if _, ok := ParseCookieDate("Sun Nov  6 08:49:37 1994"); !ok {
		t.Fatal("ParseCookieDate FMT3 failed")
	}

	dir := t.TempDir()
	now := core.Timestamp{Seconds: 1_700_000_000}
	jar := OpenSavedCookies(dir)
	u, _ := core.ParseURL("https://auth.itunes.apple.com/auth/v1/native")
	// 会话 cookie 与持久化 cookie
	jar.SetCookie(u, "sess=1; Path=/", now)
	jar.SetCookie(u, "persist=2; Domain=.apple.com; Path=/auth; Secure; Max-Age=600", now)
	// 公共后缀 cookie 被拒绝
	jar.SetCookie(u, "bad=3; Domain=com; Path=/", now)
	hdr, ok := jar.HeaderFor(u, now)
	if !ok || hdr != "persist=2; sess=1" {
		t.Fatalf("HeaderFor = (%q, %v), want %q", hdr, ok, "persist=2; sess=1")
	}
	if err := jar.SaveIfDirty(now); err != nil {
		t.Fatalf("SaveIfDirty error: %v", err)
	}
	reloaded := OpenSavedCookies(dir)
	hdr2, ok := reloaded.HeaderFor(u, now)
	if !ok || hdr2 != "persist=2" {
		t.Fatalf("reloaded HeaderFor = (%q, %v), want persist=2", hdr2, ok)
	}
	// HTTP 请求不能发送 Secure cookie
	httpURL, _ := core.ParseURL("http://auth.itunes.apple.com/auth/v1/native")
	if _, ok := reloaded.HeaderFor(httpURL, now); ok {
		t.Fatal("secure cookie must not be sent over http")
	}
	// 过期删除
	reloaded.SetCookie(u, "persist=gone; Domain=.apple.com; Path=/auth; Max-Age=0", now)
	if _, ok := reloaded.HeaderFor(u, now); ok {
		t.Fatal("expired cookie should be deleted")
	}
}

func TestCredentialsAndAccountStore(t *testing.T) {
	dir := t.TempDir()
	creds, err := NewFileCredentials(dir, "test-secret-key")
	if err != nil {
		t.Fatalf("NewFileCredentials error: %v", err)
	}
	defer creds.Close()

	store := NewAccountStore(creds)
	if _, err := store.Load(); err == nil || !core.ToError(err).HasKind(core.ErrorKindAccountNotFound) {
		t.Fatalf("expected AccountNotFound, got %v", err)
	}
	acc := Account{
		Email:               "user@example.com",
		PasswordToken:       "tok-123",
		DirectoryServicesID: "123456789",
		Name:                "Jane Doe",
		StoreFront:          "143441-1,29",
		Password:            "secret-pw",
		Pod:                 "31",
	}
	if err := store.Save(acc); err != nil {
		t.Fatalf("Save error: %v", err)
	}
	got, err := store.Load()
	if err != nil || got != acc {
		t.Fatalf("Load = (%+v, %v), want %+v", got, err, acc)
	}
	// 用错误密钥读取视为不存在
	wrongCreds, err := NewFileCredentials(dir, "other-secret")
	if err != nil {
		t.Fatalf("NewFileCredentials wrong error: %v", err)
	}
	defer wrongCreds.Close()
	if _, ok, err := wrongCreds.Get(AccountKey); err != nil || ok {
		t.Fatalf("expected tampered/wrong-key item to read absent, got ok=%v err=%v", ok, err)
	}
	// kbsync 一并清理
	if err := creds.Set(KbsyncCacheKey, []byte("kb")); err != nil {
		t.Fatalf("Set kbsync error: %v", err)
	}
	if err := store.Revoke(); err != nil {
		t.Fatalf("Revoke error: %v", err)
	}
	if _, ok, _ := creds.Get(KbsyncCacheKey); ok {
		t.Fatal("expected kbsync cache removed on Revoke")
	}
	if _, _, err := creds.Get("../escape"); err == nil {
		t.Fatal("expected invalid credential key rejected")
	}
	if !bytes.Equal([]byte(EncodeAccount(Account{Email: "a@b.c"})), []byte(`{"email":"a@b.c"}`)) {
		t.Fatalf("EncodeAccount mismatch: %s", EncodeAccount(Account{Email: "a@b.c"}))
	}
	_ = os.WriteFile(filepath.Join(dir, "account"), []byte("bad"), 0o600)
	if _, ok, err := creds.Get(AccountKey); err != nil || ok {
		t.Fatalf("corrupt account file should read absent, got ok=%v err=%v", ok, err)
	}
}
