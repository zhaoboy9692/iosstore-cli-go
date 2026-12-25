package store

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"iosstore/core"
)

func TestLoginFlowAndHelpers(t *testing.T) {
	if dsid, ok := DSIDFromSetCookies([]string{"mz_at0-987654321=tok; Path=/"}); !ok || dsid != "987654321" {
		t.Fatalf("DSIDFromSetCookies = (%q, %v)", dsid, ok)
	}
	now := core.Timestamp{Seconds: 1_700_000_000}
	if d, err := RetryDelayAt(Response{Headers: map[string]string{"retry-after": "5"}}, 0, now); err != nil || d != 5*time.Second {
		t.Fatalf("RetryDelayAt = (%v, %v)", d, err)
	}
	if _, err := RetryDelayAt(Response{Headers: map[string]string{"retry-after": "60"}}, 0, now); err == nil {
		t.Fatal("expected error for Retry-After > 30s")
	}

	dir := t.TempDir()
	creds, err := NewFileCredentials(dir, "pw")
	if err != nil {
		t.Fatalf("NewFileCredentials: %v", err)
	}
	defer creds.Close()
	accounts := NewAccountStore(creds)

	hw := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	calls := 0
	backend := NewNativeAuthenticationBackendWithSender(hw, func(req Request) (Response, error) {
		calls++
		if calls == 1 {
			badLogin := core.PlistDictValue(core.PlistMember{Key: "customerMessage", Value: core.PlistStringValue(badLoginMarker)})
			body, _ := badLogin.ToXML()
			return Response{Status: 200, Body: body}, nil
		}
		okLogin := core.PlistDictValue(
			core.PlistMember{Key: "dsPersonId", Value: core.PlistStringValue("12345")},
			core.PlistMember{Key: "passwordToken", Value: core.PlistStringValue("tok-xyz")},
			core.PlistMember{Key: "accountInfo", Value: core.PlistDictValue(
				core.PlistMember{Key: "appleId", Value: core.PlistStringValue("u@example.com")},
				core.PlistMember{Key: "address", Value: core.PlistDictValue(
					core.PlistMember{Key: "firstName", Value: core.PlistStringValue("Ada")},
					core.PlistMember{Key: "lastName", Value: core.PlistStringValue("Lovelace")},
				)},
			)},
		)
		body, _ := okLogin.ToXML()
		return Response{
			Status:  200,
			Headers: map[string]string{"x-set-apple-store-front": "143441-1,29", "pod": "25"},
			Body:    body,
		}, nil
	})
	ep, _ := core.ParseURL("https://auth.itunes.apple.com/auth/v1/native")
	cfg := core.SapConfig{AuthEndpoint: ep}
	signer := func([]byte) ([]byte, error) { return []byte("sig"), nil }
	noSleep := func(time.Duration) {}

	// 无 2FA 码时返回 AuthCodeRequired
	_, err = LoginWithConfig(context.Background(), backend, accounts, LoginInput{Email: "u@example.com", Password: "pw"}, cfg, signer, noSleep)
	if err == nil || !core.ToError(err).HasKind(core.ErrorKindAuthCodeRequired) {
		t.Fatalf("expected AuthCodeRequired, got %v", err)
	}
	// 带 2FA 码成功并持久化
	acc, err := LoginWithConfig(context.Background(), backend, accounts, LoginInput{Email: "u@example.com", Password: "pw", AuthCode: "123456"}, cfg, signer, noSleep)
	if err != nil {
		t.Fatalf("LoginWithConfig error: %v", err)
	}
	if acc.Name != "Ada Lovelace" || acc.DirectoryServicesID != "12345" || acc.Pod != "25" {
		t.Fatalf("unexpected account: %+v", acc)
	}
}

func TestPurchaseFlowAndFallbacks(t *testing.T) {
	hw := [6]byte{1, 2, 3, 4, 5, 6}
	account := Account{DirectoryServicesID: "12345", StoreFront: "143441-1,29", PasswordToken: "tok", Pod: "12"}
	var paramsSeen []string
	backend := NewNativePurchaseBackendWithSender(hw, func(req Request) (Response, error) {
		p, err := core.ParsePlist(req.Body)
		if err != nil {
			t.Fatalf("invalid request plist: %v", err)
		}
		v, _ := plistGet(p, "pricingParameters")
		param, _ := v.AsString()
		paramsSeen = append(paramsSeen, param)
		if param == "STDQ" {
			reply := core.PlistDictValue(core.PlistMember{Key: "failureType", Value: core.PlistStringValue("2059")})
			body, _ := reply.ToXML()
			return Response{Status: 200, Body: body}, nil
		}
		reply := core.PlistDictValue(
			core.PlistMember{Key: "jingleDocType", Value: core.PlistStringValue("purchaseSuccess")},
			core.PlistMember{Key: "status", Value: core.PlistIntValue(0)},
		)
		body, _ := reply.ToXML()
		return Response{Status: 200, Body: body}, nil
	})
	p := PlatformIPhone
	if err := PurchaseFreeApp(backend, account, App{ID: 123, Price: 0}, &p); err != nil {
		t.Fatalf("PurchaseFreeApp error: %v", err)
	}
	if len(paramsSeen) != 2 || paramsSeen[0] != "STDQ" || paramsSeen[1] != "GAME" {
		t.Fatalf("pricing params = %v, want [STDQ GAME]", paramsSeen)
	}
	if err := PurchaseFreeApp(backend, account, App{ID: 123, Price: 0.99}, &p); err == nil || !core.ToError(err).HasKind(core.ErrorKindPaidAppUnsupported) {
		t.Fatalf("expected PaidAppUnsupported, got %v", err)
	}
	key, err := RandomCorrelationKey()
	if err != nil || len(key) != 36 || strings.Count(key, "-") != 4 {
		t.Fatalf("RandomCorrelationKey = (%q, %v)", key, err)
	}
}

func TestOwnedAppsDMAPAndPagination(t *testing.T) {
	if !ValidHistoryPath("/WebObjects/MZPurchaseDaap.woa/purchase/login") ||
		!ValidHistoryPath("/WebObjects/MZPurchaseDaap.woa/purchase/databases/42/items") ||
		ValidHistoryPath("/WebObjects/MZPurchaseDaap.woa/purchase/databases/abc/items") {
		t.Fatal("ValidHistoryPath mismatch")
	}
	makeItem := func(id uint32, bundle, name string, mk uint32, ss uint32, ts uint32) []byte {
		var p []byte
		p = append(p, DMAPUint32("aeSI", id)...)
		p = append(p, DMAPString("aeBI", bundle)...)
		p = append(p, DMAPString("aeLN", name)...)
		p = append(p, DMAPUint32("aeMk", mk)...)
		p = append(p, DMAPUint32("aeSS", ss)...)
		p = append(p, DMAPUint32("asdp", ts)...)
		tag, _ := DMAPTag("mlit", p)
		return tag
	}
	var itemsPayload []byte
	itemsPayload = append(itemsPayload, makeItem(100, "com.a", "AppA", 131072, 1, 1700000000)...)
	itemsPayload = append(itemsPayload, makeItem(100, "com.a", "AppA", 131072, 2, 1700001000)...)
	itemsPayload = append(itemsPayload, makeItem(200, "com.b", "AppB", 131072, 1, 1700002000)...)
	itemsResp, _ := DMAPTag("adbs", itemsPayload)

	apps, err := ParseOwnedApps(itemsResp)
	if err != nil {
		t.Fatalf("ParseOwnedApps error: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("merged apps len = %d, want 2", len(apps))
	}
	plat := PlatformIPhone
	out, err := SelectPage(apps, 1, 1, &plat)
	if err != nil {
		t.Fatalf("SelectPage error: %v", err)
	}
	if out.TotalCount != 2 || out.Count != 1 || out.Apps[0].ID != 200 {
		t.Fatalf("unexpected SelectPage output: %+v", out)
	}

	// 验证 TZif 格式检查
	var tz []byte
	tz = append(tz, "TZif"...)
	tz = append(tz, 0)
	tz = append(tz, make([]byte, 15)...)
	var counts [6]uint32
	counts[4] = 1 // zones
	counts[5] = 4 // chars
	for _, c := range counts {
		tz = binary.BigEndian.AppendUint32(tz, c)
	}
	tz = append(tz, make([]byte, 6)...) // zone
	tz = append(tz, "UTC\x00"...)
	if !ValidTZifBytes(tz) {
		t.Fatal("expected valid minimal TZif v0 bytes")
	}
}

func TestDownloadProductAndRetryWorkflow(t *testing.T) {
	if got := SafeFilenamePart("com.example/app:1?"); got != "com.example_app_1_" {
		t.Fatalf("SafeFilenamePart = %q", got)
	}
	if !AllowsUnpinnedRedownload(PlatformIPhone, func() error {
		e := core.NewError("not found")
		e.Set("version_lookup_not_found", "ios_catalog")
		return e
	}()) {
		t.Fatal("expected AllowsUnpinnedRedownload true for ios_catalog")
	}

	// 校验 Application Refresh 与 RetryDownload
	dir := t.TempDir()
	creds, _ := NewFileCredentials(dir, "secret")
	defer creds.Close()
	accounts := NewAccountStore(creds)
	acc := Account{Email: "u@example.com", DirectoryServicesID: "123", StoreFront: "143441-1,29", PasswordToken: "old"}
	_ = accounts.Save(Account{Email: "u@example.com", DirectoryServicesID: "123", StoreFront: "143441-1,29", PasswordToken: "rotated"})
	got, err := RefreshWith(context.Background(), accounts, acc, func() (Account, error) {
		t.Fatal("should reuse rotated token instead of calling login")
		return Account{}, nil
	})
	if err != nil || got.PasswordToken != "rotated" {
		t.Fatalf("RefreshWith = (%+v, %v)", got, err)
	}

	refreshed := false
	res, purchased, err := RetryDownload(context.Background(), &acc, true,
		func(a Account) (Account, error) {
			refreshed = true
			a.PasswordToken = "new"
			return a, nil
		},
		func(a Account, purchaseReq, didPurchase *bool) (string, error) {
			if !refreshed {
				return "", NewPasswordTokenExpiredError()
			}
			if !*didPurchase && !*purchaseReq {
				return "", NewLicenseRequiredError()
			}
			if *purchaseReq {
				*purchaseReq = false
				*didPurchase = true
			}
			return "/tmp/ok.ipa", nil
		})
	if err != nil || !purchased || res != "/tmp/ok.ipa" {
		t.Fatalf("RetryDownload = (%q, %v, %v)", res, purchased, err)
	}
}
