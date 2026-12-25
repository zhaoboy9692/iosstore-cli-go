package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"iosstore/adi"
	"iosstore/core"
)

type fakeAmdProvider struct {
	mu          sync.Mutex
	amd         string
	amdM        string
	provisioned bool
	erased      int
	destroyed   int
	startErr    error
	endErr      error
	syncCalls   int
	syncSIM     []byte
	syncMID     []byte
	syncSRM     []byte
	emptySync   bool
	syncErr     error
}

func (f *fakeAmdProvider) Headers() (*adi.AmdHeaders, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.provisioned {
		return nil, nil
	}
	return &adi.AmdHeaders{AMD: f.amd, AMDM: f.amdM}, nil
}

func (f *fakeAmdProvider) StartProvisioning(spim []byte) ([]byte, uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return nil, 0, f.startErr
	}
	return []byte("cpim-data"), 7, nil
}

func (f *fakeAmdProvider) EndProvisioning(session uint32, ptm, tk []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.endErr != nil {
		return f.endErr
	}
	f.provisioned = true
	f.amd = "fresh-amd"
	f.amdM = "fresh-amdm"
	return nil
}

func (f *fakeAmdProvider) DestroyProvisioning(session uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.destroyed++
	return nil
}

func (f *fakeAmdProvider) Synchronize(sim []byte) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncCalls++
	f.syncSIM = append([]byte(nil), sim...)
	if f.syncErr != nil {
		return nil, nil, f.syncErr
	}
	if f.emptySync {
		return nil, nil, nil
	}
	mid, srm := f.syncMID, f.syncSRM
	if len(mid) == 0 {
		mid = []byte("machine-1")
	}
	if len(srm) == 0 {
		srm = []byte("client-sync-1")
	}
	return append([]byte(nil), mid...), append([]byte(nil), srm...), nil
}

func (f *fakeAmdProvider) EraseProvisioning() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.provisioned = false
	f.erased++
	return nil
}

func TestTransportPlistNormalizationAndSecurity(t *testing.T) {
	wrapped := []byte(`<Document><plist version="1.0"><dict><key>k</key><string>v</string></dict></plist></Document>`)
	resp := Response{Status: 200, Body: wrapped}
	p, err := resp.Plist(false)
	if err != nil {
		t.Fatalf("Plist decode failed: %v", err)
	}
	if v, ok := plistGet(p, "k"); !ok {
		t.Fatal("missing key k")
	} else if s, _ := v.AsString(); s != "v" {
		t.Fatalf("k = %q, want v", s)
	}

	// 认证错误不得泄漏响应体内容
	authResp := Response{
		Status:  200,
		Body:    []byte("SECRET_TOKEN_LEAK"),
		Headers: map[string]string{"content-type": "text/plain"},
	}
	_, err = authResp.Plist(true)
	if err == nil || strings.Contains(err.Error(), "SECRET_TOKEN_LEAK") {
		t.Fatalf("auth error leaked body or succeeded: %v", err)
	}

	// 重定向白名单
	okURL, _ := core.ParseURL("https://p12-buy.itunes.apple.com/path")
	badHost, _ := core.ParseURL("https://evil.example.com/path")
	badScheme, _ := core.ParseURL("http://buy.itunes.apple.com/path")
	if !AllowedStoreAPIRedirect(okURL) || AllowedStoreAPIRedirect(badHost) || AllowedStoreAPIRedirect(badScheme) {
		t.Fatal("AllowedStoreAPIRedirect mismatch")
	}

	// 递归排序 plist
	j := core.JSONObjectValue(
		core.JSONMember{Key: "z", Value: core.JSONIntValue(1)},
		core.JSONMember{Key: "a", Value: core.JSONObjectValue(
			core.JSONMember{Key: "d", Value: core.JSONStringValue("x")},
			core.JSONMember{Key: "b", Value: core.JSONStringValue("y")},
		)},
	)
	xml, err := EncodeStorePlist(j)
	if err != nil {
		t.Fatalf("EncodeStorePlist error: %v", err)
	}
	xmlStr := string(xml)
	if strings.Index(xmlStr, "<key>a</key>") >= strings.Index(xmlStr, "<key>z</key>") ||
		strings.Index(xmlStr, "<key>b</key>") >= strings.Index(xmlStr, "<key>d</key>") {
		t.Fatalf("plist keys not sorted: %s", xmlStr)
	}

	u, _ := core.ParseURL("https://user:pass@auth.itunes.apple.com/secret?token=abc")
	line := VerboseHTTPLine("POST", u, "200", 12)
	if strings.Contains(line, "pass") || strings.Contains(line, "token") || strings.Contains(line, "/secret") {
		t.Fatalf("VerboseHTTPLine leaked sensitive info: %q", line)
	}
}

func TestTransportCookieJarAndRedirect(t *testing.T) {
	dir := t.TempDir()
	core.SetHTTPClient(core.NewGoHTTPClient())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.SetCookie(w, &http.Cookie{Name: "tok", Value: "xyz", Path: "/"})
			http.Redirect(w, r, "/end", http.StatusFound)
		case "/end":
			if got := r.Header.Get("Cookie"); !strings.Contains(got, "tok=xyz") {
				http.Error(w, "missing cookie: "+got, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	t1 := NewTransportWithCookies(dir)
	t2 := NewTransportWithCookies(dir)
	if !t1.SharesJarWith(t2) {
		t.Fatal("expected transports for same state dir to share cookie jar")
	}
	u, _ := core.ParseURL(srv.URL + "/start")
	resp, err := t1.Send(NewGetRequest(u))
	if err != nil || resp.Status != 200 || string(resp.Body) != "ok" {
		t.Fatalf("Send redirect = (%d, %q, %v)", resp.Status, string(resp.Body), err)
	}
}

func TestAuthHelpersAndBagParsing(t *testing.T) {
	if code, err := NormalizeAuthCode("\x1b[200~123 456\x1b[201~"); err != nil || code != "123456" {
		t.Fatalf("NormalizeAuthCode = (%q, %v)", code, err)
	}
	if _, err := NormalizeAuthCode("12345"); err == nil {
		t.Fatal("expected error for 5-digit code")
	}
	if sf, ok := PhoneNumberStorefront("+86 138 0013 8000"); !ok || sf != "143465" {
		t.Fatalf("CN phone storefront = (%q, %v)", sf, ok)
	}
	if sf, ok := PhoneNumberStorefront("+91 9876543210"); !ok || sf != "143467" {
		t.Fatalf("IN phone storefront = (%q, %v)", sf, ok)
	}
	if _, ok := PhoneNumberStorefront("user@example.com"); ok {
		t.Fatal("email should not match phone storefront")
	}

	bag := core.PlistDictValue(
		core.PlistMember{Key: "authenticateAccount", Value: core.PlistStringValue("https://auth.itunes.apple.com/auth/v1/native")},
		core.PlistMember{Key: "amd-finish-provisioning", Value: core.PlistStringValue(DefaultFinishProvisioningURL)},
		core.PlistMember{Key: "amd-sync-machine", Value: core.PlistStringValue("https://auth.itunes.apple.com/auth/v1/otp/1.5/sync?bag=1")},
		core.PlistMember{Key: "sign-sap-setup", Value: core.PlistStringValue("https://fpinit.itunes.apple.com/v1/signSapSetup")},
		core.PlistMember{Key: "sign-sap-setup-cert", Value: core.PlistStringValue("https://s.mzstatic.com/sap/setupCert.plist")},
		core.PlistMember{Key: "sign-sap-version", Value: core.PlistStringValue("200")},
	)
	cfg, err := SapConfigFromBagPlist(bag)
	if err != nil {
		t.Fatalf("SapConfigFromBagPlist error: %v", err)
	}
	if cfg.AuthEndpoint.String() != "https://auth.itunes.apple.com/auth/v1/native" || cfg.Version != 200 {
		t.Fatalf("unexpected SapConfig: %+v", cfg)
	}
	if cfg.AMDSyncURL == nil || cfg.AMDSyncURL.String() != "https://auth.itunes.apple.com/auth/v1/otp/1.5/sync?bag=1" {
		t.Fatalf("unexpected AMDSyncURL: %v", cfg.AMDSyncURL)
	}
	if cfg.AMDFinishURL == nil || cfg.AMDFinishURL.String() != DefaultFinishProvisioningURL {
		t.Fatalf("unexpected AMDFinishURL: %v", cfg.AMDFinishURL)
	}

	ep, _ := core.ParseURL("https://auth.itunes.apple.com/auth/v1/native")
	if _, err := ResolveAuthRedirect(ep, "https://evil.example.com/auth/v1/native"); err == nil {
		t.Fatal("expected foreign host redirect rejected")
	}
	if _, err := ResolveAuthRedirect(ep, "http://auth.itunes.apple.com/auth/v1/native"); err == nil {
		t.Fatal("expected downgrade redirect rejected")
	}
}

func TestADIProtocolProvisioningAndRetries(t *testing.T) {
	uOK, _ := core.ParseURL(DefaultFinishProvisioningURL)
	if err := ValidateFinishURL(uOK); err != nil {
		t.Fatalf("ValidateFinishURL failed: %v", err)
	}
	uBad, _ := core.ParseURL("https://evil.example.com/auth/v1/otp/1.5/finish")
	if err := ValidateFinishURL(uBad); err == nil {
		t.Fatal("expected invalid finish host rejected")
	}
	if act, ok := AMDActionFromCustomerMessage("AMD-Action:authenticate:SP"); !ok || act != "SP" {
		t.Fatalf("AMDActionFromCustomerMessage = (%q, %v)", act, ok)
	}
	amdURL, _ := core.ParseURL("https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct")
	if !IsStoreAMDURL(amdURL) {
		t.Fatal("expected pod buy URL to match Store AMD origin")
	}

	fake := &fakeAmdProvider{}
	SetAmdProviderFactory(func(string) (adi.AmdProvider, error) { return fake, nil })
	defer SetAmdProviderFactory(nil)

	var seenAuthAMD string
	attempts := 0
	sender := func(req Request) (Response, error) {
		if req.URL.Path() == "/auth/v1/otp/1.5/finish" {
			reply := core.PlistDictValue(
				core.PlistMember{Key: "settingInfo", Value: core.PlistStringValue(core.Base64Encode([]byte("ptm")))},
				core.PlistMember{Key: "transportKey", Value: core.PlistStringValue(core.Base64Encode([]byte("tk")))},
			)
			body, _ := reply.ToXML()
			return Response{Status: 200, Body: body}, nil
		}
		attempts++
		if attempts == 1 {
			return Response{
				Status: 200,
				Headers: map[string]string{
					"x-apple-amd-action": "SP",
					"x-apple-amd-data":   core.Base64Encode([]byte("spim")),
				},
			}, nil
		}
		seenAuthAMD, _ = req.Headers.Get(AMDHeader)
		return Response{Status: 200, Body: []byte("done")}, nil
	}

	req := Request{Method: "POST", URL: amdURL}
	resp, err := SendStoreRequestWithAMD(t.TempDir(), true, [6]byte{1, 2, 3, 4, 5, 6}, sender, req, nil)
	if err != nil {
		t.Fatalf("SendStoreRequestWithAMD error: %v", err)
	}
	if string(resp.Body) != "done" || seenAuthAMD != "fresh-amd" || attempts != 2 {
		t.Fatalf("unexpected SP retry outcome: body=%q amd=%q attempts=%d", string(resp.Body), seenAuthAMD, attempts)
	}

	// 超过重试上限应返回 DeviceProvisioningRequired
	loopSender := func(req Request) (Response, error) {
		if req.URL.Path() == "/auth/v1/otp/1.5/finish" {
			reply := core.PlistDictValue(
				core.PlistMember{Key: "settingInfo", Value: core.PlistStringValue(core.Base64Encode([]byte("ptm")))},
				core.PlistMember{Key: "transportKey", Value: core.PlistStringValue(core.Base64Encode([]byte("tk")))},
			)
			body, _ := reply.ToXML()
			return Response{Status: 200, Body: body}, nil
		}
		return Response{
			Status: 200,
			Headers: map[string]string{
				"x-apple-amd-action": "SP",
				"x-apple-amd-data":   core.Base64Encode([]byte("spim")),
			},
		}, nil
	}
	_, err = SendStoreRequestWithAMD(t.TempDir(), true, [6]byte{1, 2, 3, 4, 5, 6}, loopSender, req, nil)
	if err == nil || !core.ToError(err).HasKind(core.ErrorKindDeviceProvisioningRequired) {
		t.Fatalf("expected DeviceProvisioningRequired, got %v", err)
	}
}

func TestAMDSyncSMRetryUsesCustomEndpoint(t *testing.T) {
	sim := make([]byte, 32)
	binary.BigEndian.PutUint32(sim[:4], 4)
	for i := 4; i < len(sim); i++ {
		sim[i] = byte(i)
	}
	syncURL, _ := core.ParseURL("https://auth.itunes.apple.com/auth/v1/otp/1.5/sync?bag=1")
	amdURL, _ := core.ParseURL("https://p42-buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/buyProduct")

	fake := &fakeAmdProvider{provisioned: true, amd: "old-amd", amdM: "old-amdm"}
	SetAmdProviderFactory(func(string) (adi.AmdProvider, error) { return fake, nil })
	defer SetAmdProviderFactory(nil)

	attempts := 0
	var syncRequests int
	var syncBody core.Plist
	var lastAMD string
	sender := func(req Request) (Response, error) {
		if core.IEquals(req.URL.Host(), "auth.itunes.apple.com") {
			syncRequests++
			if req.Method != "POST" {
				t.Errorf("sync method = %q, want POST", req.Method)
			}
			if req.URL.String() != syncURL.String() {
				t.Errorf("sync URL = %q, want %q", req.URL.String(), syncURL.String())
			}
			if ct, _ := req.Headers.Get("Content-Type"); ct != "application/x-apple-plist" {
				t.Errorf("sync Content-Type = %q", ct)
			}
			p, err := core.ParsePlist(req.Body)
			if err != nil {
				t.Errorf("parse sync request plist: %v", err)
			}
			syncBody = p
			reply := core.PlistDictValue(core.PlistMember{Key: "syncState", Value: core.PlistStringValue("OK")})
			body, err := reply.ToXML()
			if err != nil {
				return Response{}, err
			}
			return Response{Status: 200, Body: body}, nil
		}
		attempts++
		if attempts == 1 {
			return Response{
				Status: 200,
				Headers: map[string]string{
					"x-apple-amd-action": "SM",
					"x-apple-amd-data":   core.Base64Encode(sim),
				},
			}, nil
		}
		lastAMD, _ = req.Headers.Get(AMDHeader)
		return Response{Status: 200, Body: []byte("done")}, nil
	}

	req := Request{Method: "POST", URL: amdURL}
	resp, err := SendStoreRequestWithAMDAndSyncURL(t.TempDir(), true, [6]byte{1, 2, 3, 4, 5, 6}, sender, req, nil, syncURL)
	if err != nil {
		t.Fatalf("SendStoreRequestWithAMDAndSyncURL error: %v", err)
	}
	if string(resp.Body) != "done" || attempts != 2 {
		t.Fatalf("unexpected SM retry outcome: body=%q attempts=%d", string(resp.Body), attempts)
	}
	if syncRequests != 1 {
		t.Fatalf("sync requests = %d, want 1", syncRequests)
	}
	if lastAMD != "old-amd" {
		t.Fatalf("retried request AMD header = %q, want old-amd", lastAMD)
	}
	if fake.syncCalls != 1 || !bytes.Equal(fake.syncSIM, sim) {
		t.Fatalf("provider synchronize calls = %d, sim = %x", fake.syncCalls, fake.syncSIM)
	}
	if fake.erased != 0 || !fake.provisioned {
		t.Fatalf("syncState OK must keep provisioning: erased=%d provisioned=%v", fake.erased, fake.provisioned)
	}
	if syncBody.Type() != core.PlistDictType {
		t.Fatal("sync request body is not a plist dict")
	}
	for key, want := range map[string][]byte{"machineId": []byte("machine-1"), "clientData": []byte("client-sync-1")} {
		val, ok := plistGet(syncBody, key)
		if !ok {
			t.Fatalf("sync request missing %s", key)
		}
		text, _ := val.AsString()
		decoded, err := core.Base64Decode(text)
		if err != nil || !bytes.Equal(decoded, want) {
			t.Fatalf("sync request %s = %x (%v), want %x", key, decoded, err, want)
		}
	}
}

func TestSyncStoreValidationAndErrors(t *testing.T) {
	uBad, _ := core.ParseURL("http://auth.itunes.apple.com/auth/v1/otp/1.5/sync")
	if err := ValidateSyncURL(uBad); err == nil {
		t.Fatal("expected non-HTTPS sync URL rejected")
	}
	uEvil, _ := core.ParseURL("https://evil.example.com/auth/v1/otp/1.5/sync")
	if err := ValidateSyncURL(uEvil); err == nil {
		t.Fatal("expected foreign host sync URL rejected")
	}
	syncURL, _ := core.ParseURL(DefaultSyncProvisioningURL)
	sim := make([]byte, 32)
	binary.BigEndian.PutUint32(sim[:4], 4)

	noCall := func(req Request) (Response, error) {
		t.Errorf("unexpected HTTP request to %s", req.URL.String())
		return Response{}, nil
	}
	if _, err := SyncStore(noCall, "guid", &fakeAmdProvider{}, syncURL, core.Base64Encode([]byte("short"))); err == nil {
		t.Fatal("expected error for short sync challenge")
	}
	if _, err := SyncStore(noCall, "guid", &fakeAmdProvider{}, nil, core.Base64Encode(sim)); err == nil {
		t.Fatal("expected error for nil sync URL")
	}

	providerErr := errors.New("provider synchronize failed")
	if _, err := SyncStore(noCall, "guid", &fakeAmdProvider{syncErr: providerErr}, syncURL, core.Base64Encode(sim)); err == nil || !strings.Contains(err.Error(), "provider synchronize failed") {
		t.Fatalf("expected provider synchronize error, got %v", err)
	}
	if _, err := SyncStore(noCall, "guid", &fakeAmdProvider{emptySync: true}, syncURL, core.Base64Encode(sim)); err == nil {
		t.Fatal("expected error for empty synchronizer output")
	}

	fake := &fakeAmdProvider{}
	sender := func(req Request) (Response, error) {
		if req.URL.String() != syncURL.String() {
			t.Errorf("sync URL = %q", req.URL.String())
		}
		return Response{Status: 500}, nil
	}
	if _, err := SyncStore(sender, "guid", fake, syncURL, core.Base64Encode(sim)); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 error, got %v", err)
	}
	if fake.syncCalls != 1 {
		t.Fatalf("provider synchronize calls = %d, want 1", fake.syncCalls)
	}

	rpFake := &fakeAmdProvider{provisioned: true, amd: "a", amdM: "b"}
	rpSender := func(req Request) (Response, error) {
		reply := core.PlistDictValue(core.PlistMember{Key: "syncState", Value: core.PlistStringValue("RP")})
		body, err := reply.ToXML()
		if err != nil {
			return Response{}, err
		}
		return Response{Status: 200, Body: body}, nil
	}
	state, err := SyncStore(rpSender, "guid", rpFake, syncURL, core.Base64Encode(sim))
	if err != nil || state != "RP" {
		t.Fatalf("SyncStore RP = (%q, %v)", state, err)
	}
	if rpFake.erased != 1 || rpFake.provisioned {
		t.Fatalf("syncState RP should erase provisioning: erased=%d provisioned=%v", rpFake.erased, rpFake.provisioned)
	}
}

func TestDownloadBagParsesSyncEndpoint(t *testing.T) {
	wantURL := "https://auth.itunes.apple.com/auth/v1/otp/1.5/sync?bag=1"
	bag := core.PlistDictValue(
		core.PlistMember{Key: "urlBag", Value: core.PlistDictValue(
			core.PlistMember{Key: "volumeStoreDownloadProduct", Value: core.PlistStringValue("https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct")},
			core.PlistMember{Key: "amd-finish-provisioning", Value: core.PlistStringValue(DefaultFinishProvisioningURL)},
			core.PlistMember{Key: "amd-sync-machine", Value: core.PlistStringValue(wantURL)},
		)},
	)
	body, err := bag.ToXML()
	if err != nil {
		t.Fatalf("bag plist: %v", err)
	}
	hw := [6]byte{1, 2, 3, 4, 5, 6}
	c := NewDownloadProductClientWithSender(hw, func(req Request) (Response, error) {
		if req.URL.String() != "https://init.itunes.apple.com/bag.xml?guid="+GuidFor(hw) {
			t.Errorf("bag request URL = %q", req.URL.String())
		}
		return Response{Status: 200, Body: body}, nil
	})
	got, err := c.fetchBag()
	if err != nil {
		t.Fatalf("fetchBag error: %v", err)
	}
	if got.syncProvisioning == nil || got.syncProvisioning.String() != wantURL {
		t.Fatalf("syncProvisioning = %v, want %s", got.syncProvisioning, wantURL)
	}
	if got.finishProvisioning == nil || got.finishProvisioning.String() != DefaultFinishProvisioningURL {
		t.Fatalf("finishProvisioning = %v", got.finishProvisioning)
	}

	badBag := core.PlistDictValue(
		core.PlistMember{Key: "urlBag", Value: core.PlistDictValue(
			core.PlistMember{Key: "amd-sync-machine", Value: core.PlistStringValue("https://evil.example.com/sync")},
			core.PlistMember{Key: "amd-finish-provisioning", Value: core.PlistStringValue("https://evil.example.com/finish")},
		)},
	)
	badBody, _ := badBag.ToXML()
	c2 := NewDownloadProductClientWithSender(hw, func(req Request) (Response, error) {
		return Response{Status: 200, Body: badBody}, nil
	})
	got2, err := c2.fetchBag()
	if err != nil {
		t.Fatalf("fetchBag bad URL error: %v", err)
	}
	if got2.syncProvisioning != nil || got2.finishProvisioning != nil {
		t.Fatalf("invalid bag endpoints should be ignored: sync=%v finish=%v", got2.syncProvisioning, got2.finishProvisioning)
	}
}
