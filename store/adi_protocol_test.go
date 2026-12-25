package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"iosstore/core"
)

// provisionStoreTestSender 返回一个固定回包 otp/1.5/finish 的 Sender。
func provisionStoreTestSender() Sender {
	return func(req Request) (Response, error) {
		reply := core.PlistDictValue(
			core.PlistMember{Key: "settingInfo", Value: core.PlistStringValue(core.Base64Encode([]byte("ptm")))},
			core.PlistMember{Key: "transportKey", Value: core.PlistStringValue(core.Base64Encode([]byte("tk")))},
		)
		body, _ := reply.ToXML()
		return Response{Status: 200, Body: body}, nil
	}
}

func TestProvisionStoreDumpDisabled(t *testing.T) {
	t.Setenv(ADIDumpEnv, "")
	if d := openADISampleDump(); d != nil {
		t.Fatalf("expected nil dump when ADIDumpEnv unset, got %+v", d)
	}

	fake := &fakeAmdProvider{}
	finishURL, _ := core.ParseURL(DefaultFinishProvisioningURL)
	hdrs, err := ProvisionStore(provisionStoreTestSender(), "guid", fake, finishURL, core.Base64Encode([]byte("spim")))
	if err != nil {
		t.Fatalf("ProvisionStore error: %v", err)
	}
	if hdrs.AMD != "fresh-amd" || hdrs.AMDM != "fresh-amdm" {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}
}

func TestProvisionStoreDumpEnabled(t *testing.T) {
	dumpDir := filepath.Join(t.TempDir(), "adi-dump")
	t.Setenv(ADIDumpEnv, dumpDir)

	fake := &fakeAmdProvider{}
	finishURL, _ := core.ParseURL(DefaultFinishProvisioningURL)
	hdrs, err := ProvisionStore(provisionStoreTestSender(), "guid", fake, finishURL, core.Base64Encode([]byte("spim")))
	if err != nil {
		t.Fatalf("ProvisionStore error: %v", err)
	}
	if hdrs.AMD != "fresh-amd" || hdrs.AMDM != "fresh-amdm" {
		t.Fatalf("unexpected headers: %+v", hdrs)
	}

	di, err := os.Stat(dumpDir)
	if err != nil {
		t.Fatalf("stat dump dir: %v", err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dump dir perm = %o, want 700", di.Mode().Perm())
	}

	rawFiles := []struct {
		name string
		want string
	}{
		{"spim.bin", "spim"},
		{"cpim.bin", "cpim-data"},
		{"ptm.bin", "ptm"},
		{"tk.bin", "tk"},
	}
	for _, f := range rawFiles {
		b, err := os.ReadFile(filepath.Join(dumpDir, f.name))
		if err != nil {
			t.Fatalf("read %s: %v", f.name, err)
		}
		if string(b) != f.want {
			t.Fatalf("%s = %q, want %q", f.name, b, f.want)
		}
	}

	var hdrJSON struct {
		AMD  string `json:"amd"`
		AMDM string `json:"amdm"`
	}
	hb, err := os.ReadFile(filepath.Join(dumpDir, "headers_after.json"))
	if err != nil {
		t.Fatalf("read headers_after.json: %v", err)
	}
	if err := json.Unmarshal(hb, &hdrJSON); err != nil {
		t.Fatalf("parse headers_after.json: %v", err)
	}
	if hdrJSON.AMD != "fresh-amd" || hdrJSON.AMDM != "fresh-amdm" {
		t.Fatalf("headers_after.json = %+v", hdrJSON)
	}

	var meta struct {
		Session    uint32 `json:"session"`
		SPIMLen    int    `json:"spim_len"`
		CPIMLen    int    `json:"cpim_len"`
		PTMLen     int    `json:"ptm_len"`
		TKLen      int    `json:"tk_len"`
		HeadersLen int    `json:"headers_len"`
		Timestamp  int64  `json:"timestamp"`
	}
	mb, err := os.ReadFile(filepath.Join(dumpDir, "meta.json"))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	if err := json.Unmarshal(mb, &meta); err != nil {
		t.Fatalf("parse meta.json: %v", err)
	}
	if meta.Session != 7 || meta.SPIMLen != 4 || meta.CPIMLen != 9 || meta.PTMLen != 3 || meta.TKLen != 2 {
		t.Fatalf("meta.json lengths mismatch: %+v", meta)
	}
	if meta.HeadersLen != len("fresh-amd")+len("fresh-amdm") {
		t.Fatalf("meta.json headers_len = %d, want %d", meta.HeadersLen, len("fresh-amd")+len("fresh-amdm"))
	}
	if meta.Timestamp <= 0 {
		t.Fatalf("meta.json timestamp = %d, want > 0", meta.Timestamp)
	}

	for _, name := range []string{"spim.bin", "cpim.bin", "ptm.bin", "tk.bin", "meta.json", "headers_after.json"} {
		fi, err := os.Stat(filepath.Join(dumpDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 600", name, fi.Mode().Perm())
		}
	}
}
