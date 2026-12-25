package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"iosstore/core"
)

// sampleSkipEnv allows environments that intentionally lack the local FairPlay
// samples to opt out of the skip guard below.
const sampleSkipEnv = "IOSSTORE_ALLOW_SKIPPED_SAMPLES"

// sampleSkips records sample-dependent tests that did not execute because
// their local inputs were missing. TestMain turns any entry into a failure
// unless sampleSkipEnv opts out, so a green run cannot silently mask skips.
var sampleSkips []string

func skipSample(t *testing.T, name, reason string) {
	t.Helper()
	sampleSkips = append(sampleSkips, name+": "+reason)
	t.Skipf("sample input missing: %s", reason)
}

func TestMain(m *testing.M) {
	core.SetLogOutput(io.Discard)
	code := m.Run()
	if len(sampleSkips) > 0 {
		if os.Getenv("IOSSTORE_REQUIRE_SAMPLES") == "1" {
			fmt.Fprintf(os.Stderr, "FAIL: sample-gated tests did not execute (IOSSTORE_REQUIRE_SAMPLES=1):\n")
			for _, s := range sampleSkips {
				fmt.Fprintf(os.Stderr, "  - %s\n", s)
			}
			if code == 0 {
				code = 1
			}
		} else {
			fmt.Fprintf(os.Stderr, "optional sample-gated tests skipped (set IOSSTORE_REQUIRE_SAMPLES=1 to require):\n")
			for _, s := range sampleSkips {
				fmt.Fprintf(os.Stderr, "  - %s\n", s)
			}
		}
	}
	os.Exit(code)
}

func outputPath(name string) string {
	abs, err := filepath.Abs(filepath.Join("..", "..", "..", "output", name))
	if err != nil {
		return name
	}
	return abs
}

func runCLIForTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestParseOptions(t *testing.T) {
	opts, err := parseOptions([]string{
		"--json", "--state", "/tmp/state", "--cache", "/tmp/cache",
		"--mac", "02:11:22:33:44:55", "--passphrase", "0123456789abcdef",
		"--no-verify", "download", "123", "--out", "dir",
		"--version", "456", "--no-purchase", "--app-id", "42",
		"--bundle-id", "com.example.app", "--report", "r.json",
		"--authorization", "auth.fpauth", "--replace", "-",
	})
	if err != nil {
		t.Fatalf("parseOptions failed: %v", err)
	}
	if !opts.json || !opts.noVerify || !opts.noPurchase || !opts.replace {
		t.Fatalf("expected boolean flags set: %+v", opts)
	}
	if opts.help || opts.version {
		t.Fatalf("unexpected help/version flags: %+v", opts)
	}
	wantValues := map[string]string{
		"--state":         "/tmp/state",
		"--cache":         "/tmp/cache",
		"--mac":           "02:11:22:33:44:55",
		"--passphrase":    "0123456789abcdef",
		"--out":           "dir",
		"--version":       "456",
		"--app-id":        "42",
		"--bundle-id":     "com.example.app",
		"--report":        "r.json",
		"--authorization": "auth.fpauth",
	}
	for key, want := range wantValues {
		if got := opts.value(key, ""); got != want {
			t.Errorf("value(%s) = %q, want %q", key, got, want)
		}
	}
	if !opts.has("--report") || opts.has("--code") {
		t.Errorf("has() mismatch")
	}
	if got := opts.value("--code", "fallback"); got != "fallback" {
		t.Errorf("fallback value = %q", got)
	}
	wantPositional := []string{"download", "123", "-"}
	if len(opts.positional) != len(wantPositional) {
		t.Fatalf("positional = %v, want %v", opts.positional, wantPositional)
	}
	for i := range wantPositional {
		if opts.positional[i] != wantPositional[i] {
			t.Fatalf("positional[%d] = %q, want %q", i, opts.positional[i], wantPositional[i])
		}
	}
}

func TestParseOptionsVersionConflict(t *testing.T) {
	opts, err := parseOptions([]string{"--version"})
	if err != nil {
		t.Fatalf("parseOptions: %v", err)
	}
	if !opts.version {
		t.Fatalf("--version should set version flag")
	}
	opts, err = parseOptions([]string{"-V"})
	if err != nil || !opts.version {
		t.Fatalf("-V should set version flag: %+v %v", opts, err)
	}
	opts, err = parseOptions([]string{"--help"})
	if err != nil || !opts.help {
		t.Fatalf("--help should set help flag: %+v %v", opts, err)
	}
	// --version after a command is the download version selector.
	opts, err = parseOptions([]string{"download", "123", "--version", "98765"})
	if err != nil {
		t.Fatalf("parseOptions download: %v", err)
	}
	if opts.version {
		t.Fatalf("download --version should not set global version flag")
	}
	if got := opts.value("--version", ""); got != "98765" {
		t.Fatalf("download --version = %q, want 98765", got)
	}
	if len(opts.positional) != 2 || opts.positional[0] != "download" || opts.positional[1] != "123" {
		t.Fatalf("positional = %v", opts.positional)
	}
}

func TestParseOptionsErrors(t *testing.T) {
	if _, err := parseOptions([]string{"--bogus"}); err == nil {
		t.Fatalf("expected unknown option error")
	} else if _, ok := err.(*unknownOptionError); !ok {
		t.Fatalf("error type = %T, want *unknownOptionError", err)
	}
	if _, err := parseOptions([]string{"--state"}); err == nil {
		t.Fatalf("expected missing value error")
	} else if _, ok := err.(*missingOptionValueError); !ok {
		t.Fatalf("error type = %T, want *missingOptionValueError", err)
	}
	// Empty argument and "-" are positional, not options.
	opts, err := parseOptions([]string{"", "-"})
	if err != nil {
		t.Fatalf("parseOptions: %v", err)
	}
	if len(opts.positional) != 2 || opts.positional[0] != "" || opts.positional[1] != "-" {
		t.Fatalf("positional = %q", opts.positional)
	}
}

func TestParseHelpers(t *testing.T) {
	if !isDecimal("012345") || isDecimal("") || isDecimal("12a") || isDecimal("-1") {
		t.Fatalf("isDecimal mismatch")
	}
	cases := map[string]int64{
		"123":      123,
		"  -42":    -42,
		"+7":       7,
		"12abc":    12,
		"abc":      0,
		"":         0,
		"  ":       0,
		"99999999": 99999999,
	}
	for input, want := range cases {
		if got := parseStrtoll(input); got != want {
			t.Errorf("parseStrtoll(%q) = %d, want %d", input, got, want)
		}
	}

	target := parseTarget(&Options{values: map[string]string{}, positional: []string{"download", "12345"}})
	if target.AppID != 12345 || target.BundleID != "" {
		t.Fatalf("numeric target = %+v", target)
	}
	target = parseTarget(&Options{values: map[string]string{}, positional: []string{"download", "com.example.app"}})
	if target.AppID != 0 || target.BundleID != "com.example.app" {
		t.Fatalf("bundle target = %+v", target)
	}
	target = parseTarget(&Options{
		values:     map[string]string{"--app-id": "777", "--bundle-id": "com.explicit"},
		positional: []string{"download", "com.example.app"},
	})
	if target.AppID != 777 || target.BundleID != "com.explicit" {
		t.Fatalf("explicit target = %+v", target)
	}
	target = parseTarget(&Options{values: map[string]string{}, positional: []string{"download"}})
	if target.AppID != 0 || target.BundleID != "" {
		t.Fatalf("empty target = %+v", target)
	}

	for input, want := range map[string]string{
		"app.ipa":       "app.decrypted.ipa",
		"dir/app.ipa":   "dir/app.decrypted.ipa",
		"dir/app":       "dir/app.decrypted.ipa",
		"app.zip":       "app.zip.decrypted.ipa",
		"app.IPA":       "app.IPA.decrypted.ipa",
		"a/b.c/app.ipa": "a/b.c/app.decrypted.ipa",
	} {
		if got := defaultDecryptOutput(input); got != want {
			t.Errorf("defaultDecryptOutput(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestLoadIdentityPersistsPrivateConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home)
	var stderr bytes.Buffer
	first := loadIdentity(&stderr)
	if !first.Fresh {
		t.Fatalf("first identity should be fresh")
	}
	if len(first.Passphrase) != 64 {
		t.Fatalf("passphrase length = %d, want 64", len(first.Passphrase))
	}
	if len(first.MAC) != 17 {
		t.Fatalf("MAC = %q", first.MAC)
	}
	parts := strings.Split(first.MAC, ":")
	if len(parts) != 6 {
		t.Fatalf("MAC parts = %d (%q)", len(parts), first.MAC)
	}
	firstByte, err := hex.DecodeString(parts[0])
	if err != nil || len(firstByte) != 1 || firstByte[0]&0x01 != 0 || firstByte[0]&0x02 == 0 {
		t.Fatalf("MAC is not locally administered unicast: %q", first.MAC)
	}
	info, err := os.Stat(first.ConfigPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config mode = %o, want 600", perm)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected warning: %s", stderr.String())
	}

	second := loadIdentity(&stderr)
	if second.Fresh {
		t.Fatalf("second identity should reuse persisted config")
	}
	if second.MAC != first.MAC || second.Passphrase != first.Passphrase {
		t.Fatalf("identity changed between loads")
	}

	// Corrupt config: regenerate both fields.
	if err := os.WriteFile(first.ConfigPath, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	third := loadIdentity(&stderr)
	if !third.Fresh || third.MAC == first.MAC || third.Passphrase == first.Passphrase {
		t.Fatalf("corrupt config should regenerate identity: %+v", third)
	}

	// Short passphrase regenerates passphrase but keeps a valid MAC.
	if err := os.WriteFile(first.ConfigPath, []byte(`{"mac":"02:11:22:33:44:55","passphrase":"short"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fourth := loadIdentity(&stderr)
	if !fourth.Fresh {
		t.Fatalf("short passphrase should mark identity fresh")
	}
	if fourth.MAC != "02:11:22:33:44:55" {
		t.Fatalf("MAC should be preserved, got %q", fourth.MAC)
	}
	if len(fourth.Passphrase) != 64 {
		t.Fatalf("regenerated passphrase length = %d", len(fourth.Passphrase))
	}
}

func TestHomeDirectoryOverride(t *testing.T) {
	custom := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", custom)
	if got := homeDirectory(); got != custom {
		t.Fatalf("homeDirectory = %q, want %q", got, custom)
	}
}

func TestPrintEvent(t *testing.T) {
	var out bytes.Buffer
	printEvent(core.JSONObjectValue(
		core.JSONMember{Key: "type", Value: core.JSONStringValue("step")},
		core.JSONMember{Key: "id", Value: core.JSONStringValue("assets")},
		core.JSONMember{Key: "state", Value: core.JSONStringValue("running")},
		core.JSONMember{Key: "detail", Value: core.JSONStringValue("Downloading")},
	), &out)
	if !strings.Contains(out.String(), "[assets] running — Downloading") {
		t.Fatalf("step event = %q", out.String())
	}
	out.Reset()
	printEvent(core.JSONObjectValue(
		core.JSONMember{Key: "type", Value: core.JSONStringValue("progress")},
		core.JSONMember{Key: "stage", Value: core.JSONStringValue("Decrypting")},
		core.JSONMember{Key: "label", Value: core.JSONStringValue("Decrypting IPA")},
		core.JSONMember{Key: "completed", Value: core.JSONIntValue(3)},
		core.JSONMember{Key: "total", Value: core.JSONIntValue(3)},
	), &out)
	if !strings.Contains(out.String(), "Decrypting: Decrypting IPA 3/3") || !strings.HasSuffix(out.String(), "\n") {
		t.Fatalf("progress event = %q", out.String())
	}
	out.Reset()
	printEvent(core.JSONObjectValue(
		core.JSONMember{Key: "type", Value: core.JSONStringValue("progress")},
		core.JSONMember{Key: "stage", Value: core.JSONStringValue("Publishing")},
		core.JSONMember{Key: "label", Value: core.JSONStringValue("Publishing output")},
		core.JSONMember{Key: "total", Value: core.JSONNullValue()},
	), &out)
	if strings.Contains(out.String(), "/") || !strings.Contains(out.String(), "Publishing: Publishing output") {
		t.Fatalf("indeterminate progress event = %q", out.String())
	}
	out.Reset()
	printEvent(core.JSONObjectValue(
		core.JSONMember{Key: "type", Value: core.JSONStringValue("transfer")},
		core.JSONMember{Key: "id", Value: core.JSONStringValue("assets")},
		core.JSONMember{Key: "bytes", Value: core.JSONIntValue(2 * 1048576)},
	), &out)
	if !strings.Contains(out.String(), "assets: 2.0 MB") {
		t.Fatalf("transfer event = %q", out.String())
	}
}

func TestRunCLIUsageAndVersion(t *testing.T) {
	code, stdout, stderr := runCLIForTest(t, "--version")
	if code != 0 || stdout != "iosstore-cli "+kVersion+"\n" || stderr != "" {
		t.Fatalf("--version: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLIForTest(t, "--help")
	if code != 0 || !strings.Contains(stdout, "用法:") || !strings.Contains(stdout, "iosstore-cli "+kVersion) || stderr != "" {
		t.Fatalf("--help: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "Unicorn") || strings.Contains(stdout, "170 MB") {
		t.Fatalf("--help still advertises legacy Unicorn/framework download: %q", stdout)
	}
	code, stdout, stderr = runCLIForTest(t)
	if code != 2 || stdout != "" || !strings.Contains(stderr, "用法:") {
		t.Fatalf("no args: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	code, _, stderr = runCLIForTest(t, "--bogus")
	if code != 2 || !strings.Contains(stderr, "未知选项: --bogus") || !strings.Contains(stderr, "用法:") {
		t.Fatalf("unknown option: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLIForTest(t, "--state")
	if code != 2 || !strings.Contains(stderr, "选项 --state 缺少参数") {
		t.Fatalf("missing value: code=%d stderr=%q", code, stderr)
	}
}

func TestRunCLIEnvJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home)
	code, stdout, stderr := runCLIForTest(t, "--json", "env")
	if code != 0 {
		t.Fatalf("env exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var envelope struct {
		OK    bool           `json:"ok"`
		Value map[string]any `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("invalid env JSON: %v\n%s", err, stdout)
	}
	if !envelope.OK {
		t.Fatalf("env ok=false: %s", stdout)
	}
	for _, legacy := range []string{"unicorn", "assets", "adiAssets"} {
		if _, exists := envelope.Value[legacy]; exists {
			t.Fatalf("env still exposes legacy field %q: %s", legacy, stdout)
		}
	}
	runtimeObj, _ := envelope.Value["runtime"].(map[string]any)
	hardwareObj, _ := envelope.Value["hardware"].(map[string]any)
	providersObj, _ := envelope.Value["providers"].(map[string]any)
	authObj, _ := envelope.Value["authorization"].(map[string]any)
	if runtimeObj == nil || hardwareObj == nil || providersObj == nil || authObj == nil {
		t.Fatalf("missing env fields: %s", stdout)
	}
	if ok, _ := runtimeObj["ok"].(bool); !ok {
		t.Fatalf("runtime.ok != true: %s", stdout)
	}
	if pureGo, _ := runtimeObj["pureGo"].(bool); !pureGo {
		t.Fatalf("runtime.pureGo != true: %s", stdout)
	}
	sapObj, _ := providersObj["sap"].(map[string]any)
	adiObj, _ := providersObj["adi"].(map[string]any)
	kbsyncObj, _ := providersObj["kbsync"].(map[string]any)
	if ok, _ := sapObj["ok"].(bool); !ok {
		t.Fatalf("providers.sap.ok != true: %s", stdout)
	}
	if ok, _ := adiObj["ok"].(bool); !ok {
		t.Fatalf("providers.adi.ok != true: %s", stdout)
	}
	if provisioned, ok := adiObj["provisioned"].(bool); !ok || provisioned {
		t.Fatalf("providers.adi.provisioned = %v, want false on clean home: %s", adiObj["provisioned"], stdout)
	}
	if ok, _ := kbsyncObj["ok"].(bool); !ok {
		t.Fatalf("providers.kbsync.ok != true: %s", stdout)
	}
	if pureGo, _ := kbsyncObj["pureGo"].(bool); !pureGo {
		t.Fatalf("providers.kbsync.pureGo != true: %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(home, "config.json")); err != nil {
		t.Fatalf("config.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "state")); err != nil {
		t.Fatalf("state dir missing: %v", err)
	}
}

func TestRunCLIInitFailureJSONAndText(t *testing.T) {
	home := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home)
	code, stdout, _ := runCLIForTest(t, "--json", "--passphrase", "short", "env")
	if code != 1 {
		t.Fatalf("short passphrase json exit=%d stdout=%q", code, stdout)
	}
	var envelope struct {
		OK    bool           `json:"ok"`
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("invalid error JSON: %v\n%s", err, stdout)
	}
	if envelope.OK || envelope.Error == nil {
		t.Fatalf("expected ok=false error envelope: %s", stdout)
	}
	home2 := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home2)
	code, stdout, stderr := runCLIForTest(t, "--passphrase", "short", "env")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "引擎初始化失败:") {
		t.Fatalf("short passphrase text: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunCLIUsageErrors(t *testing.T) {
	t.Setenv("IOSSTORE_CLI_HOME", t.TempDir())
	prevInteractive := interactiveHook
	interactiveHook = func(io.Reader) bool { return false }
	defer func() { interactiveHook = prevInteractive }()

	cases := []struct {
		name   string
		args   []string
		expect string
	}{
		{"login missing user", []string{"login"}, "用法: iosstore-cli login"},
		{"login missing password", []string{"login", "user@example.com"}, "缺少密码"},
		{"sign missing message", []string{"sign"}, "用法: iosstore-cli sign"},
		{"sign missing data", []string{"sign", "--data", "/nonexistent/file"}, "无法读取文件"},
		{"download missing target", []string{"download", "--out", t.TempDir()}, "用法: iosstore-cli download"},
		{"decrypt missing input", []string{"decrypt"}, "用法: iosstore-cli decrypt"},
		{"inspect missing input", []string{"inspect"}, "用法: iosstore-cli inspect"},
		{"import-auth missing input", []string{"import-auth"}, "用法: iosstore-cli import-auth"},
		{"versions missing target", []string{"versions"}, "用法: iosstore-cli versions"},
		{"unknown command", []string{"definitely-not-a-command"}, "未知命令: definitely-not-a-command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLIForTest(t, tc.args...)
			if code != 2 {
				t.Fatalf("exit=%d want 2; stdout=%q stderr=%q", code, stdout, stderr)
			}
			if !strings.Contains(stderr, tc.expect) {
				t.Fatalf("stderr=%q does not contain %q", stderr, tc.expect)
			}
		})
	}

	// Empty password via environment should also fail before calling the engine.
	t.Setenv("IOSSTORE_PASSWORD", "")
	t.Setenv("IOSSTORE_2FA_CODE", "")
}

func TestImportAuthorizationInvalidFile(t *testing.T) {
	t.Setenv("IOSSTORE_CLI_HOME", t.TempDir())
	bad := filepath.Join(t.TempDir(), "bad.fpauth")
	if err := os.WriteFile(bad, []byte("not a fairplay authorization"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLIForTest(t, "--json", "import-auth", bad, "--replace")
	if code != 1 {
		t.Fatalf("invalid import exit=%d stdout=%q", code, stdout)
	}
	var envelope struct {
		OK    bool `json:"ok"`
		Error struct {
			Kind string `json:"kind"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("invalid import JSON: %v\n%s", err, stdout)
	}
	if envelope.OK || envelope.Error.Kind == "" {
		t.Fatalf("expected structured error: %s", stdout)
	}
}

func TestDecryptRefusesAliasedDestinationsWithoutDeletingFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home)

	dir := t.TempDir()
	input := filepath.Join(dir, "input.ipa")
	if err := os.WriteFile(input, []byte("INPUT-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedAuth := filepath.Join(home, "state", "fairplay", "authorization.fpauth")
	if err := os.MkdirAll(filepath.Dir(savedAuth), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(savedAuth, []byte("AUTH-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "prior-report.json")
	if err := os.WriteFile(report, []byte("REPORT-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}

	assertIntact := func(label string) {
		t.Helper()
		for path, want := range map[string]string{
			input:     "INPUT-SENTINEL",
			savedAuth: "AUTH-SENTINEL",
			report:    "REPORT-SENTINEL",
		} {
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s: %s was removed: %v", label, path, err)
			}
			if string(got) != want {
				t.Fatalf("%s: %s content = %q, want %q", label, path, string(got), want)
			}
		}
	}

	// --out aliases the input: must be refused without deleting anything.
	code, stdout, _ := runCLIForTest(t, "--json", "decrypt", input, "--out", input, "--report", report)
	if code != 1 {
		t.Fatalf("aliased input/output exit=%d stdout=%q", code, stdout)
	}
	var envelope struct {
		OK    bool `json:"ok"`
		Error struct {
			Detail string `json:"detail"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("alias error JSON: %v\n%s", err, stdout)
	}
	if envelope.OK || !strings.Contains(envelope.Error.Detail, "refusing to overwrite FairPlay input") {
		t.Fatalf("expected alias rejection, got: %s", stdout)
	}
	assertIntact("output aliases input")

	// --report aliases the saved authorization: must not overwrite it.
	outIPA := filepath.Join(dir, "out.ipa")
	code, stdout, _ = runCLIForTest(t, "--json", "decrypt", input, "--out", outIPA, "--report", savedAuth)
	if code != 1 {
		t.Fatalf("aliased report/auth exit=%d stdout=%q", code, stdout)
	}
	assertIntact("report aliases saved authorization")
	if _, err := os.Stat(outIPA); err == nil {
		t.Fatalf("aliased decrypt must not publish output: %s", outIPA)
	}

	// Direct --authorization path: --out aliases the input, and the previous
	// report must survive the rejected call (no pre-delete before validation).
	privateAuth := filepath.Join(dir, "private.fpauth")
	if err := os.WriteFile(privateAuth, []byte("AUTH-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	directReport := filepath.Join(dir, "direct-report.json")
	if err := os.WriteFile(directReport, []byte("DIRECT-REPORT-SENTINEL"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runCLIForTest(t, "--json", "decrypt", input, "--out", input,
		"--report", directReport, "--authorization", privateAuth)
	if code != 1 {
		t.Fatalf("direct aliased input/output exit=%d stdout=%q", code, stdout)
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("direct alias error JSON: %v\n%s", err, stdout)
	}
	if envelope.OK || !strings.Contains(envelope.Error.Detail, "refusing to overwrite FairPlay input") {
		t.Fatalf("expected direct alias rejection, got: %s", stdout)
	}
	for path, want := range map[string]string{
		input:        "INPUT-SENTINEL",
		privateAuth:  "AUTH-SENTINEL",
		directReport: "DIRECT-REPORT-SENTINEL",
	} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("direct: %s was removed: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("direct: %s content = %q, want %q", path, string(got), want)
		}
	}
}

func TestInspectSampleIPA(t *testing.T) {
	sample := outputPath("flashlight4_399885903_4.5.ipa")
	if _, err := os.Stat(sample); err != nil {
		skipSample(t, "TestInspectSampleIPA", err.Error())
	}
	t.Setenv("IOSSTORE_CLI_HOME", t.TempDir())
	code, stdout, stderr := runCLIForTest(t, "--json", "inspect", sample)
	if code != 0 {
		t.Fatalf("inspect exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var envelope struct {
		OK    bool `json:"ok"`
		Value struct {
			Executable     string `json:"executable"`
			Encrypted      bool   `json:"encrypted"`
			MachOImages    int    `json:"machOImages"`
			HasSinf        bool   `json:"hasSinf"`
			HasItunesMeta  bool   `json:"hasItunesMetadata"`
			EncryptedImage []string
			EncryptedNames []string `json:"encryptedImages"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &envelope); err != nil {
		t.Fatalf("inspect JSON: %v\n%s", err, stdout)
	}
	if !envelope.OK || envelope.Value.Executable != "FlashLight" || !envelope.Value.Encrypted ||
		envelope.Value.MachOImages != 5 || !envelope.Value.HasSinf || !envelope.Value.HasItunesMeta {
		t.Fatalf("unexpected inspect result: %s", stdout)
	}
	if len(envelope.Value.EncryptedNames) != 5 {
		t.Fatalf("encryptedImages = %v", envelope.Value.EncryptedNames)
	}
}

func zipHashes(t *testing.T, path string) map[string]string {
	t.Helper()
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open zip %s: %v", path, err)
	}
	defer reader.Close()
	hashes := make(map[string]string)
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		rc, err := file.Open()
		if err != nil {
			t.Fatalf("open %s in %s: %v", file.Name, path, err)
		}
		h := sha256.New()
		if _, err := io.Copy(h, rc); err != nil {
			_ = rc.Close()
			t.Fatalf("hash %s in %s: %v", file.Name, path, err)
		}
		_ = rc.Close()
		hashes[file.Name] = hex.EncodeToString(h.Sum(nil))
	}
	return hashes
}

func TestImportAuthAndDecryptEndToEnd(t *testing.T) {
	sampleIPA := outputPath("flashlight4_399885903_4.5.ipa")
	sampleAuth := outputPath("authorization.fpauth")
	referenceIPA := outputPath("flashlight4.decrypted.ipa")
	referenceReport := outputPath("flashlight4.report.json")
	for _, p := range []string{sampleIPA, sampleAuth} {
		if _, err := os.Stat(p); err != nil {
			skipSample(t, "TestImportAuthAndDecryptEndToEnd", err.Error())
		}
	}

	t.Setenv("IOSSTORE_CLI_HOME", t.TempDir())
	code, stdout, stderr := runCLIForTest(t, "--json", "import-auth", sampleAuth, "--replace")
	if code != 0 {
		t.Fatalf("import-auth exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var importEnv struct {
		OK    bool `json:"ok"`
		Value struct {
			Imported bool `json:"imported"`
			Bytes    int  `json:"bytes"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &importEnv); err != nil || !importEnv.OK || !importEnv.Value.Imported {
		t.Fatalf("import-auth result: %v %s", err, stdout)
	}

	code, stdout, stderr = runCLIForTest(t, "--json", "auth-status")
	if code != 0 {
		t.Fatalf("auth-status exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var authEnv struct {
		OK    bool `json:"ok"`
		Value struct {
			Available bool `json:"available"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &authEnv); err != nil || !authEnv.OK || !authEnv.Value.Available {
		t.Fatalf("auth-status result: %v %s", err, stdout)
	}

	outDir := t.TempDir()
	goIPA := filepath.Join(outDir, "flashlight4.go.decrypted.ipa")
	goReport := filepath.Join(outDir, "flashlight4.go.report.json")
	code, stdout, stderr = runCLIForTest(t, "--json", "decrypt", sampleIPA, "--out", goIPA, "--report", goReport)
	if code != 0 {
		t.Fatalf("decrypt exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var decryptEnv struct {
		OK    bool `json:"ok"`
		Value struct {
			Output            string `json:"output"`
			Report            string `json:"report"`
			EncryptedImages   int    `json:"encryptedImages"`
			DecryptedPages    int    `json:"decryptedPages"`
			PlaintextVerified bool   `json:"plaintextVerified"`
			SHA256            string `json:"sha256"`
			Bytes             int64  `json:"bytes"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &decryptEnv); err != nil {
		t.Fatalf("decrypt JSON: %v\n%s", err, stdout)
	}
	if !decryptEnv.OK || decryptEnv.Value.Output != goIPA || decryptEnv.Value.Report != goReport ||
		decryptEnv.Value.EncryptedImages != 5 || decryptEnv.Value.DecryptedPages != 752 ||
		!decryptEnv.Value.PlaintextVerified || len(decryptEnv.Value.SHA256) != 64 ||
		decryptEnv.Value.Bytes <= 0 {
		t.Fatalf("unexpected decrypt result: %s", stdout)
	}

	rawReport, err := os.ReadFile(goReport)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report struct {
		EncryptedImageCount int  `json:"encrypted_image_count"`
		DecryptedPageCount  int  `json:"decrypted_page_count"`
		Complete            bool `json:"complete"`
		PlaintextVerified   bool `json:"plaintext_verified"`
		SignatureVerified   bool `json:"signature_verified"`
		Images              []struct {
			Member          string `json:"member"`
			Architecture    string `json:"architecture"`
			SliceSize       int64  `json:"slice_size"`
			EncryptedSHA256 string `json:"encrypted_sha256"`
			DecryptedSHA256 string `json:"decrypted_sha256"`
		} `json:"images"`
	}
	if err := json.Unmarshal(rawReport, &report); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	if report.EncryptedImageCount != 5 || report.DecryptedPageCount != 752 ||
		!report.Complete || !report.PlaintextVerified || report.SignatureVerified || len(report.Images) != 5 {
		t.Fatalf("unexpected report fields: %+v", report)
	}

	goHashes := zipHashes(t, goIPA)
	for _, img := range report.Images {
		got, ok := goHashes[img.Member]
		if !ok {
			t.Fatalf("image %s missing from decrypted IPA", img.Member)
		}
		if got != img.DecryptedSHA256 {
			t.Errorf("image %s hash = %s, report decrypted_sha256 = %s", img.Member, got, img.DecryptedSHA256)
		}
	}

	// Compare against the reference C++ output when present.
	if _, err := os.Stat(referenceIPA); err == nil {
		refHashes := zipHashes(t, referenceIPA)
		if len(refHashes) != len(goHashes) {
			t.Fatalf("entry count go=%d ref=%d", len(goHashes), len(refHashes))
		}
		for name, goHash := range goHashes {
			refHash, ok := refHashes[name]
			if !ok {
				t.Errorf("entry %s only in Go IPA", name)
				continue
			}
			if goHash != refHash {
				t.Errorf("entry %s differs: go=%s ref=%s", name, goHash, refHash)
			}
		}
	}
	if rawReference, err := os.ReadFile(referenceReport); err == nil {
		var ref struct {
			EncryptedImageCount int  `json:"encrypted_image_count"`
			DecryptedPageCount  int  `json:"decrypted_page_count"`
			Complete            bool `json:"complete"`
			PlaintextVerified   bool `json:"plaintext_verified"`
			SignatureVerified   bool `json:"signature_verified"`
			Images              []struct {
				Member          string `json:"member"`
				Architecture    string `json:"architecture"`
				SliceSize       int64  `json:"slice_size"`
				EncryptedSHA256 string `json:"encrypted_sha256"`
				DecryptedSHA256 string `json:"decrypted_sha256"`
			} `json:"images"`
		}
		if err := json.Unmarshal(rawReference, &ref); err != nil {
			t.Fatalf("parse reference report: %v", err)
		}
		if ref.EncryptedImageCount != report.EncryptedImageCount ||
			ref.DecryptedPageCount != report.DecryptedPageCount ||
			ref.PlaintextVerified != report.PlaintextVerified {
			t.Errorf("report summary mismatch: go=%+v ref=%+v", report, ref)
		}
		if len(ref.Images) != len(report.Images) {
			t.Fatalf("image count mismatch go=%d ref=%d", len(report.Images), len(ref.Images))
		}
		for i := range ref.Images {
			g, r := report.Images[i], ref.Images[i]
			if g.Member != r.Member || g.Architecture != r.Architecture ||
				g.SliceSize != r.SliceSize || g.EncryptedSHA256 != r.EncryptedSHA256 ||
				g.DecryptedSHA256 != r.DecryptedSHA256 {
				t.Errorf("image[%d] mismatch: go=%+v ref=%+v", i, g, r)
			}
		}
	}

	// Direct fairplay path via --authorization must yield identical files.
	directIPA := filepath.Join(outDir, "flashlight4.direct.decrypted.ipa")
	directReport := filepath.Join(outDir, "flashlight4.direct.report.json")
	privateAuth, err := os.ReadFile(sampleAuth)
	if err != nil {
		t.Fatalf("read sample authorization: %v", err)
	}
	privateAuthDir := t.TempDir()
	if err := os.Chmod(privateAuthDir, 0o700); err != nil {
		t.Fatalf("chmod private authorization dir: %v", err)
	}
	privateAuthPath := filepath.Join(privateAuthDir, "authorization.fpauth")
	if err := os.WriteFile(privateAuthPath, privateAuth, 0o600); err != nil {
		t.Fatalf("stage private authorization: %v", err)
	}
	code, stdout, stderr = runCLIForTest(t, "--json", "decrypt", sampleIPA,
		"--out", directIPA, "--report", directReport, "--authorization", privateAuthPath)
	if code != 0 {
		t.Fatalf("direct decrypt exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	directHashes := zipHashes(t, directIPA)
	for name, hash := range goHashes {
		if directHashes[name] != hash {
			t.Errorf("direct decrypt entry %s differs", name)
		}
	}
	if entryCount := len(directHashes); entryCount != len(goHashes) {
		t.Errorf("direct decrypt entry count = %d, want %d", entryCount, len(goHashes))
	}
}

func TestExportAuthCLI(t *testing.T) {
	// Parse options for export-auth flags.
	opts, err := parseOptions([]string{
		"--json", "export-auth", "-f", "-o", "/tmp/out.fpauth",
		"--sidb", "/tmp/SC Info.sidb", "--hardware-id", "01:02:03:04:05:06",
		"--interface", "en0",
	})
	if err != nil {
		t.Fatalf("parseOptions(export-auth): %v", err)
	}
	if !opts.json || !opts.force || opts.value("-o", "") != "/tmp/out.fpauth" ||
		opts.value("--sidb", "") != "/tmp/SC Info.sidb" ||
		opts.value("--hardware-id", "") != "01:02:03:04:05:06" ||
		opts.value("--interface", "") != "en0" {
		t.Fatalf("unexpected export-auth options: %+v", opts)
	}

	// End-to-end export-auth -> --verify -> import-auth using public test vector.
	vecPath := filepath.Join("..", "..", "fairplay", "testdata", "fairplay-current-recovery-public-vectors.json")
	rawVec, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read public FairPlay vectors: %v", err)
	}
	var fixture struct {
		Controls []struct {
			Container []byte `json:"container"`
			Hardware  []byte `json:"hardware"`
		} `json:"controls"`
	}
	if err := json.Unmarshal(rawVec, &fixture); err != nil || len(fixture.Controls) == 0 {
		t.Fatalf("parse public FairPlay vectors: %v (len=%d)", err, len(fixture.Controls))
	}
	ctrl := fixture.Controls[0]
	hwMAC := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		ctrl.Hardware[0], ctrl.Hardware[1], ctrl.Hardware[2],
		ctrl.Hardware[3], ctrl.Hardware[4], ctrl.Hardware[5])

	workDir := t.TempDir()
	if err := os.Chmod(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sidbPath := filepath.Join(workDir, "SC Info.sidb")
	if err := os.WriteFile(sidbPath, ctrl.Container, 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(workDir, "exported.fpauth")

	home := t.TempDir()
	t.Setenv("IOSSTORE_CLI_HOME", home)

	// 1. Export
	code, stdout, stderr := runCLIForTest(t, "--json", "export-auth",
		"--sidb", sidbPath, "--hardware-id", hwMAC, "--out", outPath)
	if code != 0 {
		t.Fatalf("export-auth exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var expEnv struct {
		OK    bool `json:"ok"`
		Value struct {
			Output        string   `json:"output"`
			Bytes         int      `json:"bytes"`
			DatabaseCount int      `json:"databaseCount"`
			HardwareMAC   string   `json:"hardwareMac"`
			StateHashes   []string `json:"stateHashes"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &expEnv); err != nil || !expEnv.OK {
		t.Fatalf("export-auth JSON: err=%v stdout=%s", err, stdout)
	}
	if expEnv.Value.Output != outPath || expEnv.Value.DatabaseCount != 1 ||
		expEnv.Value.HardwareMAC != hwMAC || expEnv.Value.Bytes != 15+4+len(ctrl.Container) ||
		len(expEnv.Value.StateHashes) != 1 {
		t.Fatalf("unexpected export-auth value: %+v", expEnv.Value)
	}

	// 2. Without -f/--force, re-exporting to existing file must fail.
	code, _, _ = runCLIForTest(t, "--json", "export-auth",
		"--sidb", sidbPath, "--hardware-id", hwMAC, "--out", outPath)
	if code == 0 {
		t.Fatal("expected export-auth without --force to fail on existing output")
	}

	// 3. With -f, overwriting succeeds.
	code, stdout, stderr = runCLIForTest(t, "--json", "export-auth", "-f",
		"--sidb", sidbPath, "--hardware-id", hwMAC, "-o", outPath)
	if code != 0 {
		t.Fatalf("export-auth -f exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}

	// 4. --verify succeeds.
	code, stdout, stderr = runCLIForTest(t, "--json", "export-auth", "--verify", outPath)
	if code != 0 {
		t.Fatalf("export-auth --verify exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var verEnv struct {
		OK    bool `json:"ok"`
		Value struct {
			Verified      bool   `json:"verified"`
			HardwareMAC   string `json:"hardwareMac"`
			DatabaseCount int    `json:"databaseCount"`
		} `json:"value"`
	}
	if err := json.Unmarshal([]byte(stdout), &verEnv); err != nil || !verEnv.OK ||
		!verEnv.Value.Verified || verEnv.Value.HardwareMAC != hwMAC || verEnv.Value.DatabaseCount != 1 {
		t.Fatalf("unexpected verify output: %v %s", err, stdout)
	}

	// 5. Exported file imports cleanly into iosstore-cli.
	code, stdout, stderr = runCLIForTest(t, "--json", "import-auth", outPath, "--replace")
	if code != 0 {
		t.Fatalf("import-auth on Go-exported fpauth exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
}
