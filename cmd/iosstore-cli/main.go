// iosstore-cli — standalone command line front-end for the App Store download /
// FairPlay decryption engine (pure Go, zero CGO).
//
// The heavy lifting lives in iosstore/engine (SAP / ADI signing and the Store
// protocol) and iosstore/fairplay (offline FairPlay decryption). This package
// only parses arguments, stores local configuration (device GUID + credential
// passphrase), prompts for the Apple ID password / 2FA code, and forwards JSON
// calls to engine.Call().
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"iosstore/core"
	"iosstore/engine"
	"iosstore/fairplay"
)

var kVersion = "1.3.0"

const kOperation = int64(1)

const usageTemplate = "iosstore-cli %s — App Store 下载 + FairPlay 离线解密（独立命令行版）\n" +
	"\n" +
	"用法:\n" +
	"  iosstore-cli [全局选项] <命令> [参数]\n" +
	"\n" +
	"命令:\n" +
	"  env                         查看运行环境（Go 运行时 / 设备标识 / 纯 Go SAP·ADI 状态 / FairPlay 授权状态）\n" +
	"  prepare [--no-verify]       检查 Go 运行时、设备标识与纯 Go SAP/ADI 就绪状态；默认再本地检查 SAP/ADI 会话\n" +
	"                              （--no-verify 跳过 SAP/ADI 检查；本地检查不等同于 Apple 服务器验证）\n" +
	"  login <apple-id> [--password P] [--code C] [--sms] [--phone-id ID] [--sms-mode sms|voice] [--list-phones]\n" +
	"                              登录 Apple ID；密码也可放在 IOSSTORE_PASSWORD 或交互输入，\n" +
	"                              遇到两步验证时用 --code、--sms 主动发短信验证码或交互输入（交互提示输入 sms 可触发短信）\n" +
	"  sign <message> | --data FILE\n" +
	"                              用 Apple SAP 签名会话对给定字节签名（返回 base64/hex），\n" +
	"                              便于分析 X-Apple-ActionSignature 的结构\n" +
	"  account                     查看已登录账号\n" +
	"  logout                      退出登录（清除保存的账号与 Cookie）\n" +
	"  download <app-id|bundle-id> [--out DIR] [--version VERSION_ID] [--no-purchase]\n" +
	"                              下载 App Store IPA；默认自动获取免费应用许可\n" +
	"  decrypt <输入.ipa> [--out 输出.ipa] [--report report.json]\n" +
	"                              用已导入的 .fpauth 离线解密 FairPlay 加密的 IPA\n" +
	"  inspect <ipa>               检查 IPA 的加密状态与基本信息\n" +
	"  auth-status                 查看 FairPlay 授权状态\n" +
	"  import-auth <authorization.fpauth> [--replace]\n" +
	"                              导入从 Apple 芯片 Mac 导出的 FairPlay 授权\n" +
	"  export-auth [-o|--out PATH] [-f|--force] [--sidb PATH] [--hardware-id MAC] [--interface en0] [--verify PATH]\n" +
	"                              纯 Go 导出本机 Apple 芯片 Mac 的 FairPlay 授权 (.fpauth) 或校验已有授权文件\n" +
	"  remove-auth                 删除已导入的 FairPlay 授权\n" +
	"  purchases [--page N] [--limit N]\n" +
	"                              列出账号已购/已获取条目\n" +
	"  versions <app-id|bundle-id> 列出可用版本（externalVersionId）\n" +
	"\n" +
	"全局选项:\n" +
	"  --state DIR                 引擎状态目录（默认 ~/.iosstore-cli/state）\n" +
	"  --cache DIR                 本地缓存目录（默认 ~/.iosstore-cli/cache）\n" +
	"  --mac MAC                   覆盖设备 GUID（默认首次运行随机生成并保存）\n" +
	"  --passphrase P              覆盖凭据加密口令（默认首次运行随机生成并保存）\n" +
	"  --json                      错误也以 JSON 形式输出到 stdout\n" +
	"  -h, --help                  显示本帮助\n" +
	"  -V, --version               显示版本\n"

func usage(w io.Writer) {
	fmt.Fprintf(w, usageTemplate, kVersion)
}

// Options holds parsed flags, value options, and positional arguments.
type Options struct {
	values     map[string]string
	positional []string
	json       bool
	help       bool
	version    bool
	noVerify   bool
	noPurchase bool
	replace    bool
	force      bool
	sms        bool
	listPhones bool
}

func (o *Options) value(key, fallback string) string {
	if v, ok := o.values[key]; ok {
		return v
	}
	return fallback
}

func (o *Options) has(key string) bool {
	_, ok := o.values[key]
	return ok
}

type unknownOptionError struct{ Option string }

func (e *unknownOptionError) Error() string { return "未知选项: " + e.Option }

type missingOptionValueError struct{ Option string }

func (e *missingOptionValueError) Error() string { return "选项 " + e.Option + " 缺少参数" }

var valueOptions = []string{
	"--state", "--cache", "--mac", "--passphrase",
	"--password", "--code", "--phone-id", "--sms-mode",
	"--out", "-o", "--output", "--version",
	"--report", "--page", "--limit", "--app-id",
	"--bundle-id", "--data", "--authorization",
	"--sidb", "--hardware-id", "--interface", "--verify",
}

var boolOptions = []string{
	"--json", "--no-verify", "--no-purchase",
	"--replace", "-f", "--force", "--sms", "--list-phones",
	"-h", "--help", "-V", "--version",
}

func isIn(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func parseOptions(args []string) (*Options, error) {
	options := &Options{values: make(map[string]string)}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--version" {
			// Keep the global --version flag while allowing
			// `download ... --version <externalVersionId>` to work.
			if len(options.positional) > 0 && i+1 < len(args) &&
				!(len(args[i+1]) > 0 && args[i+1][0] == '-') {
				i++
				options.values["--version"] = args[i]
			} else {
				options.version = true
			}
			continue
		}
		if isIn(boolOptions, arg) {
			switch arg {
			case "--json":
				options.json = true
			case "--no-verify":
				options.noVerify = true
			case "--no-purchase":
				options.noPurchase = true
			case "--replace":
				options.replace = true
			case "-f", "--force":
				options.force = true
			case "--sms":
				options.sms = true
			case "--list-phones":
				options.listPhones = true
			case "-h", "--help":
				options.help = true
			case "-V", "--version":
				options.version = true
			}
		} else if isIn(valueOptions, arg) {
			if i+1 >= len(args) {
				return nil, &missingOptionValueError{Option: arg}
			}
			i++
			options.values[arg] = args[i]
		} else if len(arg) > 0 && arg[0] == '-' && arg != "-" {
			return nil, &unknownOptionError{Option: arg}
		} else {
			options.positional = append(options.positional, arg)
		}
	}
	return options, nil
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		// crypto/rand should never fail on supported platforms; fall back to
		// an all-zero buffer rather than failing CLI startup.
		for i := range buf {
			buf[i] = 0
		}
	}
	return hex.EncodeToString(buf)
}

// defaultMAC returns a locally administered, unicast random MAC address
// (01:00 bits set), like a virtual NIC.
func defaultMAC() string {
	var b [6]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		b = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	}
	b[0] = (b[0] & 0xfe) | 0x02
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5])
}

func homeDirectory() string {
	if custom := os.Getenv("IOSSTORE_CLI_HOME"); custom != "" {
		return custom
	}
	if home := os.Getenv("HOME"); home != "" {
		return filepath.Join(home, ".iosstore-cli")
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	return filepath.Join(cwd, ".iosstore-cli")
}

func readFile(path string) ([]byte, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return data, true
}

func writePrivateFile(path string, data []byte) bool {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	_ = os.Chmod(dir, 0o700)
	temp := path + ".tmp"
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return false
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(temp)
		return false
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(temp)
		return false
	}
	if err := os.Chmod(temp, 0o600); err != nil {
		_ = os.Remove(temp)
		return false
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return false
	}
	return true
}

// LocalIdentity holds the device GUID (MAC) and credential passphrase kept in
// <home>/config.json (0600).
type LocalIdentity struct {
	MAC        string
	Passphrase string
	ConfigPath string
	Fresh      bool
}

func loadIdentity(stderr io.Writer) LocalIdentity {
	identity := LocalIdentity{ConfigPath: filepath.Join(homeDirectory(), "config.json")}
	if raw, ok := readFile(identity.ConfigPath); ok {
		if parsed, err := core.ParseJSON(string(raw)); err == nil {
			identity.MAC = parsed.GetValue("mac").Str("")
			identity.Passphrase = parsed.GetValue("passphrase").Str("")
		}
	}
	if identity.MAC == "" {
		identity.MAC = defaultMAC()
		identity.Fresh = true
	}
	if len(identity.Passphrase) < 16 {
		identity.Passphrase = randomHex(32)
		identity.Fresh = true
	}
	if identity.Fresh {
		saved := core.JSONObjectValue(
			core.JSONMember{Key: "mac", Value: core.JSONStringValue(identity.MAC)},
			core.JSONMember{Key: "passphrase", Value: core.JSONStringValue(identity.Passphrase)},
		)
		if !writePrivateFile(identity.ConfigPath, []byte(saved.DumpPretty(2)+"\n")) {
			fmt.Fprintf(stderr, "warning: could not persist %s\n", identity.ConfigPath)
		}
	}
	return identity
}

// promptLine reads one line from the controlling terminal. With secret=true
// echo is off.
func promptLine(prompt string, secret bool, stdin io.Reader, stderr io.Writer) string {
	in := stdin
	out := stderr
	var tty *os.File
	if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		tty = f
		in = f
		out = f
	}
	fmt.Fprint(out, prompt)
	var restore func()
	if secret {
		if file, ok := in.(*os.File); ok {
			restore = disableEcho(int(file.Fd()))
		}
	}
	reader := bufio.NewReader(in)
	var line []byte
	for {
		c, err := reader.ReadByte()
		if err != nil {
			break
		}
		if c == '\n' || c == '\r' {
			break
		}
		line = append(line, c)
	}
	if restore != nil {
		restore()
	}
	fmt.Fprint(out, "\n")
	if tty != nil {
		_ = tty.Close()
	}
	text := string(line)
	for len(text) > 0 && (text[len(text)-1] == ' ' || text[len(text)-1] == '\t') {
		text = text[:len(text)-1]
	}
	return text
}

func interactive(stdin io.Reader) bool {
	if file, ok := stdin.(*os.File); ok {
		if info, err := file.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return true
		}
	}
	if tty, err := os.OpenFile("/dev/tty", os.O_RDONLY, 0); err == nil {
		_ = tty.Close()
		return true
	}
	return false
}

var (
	promptHook      = promptLine
	interactiveHook = interactive
)

func printEvent(event core.JSON, stderr io.Writer) {
	eventType := event.GetValue("type").Str("")
	switch eventType {
	case "step":
		fmt.Fprintf(stderr, "  [%s] %s — %s\n",
			event.GetValue("id").Str(""),
			event.GetValue("state").Str(""),
			event.GetValue("detail").Str(""))
	case "progress":
		total := event.GetValue("total")
		stage := event.GetValue("stage").Str("")
		label := event.GetValue("label").Str("")
		if total.IsNumber() {
			completed := event.GetValue("completed").I64(0)
			totalVal := total.I64(0)
			fmt.Fprintf(stderr, "\r  %s: %s %d/%d\033[K", stage, label, completed, totalVal)
			if completed >= totalVal {
				fmt.Fprint(stderr, "\n")
			}
		} else {
			fmt.Fprintf(stderr, "\r  %s: %s\033[K", stage, label)
		}
	case "transfer":
		bytes := event.GetValue("bytes").I64(0)
		fmt.Fprintf(stderr, "\r  %s: %.1f MB\033[K", event.GetValue("id").Str(""), float64(bytes)/1048576.0)
	}
}

// EngineResult holds a parsed engine response envelope.
type EngineResult struct {
	Ok         bool
	Value      core.JSON
	ErrorValue core.JSON
}

func parseEnvelope(raw string) EngineResult {
	envelope, err := core.ParseJSON(raw)
	if err != nil {
		return EngineResult{
			Ok: false,
			ErrorValue: core.JSONObjectValue(
				core.JSONMember{Key: "kind", Value: core.JSONStringValue("Unavailable")},
				core.JSONMember{Key: "title", Value: core.JSONStringValue("Engine returned invalid JSON")},
				core.JSONMember{Key: "message", Value: core.JSONStringValue(err.Error())},
				core.JSONMember{Key: "action", Value: core.JSONStringValue("")},
				core.JSONMember{Key: "detail", Value: core.JSONStringValue(err.Error())},
			),
		}
	}
	result := EngineResult{Ok: envelope.GetValue("ok").Boolean(false)}
	if result.Ok {
		result.Value = envelope.GetValue("value")
	} else {
		result.ErrorValue = envelope.GetValue("error")
	}
	return result
}

func callEngine(method string, args core.JSON, stderr io.Writer) EngineResult {
	raw := engine.Call(method, args.Dump(), kOperation, func(event core.JSON) {
		printEvent(event, stderr)
	})
	return parseEnvelope(raw)
}

func reportError(options *Options, result EngineResult, method string, stdout, stderr io.Writer) int {
	if options.json {
		envelope := core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "error", Value: result.ErrorValue},
		)
		fmt.Fprintf(stdout, "%s\n", envelope.DumpPretty(2))
		return 1
	}
	errObj := result.ErrorValue
	fmt.Fprintf(stderr, "\n%s 失败:\n", method)
	fmt.Fprintf(stderr, "  错误类型: %s\n", errObj.GetValue("kind").Str(""))
	fmt.Fprintf(stderr, "  标题: %s\n", errObj.GetValue("title").Str(""))
	fmt.Fprintf(stderr, "  说明: %s\n", errObj.GetValue("message").Str(""))
	if action := errObj.GetValue("action").Str(""); action != "" {
		fmt.Fprintf(stderr, "  建议: %s\n", action)
	}
	detail := errObj.GetValue("detail").Str("")
	if detail != "" && detail != errObj.GetValue("message").Str("") {
		fmt.Fprintf(stderr, "  详情: %s\n", detail)
	}
	return 1
}

func reportOK(options *Options, result EngineResult, stdout io.Writer) int {
	if options.json {
		envelope := core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(true)},
			core.JSONMember{Key: "value", Value: result.Value},
		)
		fmt.Fprintf(stdout, "%s\n", envelope.DumpPretty(2))
	} else {
		fmt.Fprintf(stdout, "%s\n", result.Value.DumpPretty(2))
	}
	return 0
}

func printValue(options *Options, method string, result EngineResult, stdout, stderr io.Writer) int {
	if !result.Ok {
		return reportError(options, result, method, stdout, stderr)
	}
	return reportOK(options, result, stdout)
}

func isDecimal(text string) bool {
	if text == "" {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// parseStrtoll approximates C strtoll(text, nullptr, 10): leading whitespace,
// optional sign, decimal digits, and 0 when no digits are present.
func parseStrtoll(text string) int64 {
	s := strings.TrimLeft(text, " \t\r\n")
	start := 0
	if start < len(s) && (s[start] == '+' || s[start] == '-') {
		start++
	}
	digits := start
	for digits < len(s) && s[digits] >= '0' && s[digits] <= '9' {
		digits++
	}
	if digits == start {
		return 0
	}
	value, err := strconv.ParseInt(s[:digits], 10, 64)
	if err != nil {
		return 0
	}
	return value
}

type AppTarget struct {
	AppID    int64
	BundleID string
}

func parseTarget(options *Options) AppTarget {
	var target AppTarget
	explicitID := options.value("--app-id", "")
	explicitBundle := options.value("--bundle-id", "")
	positional := ""
	if len(options.positional) > 1 {
		positional = options.positional[1]
	}
	if explicitID != "" {
		target.AppID = parseStrtoll(explicitID)
	} else if isDecimal(positional) {
		target.AppID = parseStrtoll(positional)
	} else if positional != "" {
		target.BundleID = positional
	}
	if explicitBundle != "" {
		target.BundleID = explicitBundle
	}
	return target
}

func defaultDecryptOutput(input string) string {
	if filepath.Ext(input) == ".ipa" {
		return strings.TrimSuffix(input, ".ipa") + ".decrypted.ipa"
	}
	return input + ".decrypted.ipa"
}

func decryptWithAuthorization(ctx context.Context, input, output, authorization, report string) EngineResult {
	// Validation inside fairplay rejects aliased/colliding destinations before
	// PublishStaged replaces existing files (with backup/rollback), so do not
	// pre-delete output/report here.
	result, err := fairplay.DecryptIpaWithAuthorization(ctx, input, output, authorization, report, true)
	if err != nil {
		env := engine.ErrorEnvelope(err)
		return EngineResult{Ok: false, ErrorValue: env.GetValue("error")}
	}
	var size uint64
	if meta, statErr := core.StatFile(output); statErr == nil && meta != nil {
		size = meta.Size
	}
	reportVal := core.JSONNullValue()
	if report != "" {
		reportVal = core.JSONStringValue(report)
	}
	return EngineResult{
		Ok: true,
		Value: core.JSONObjectValue(
			core.JSONMember{Key: "output", Value: core.JSONStringValue(output)},
			core.JSONMember{Key: "report", Value: reportVal},
			core.JSONMember{Key: "encryptedImages", Value: core.JSONUIntValue(uint64(result.EncryptedImages))},
			core.JSONMember{Key: "decryptedPages", Value: core.JSONUIntValue(uint64(result.DecryptedPages))},
			core.JSONMember{Key: "sha256", Value: core.JSONStringValue(result.OutputSHA256)},
			core.JSONMember{Key: "plaintextVerified", Value: core.JSONBoolValue(result.PlaintextVerified)},
			core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(size)},
		),
	}
}

func executeExportAuth(ctx context.Context, options *Options, stdout, stderr io.Writer) int {
	if verifyPath := options.value("--verify", ""); verifyPath != "" {
		verified, err := fairplay.VerifyAuthorizationFile(ctx, verifyPath)
		if err != nil {
			env := engine.ErrorEnvelope(err)
			return printValue(options, "export-auth", EngineResult{Ok: false, ErrorValue: env.GetValue("error")}, stdout, stderr)
		}
		hashes := make([]core.JSON, 0, len(verified.StateHashes))
		for _, h := range verified.StateHashes {
			hashes = append(hashes, core.JSONStringValue(h))
		}
		res := EngineResult{
			Ok: true,
			Value: core.JSONObjectValue(
				core.JSONMember{Key: "verified", Value: core.JSONBoolValue(true)},
				core.JSONMember{Key: "path", Value: core.JSONStringValue(verifyPath)},
				core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue(fairplay.FormatHardwareMAC(verified.Hardware))},
				core.JSONMember{Key: "databaseCount", Value: core.JSONIntValue(int64(verified.DatabaseCount))},
				core.JSONMember{Key: "stateHashes", Value: core.JSONArrayValue(hashes...)},
			),
		}
		return printValue(options, "export-auth", res, stdout, stderr)
	}

	outPath := options.value("--out", "")
	if outPath == "" {
		outPath = options.value("-o", "")
	}
	if outPath == "" {
		outPath = options.value("--output", "")
	}
	if outPath == "" && len(options.positional) > 1 {
		outPath = options.positional[1]
	}
	if outPath == "" {
		outPath = "authorization.fpauth"
	}

	var hwPtr *[6]byte
	if rawHW := options.value("--hardware-id", ""); rawHW != "" {
		parsed, err := fairplay.ParseHardwareMAC(rawHW)
		if err != nil {
			env := engine.ErrorEnvelope(err)
			return printValue(options, "export-auth", EngineResult{Ok: false, ErrorValue: env.GetValue("error")}, stdout, stderr)
		}
		hwPtr = &parsed
	}

	summary, err := fairplay.ExportAuthorization(ctx, fairplay.ExportOptions{
		OutputPath:  outPath,
		Force:       options.force || options.replace,
		Interface:   options.value("--interface", "en0"),
		SIDBPath:    options.value("--sidb", ""),
		HardwareMAC: hwPtr,
	})
	if err != nil {
		env := engine.ErrorEnvelope(err)
		return printValue(options, "export-auth", EngineResult{Ok: false, ErrorValue: env.GetValue("error")}, stdout, stderr)
	}
	sources := make([]core.JSON, 0, len(summary.Sources))
	for _, s := range summary.Sources {
		sources = append(sources, core.JSONStringValue(string(s)))
	}
	hashes := make([]core.JSON, 0, len(summary.StateHashes))
	for _, h := range summary.StateHashes {
		hashes = append(hashes, core.JSONStringValue(h))
	}
	res := EngineResult{
		Ok: true,
		Value: core.JSONObjectValue(
			core.JSONMember{Key: "output", Value: core.JSONStringValue(summary.OutputPath)},
			core.JSONMember{Key: "bytes", Value: core.JSONIntValue(int64(summary.Bytes))},
			core.JSONMember{Key: "databaseCount", Value: core.JSONIntValue(int64(summary.DatabaseCount))},
			core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue(fairplay.FormatHardwareMAC(summary.HardwareMAC))},
			core.JSONMember{Key: "sources", Value: core.JSONArrayValue(sources...)},
			core.JSONMember{Key: "stateHashes", Value: core.JSONArrayValue(hashes...)},
		),
	}
	return printValue(options, "export-auth", res, stdout, stderr)
}

func execute(options *Options, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(options.positional) > 0 && options.positional[0] == "export-auth" {
		return executeExportAuth(context.Background(), options, stdout, stderr)
	}
	identity := loadIdentity(stderr)
	mac := options.value("--mac", identity.MAC)
	passphrase := options.value("--passphrase", identity.Passphrase)

	home := homeDirectory()
	state := options.value("--state", filepath.Join(home, "state"))
	cache := options.value("--cache", filepath.Join(home, "cache"))
	absState, err := filepath.Abs(state)
	if err != nil {
		absState = state
	}
	absCache, err := filepath.Abs(cache)
	if err != nil {
		absCache = cache
	}

	config := core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(absState)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(absCache)},
		core.JSONMember{Key: "hardwareMac", Value: core.JSONStringValue(mac)},
		core.JSONMember{Key: "passphrase", Value: core.JSONStringValue(passphrase)},
	)
	initRaw := engine.Init(config.Dump())
	initEnvelope, parseErr := core.ParseJSON(initRaw)
	if parseErr != nil || !initEnvelope.GetValue("ok").Boolean(false) {
		if options.json {
			fmt.Fprintf(stdout, "%s\n", initEnvelope.DumpPretty(2))
		} else {
			fmt.Fprintf(stderr, "引擎初始化失败: %s\n", initEnvelope.GetValue("error").GetValue("detail").Str(""))
		}
		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	stopWatcher := make(chan struct{})
	var watcherWG sync.WaitGroup
	watcherWG.Add(1)
	go func() {
		defer watcherWG.Done()
		select {
		case <-sigCh:
			engine.Cancel(kOperation)
			cancel()
		case <-stopWatcher:
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(stopWatcher)
		watcherWG.Wait()
	}()

	command := options.positional[0]

	if command == "env" || command == "environment" {
		return printValue(options, command, callEngine("environmentStatus", core.JSONObjectValue(), stderr), stdout, stderr)
	}
	if command == "prepare" || command == "setup" {
		args := core.JSONObjectValue(
			core.JSONMember{Key: "verifySigner", Value: core.JSONBoolValue(!options.noVerify)},
		)
		return printValue(options, command, callEngine("prepareEnvironment", args, stderr), stdout, stderr)
	}
	if command == "sign" {
		var message string
		if options.has("--data") {
			dataPath := options.value("--data", "")
			raw, ok := readFile(dataPath)
			if !ok {
				fmt.Fprintf(stderr, "无法读取文件: %s\n", dataPath)
				return 2
			}
			message = string(raw)
		} else if len(options.positional) >= 2 {
			message = options.positional[1]
		} else {
			fmt.Fprint(stderr, "用法: iosstore-cli sign <message> | --data FILE\n")
			return 2
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "message", Value: core.JSONStringValue(message)},
		)
		return printValue(options, command, callEngine("sign", args, stderr), stdout, stderr)
	}
	if command == "account" {
		return printValue(options, command, callEngine("account", core.JSONObjectValue(), stderr), stdout, stderr)
	}
	if command == "logout" {
		return printValue(options, command, callEngine("logout", core.JSONObjectValue(), stderr), stdout, stderr)
	}
	if command == "login" {
		if len(options.positional) < 2 {
			fmt.Fprint(stderr, "用法: iosstore-cli login <apple-id> [--password P] [--code C] [--sms] [--phone-id ID] [--sms-mode sms|voice] [--list-phones]\n")
			return 2
		}
		email := options.positional[1]
		password := options.value("--password", "")
		if password == "" {
			if env := os.Getenv("IOSSTORE_PASSWORD"); env != "" {
				password = env
			}
		}
		if password == "" {
			if !interactiveHook(stdin) {
				fmt.Fprint(stderr, "缺少密码：请使用 --password、IOSSTORE_PASSWORD 或在终端中交互输入\n")
				return 2
			}
			password = promptHook("Apple ID password: ", true, stdin, stderr)
		}
		if password == "" {
			fmt.Fprint(stderr, "密码为空\n")
			return 2
		}
		defer func() {
			passwordBytes := []byte(password)
			for i := range passwordBytes {
				passwordBytes[i] = 0
			}
		}()

		smsMode := strings.ToLower(strings.TrimSpace(options.value("--sms-mode", "sms")))
		if smsMode == "" {
			smsMode = "sms"
		}
		phoneID := int64(0)
		if rawPhoneID := strings.TrimSpace(options.value("--phone-id", "")); rawPhoneID != "" {
			v, perr := strconv.ParseInt(rawPhoneID, 10, 64)
			if perr != nil || v <= 0 {
				fmt.Fprintf(stderr, "无效的 --phone-id: %s\n", rawPhoneID)
				return 2
			}
			phoneID = v
		}

		if options.listPhones {
			smsArgs := core.JSONObjectValue(
				core.JSONMember{Key: "email", Value: core.JSONStringValue(email)},
				core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
				core.JSONMember{Key: "mode", Value: core.JSONStringValue(smsMode)},
			)
			res := callEngine("smsPhones", smsArgs, stderr)
			if !res.Ok || options.json {
				return printValue(options, "smsPhones", res, stdout, stderr)
			}
			phones, _ := res.Value.GetValue("trustedPhones").AsArray()
			if len(phones) == 0 {
				fmt.Fprintln(stdout, "未查到可用的受信任手机号。")
				return 0
			}
			fmt.Fprintln(stdout, "可用受信任手机号:")
			for _, p := range phones {
				id, _ := p.GetValue("id").AsI64()
				num := p.GetValue("numberWithDialCode").Str("")
				if num == "" {
					num = p.GetValue("obfuscatedNumber").Str("")
				}
				fmt.Fprintf(stdout, "  [%d] %s (%s)\n", id, num, p.GetValue("pushMode").Str("sms"))
			}
			return 0
		}

		sendSMS := func(selectedPhoneID int64) EngineResult {
			smsArgs := core.JSONObjectValue(
				core.JSONMember{Key: "email", Value: core.JSONStringValue(email)},
				core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
				core.JSONMember{Key: "phoneId", Value: core.JSONIntValue(selectedPhoneID)},
				core.JSONMember{Key: "mode", Value: core.JSONStringValue(smsMode)},
			)
			return callEngine("sendSmsCode", smsArgs, stderr)
		}

		code := options.value("--code", "")
		if code == "" {
			if env := os.Getenv("IOSSTORE_2FA_CODE"); env != "" {
				code = env
			}
		}

		completeSMSLogin := func(sessionID string, selectedPhoneID int64, smsCode string) EngineResult {
			return callEngine("completeSmsLogin", core.JSONObjectValue(
				core.JSONMember{Key: "sessionId", Value: core.JSONStringValue(sessionID)},
				core.JSONMember{Key: "email", Value: core.JSONStringValue(email)},
				core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
				core.JSONMember{Key: "phoneId", Value: core.JSONIntValue(selectedPhoneID)},
				core.JSONMember{Key: "code", Value: core.JSONStringValue(smsCode)},
				core.JSONMember{Key: "mode", Value: core.JSONStringValue(smsMode)},
			), stderr)
		}

		choosePhoneID := func(currentID int64) int64 {
			if currentID > 0 || !interactiveHook(stdin) {
				return currentID
			}
			listRes := callEngine("smsPhones", core.JSONObjectValue(
				core.JSONMember{Key: "email", Value: core.JSONStringValue(email)},
				core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
				core.JSONMember{Key: "mode", Value: core.JSONStringValue(smsMode)},
			), stderr)
			if !listRes.Ok {
				return currentID
			}
			phones, _ := listRes.Value.GetValue("trustedPhones").AsArray()
			if len(phones) == 0 {
				return currentID
			}
			if len(phones) == 1 {
				if id, ok := phones[0].GetValue("id").AsI64(); ok && id > 0 {
					return id
				}
				return currentID
			}
			fmt.Fprintln(stderr, "检测到多个受信任手机号:")
			for _, p := range phones {
				id, _ := p.GetValue("id").AsI64()
				num := p.GetValue("numberWithDialCode").Str("")
				if num == "" {
					num = p.GetValue("obfuscatedNumber").Str("")
				}
				last2 := p.GetValue("lastTwoDigits").Str("")
				if last2 != "" && !strings.HasSuffix(num, last2) {
					num = num + " (尾号 " + last2 + ")"
				}
				fmt.Fprintf(stderr, "  [%d] %s\n", id, num)
			}
			choice := strings.TrimSpace(promptHook("请选择编号或输入尾号后2位 (直接回车默认第一个): ", false, stdin, stderr))
			if choice == "" {
				if id, ok := phones[0].GetValue("id").AsI64(); ok && id > 0 {
					return id
				}
				return currentID
			}
			// 先按精确 ID 匹配，再按尾号后 2 位匹配
			for _, p := range phones {
				id, _ := p.GetValue("id").AsI64()
				if strconv.FormatInt(id, 10) == choice {
					return id
				}
			}
			for _, p := range phones {
				id, _ := p.GetValue("id").AsI64()
				if p.GetValue("lastTwoDigits").Str("") == choice {
					return id
				}
			}
			if v, perr := strconv.ParseInt(choice, 10, 64); perr == nil && v > 0 {
				return v
			}
			return currentID
		}

		if options.sms && code == "" {
			phoneID = choosePhoneID(phoneID)
			smsRes := sendSMS(phoneID)
			if !smsRes.Ok {
				return printValue(options, "sendSmsCode", smsRes, stdout, stderr)
			}
			sessionID := smsRes.Value.GetValue("sessionId").Str("")
			sentPhoneID, _ := smsRes.Value.GetValue("phone").GetValue("id").AsI64()
			if sentPhoneID <= 0 {
				sentPhoneID = phoneID
			}
			target := smsRes.Value.GetValue("phone").GetValue("numberWithDialCode").Str("")
			if target == "" {
				target = smsRes.Value.GetValue("phone").GetValue("obfuscatedNumber").Str("")
			}
			if !interactiveHook(stdin) {
				if options.json {
					return printValue(options, "sendSmsCode", smsRes, stdout, stderr)
				}
				fmt.Fprintf(stdout, "验证码已通过 %s 发送至 %s（请在交互终端运行 --sms 直接输入 6 位短信验证码完成登录）。\n", smsMode, target)
				return 0
			}
			if !options.json {
				fmt.Fprintf(stderr, "验证码已通过 %s 发送至 %s\n", smsMode, target)
			}
			var smsLoginRes EngineResult
			for attempt := 0; attempt < 4; attempt++ {
				smsCode := strings.TrimSpace(promptHook("Two-factor code: ", false, stdin, stderr))
				if smsCode == "" {
					return 2
				}
				smsLoginRes = completeSMSLogin(sessionID, sentPhoneID, smsCode)
				if smsLoginRes.Ok {
					return printValue(options, command, smsLoginRes, stdout, stderr)
				}
				fmt.Fprintf(stderr, "短信验证码校验失败: %s\n", smsLoginRes.ErrorValue.GetValue("detail").Str("请重试"))
			}
			return printValue(options, command, smsLoginRes, stdout, stderr)
		}

		var result EngineResult
		for attempt := 0; attempt < 4; attempt++ {
			args := core.JSONObjectValue(
				core.JSONMember{Key: "email", Value: core.JSONStringValue(email)},
				core.JSONMember{Key: "password", Value: core.JSONStringValue(password)},
				core.JSONMember{Key: "code", Value: core.JSONStringValue(code)},
			)
			result = callEngine("login", args, stderr)
			if result.Ok {
				break
			}
			if result.ErrorValue.GetValue("kind").Str("") != "VerificationRequired" {
				break
			}
			if code != "" {
				fmt.Fprint(stderr, "验证码未被接受，请重新输入。\n")
			}
			if !interactiveHook(stdin) {
				fmt.Fprint(stderr, "需要两步验证码：请通过 --code / IOSSTORE_2FA_CODE 提供，或使用 --sms 触发短信验证码\n")
				break
			}
			if !options.json {
				fmt.Fprint(stderr, "未收到设备弹窗可输入 sms 通过短信发送验证码，或直接输入 6 位验证码。\n")
			}
			code = strings.TrimSpace(promptHook("Two-factor code (or 'sms'): ", false, stdin, stderr))
			if code == "" {
				break
			}
			if strings.EqualFold(code, "sms") {
				phoneID = choosePhoneID(phoneID)
				smsRes := sendSMS(phoneID)
				if !smsRes.Ok {
					fmt.Fprintf(stderr, "发送短信验证码失败: %s\n", smsRes.ErrorValue.GetValue("detail").Str("unknown error"))
					code = ""
					continue
				}
				sessionID := smsRes.Value.GetValue("sessionId").Str("")
				sentPhoneID, _ := smsRes.Value.GetValue("phone").GetValue("id").AsI64()
				if sentPhoneID <= 0 {
					sentPhoneID = phoneID
				}
				target := smsRes.Value.GetValue("phone").GetValue("numberWithDialCode").Str("")
				if target == "" {
					target = smsRes.Value.GetValue("phone").GetValue("obfuscatedNumber").Str("")
				}
				fmt.Fprintf(stderr, "短信验证码已发送至 %s\n", target)
				smsCode := strings.TrimSpace(promptHook("Two-factor code: ", false, stdin, stderr))
				if smsCode == "" {
					break
				}
				result = completeSMSLogin(sessionID, sentPhoneID, smsCode)
				break
			}
		}
		return printValue(options, command, result, stdout, stderr)
	}
	if command == "download" {
		target := parseTarget(options)
		if target.AppID <= 0 && target.BundleID == "" {
			fmt.Fprint(stderr, "用法: iosstore-cli download <app-id|bundle-id> --out DIR [--version VERSION_ID]\n")
			return 2
		}
		outputDir := options.value("--out", ".")
		if err := os.MkdirAll(outputDir, 0o755); err != nil {
			// Keep going: the engine reports a structured I/O error.
		}
		absOutputDir, err := filepath.Abs(outputDir)
		if err != nil {
			absOutputDir = outputDir
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "appId", Value: core.JSONIntValue(target.AppID)},
			core.JSONMember{Key: "bundleId", Value: core.JSONStringValue(target.BundleID)},
			core.JSONMember{Key: "externalVersionId", Value: core.JSONStringValue(options.value("--version", ""))},
			core.JSONMember{Key: "outputDir", Value: core.JSONStringValue(absOutputDir)},
			core.JSONMember{Key: "purchase", Value: core.JSONBoolValue(!options.noPurchase)},
		)
		return printValue(options, command, callEngine("download", args, stderr), stdout, stderr)
	}
	if command == "decrypt" {
		if len(options.positional) < 2 {
			fmt.Fprint(stderr, "用法: iosstore-cli decrypt <输入.ipa> [--out 输出.ipa] [--report report.json]\n")
			return 2
		}
		input := options.positional[1]
		output := options.value("--out", "")
		if output == "" {
			output = defaultDecryptOutput(input)
		}
		absInput, err := filepath.Abs(input)
		if err != nil {
			absInput = input
		}
		absOutput, err := filepath.Abs(output)
		if err != nil {
			absOutput = output
		}
		report := options.value("--report", "")
		if authorization := options.value("--authorization", ""); authorization != "" {
			absAuth, err := filepath.Abs(authorization)
			if err != nil {
				absAuth = authorization
			}
			result := decryptWithAuthorization(ctx, absInput, absOutput, absAuth, report)
			return printValue(options, command, result, stdout, stderr)
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "input", Value: core.JSONStringValue(absInput)},
			core.JSONMember{Key: "output", Value: core.JSONStringValue(absOutput)},
			core.JSONMember{Key: "report", Value: core.JSONStringValue(report)},
		)
		return printValue(options, command, callEngine("decrypt", args, stderr), stdout, stderr)
	}
	if command == "inspect" {
		if len(options.positional) < 2 {
			fmt.Fprint(stderr, "用法: iosstore-cli inspect <ipa>\n")
			return 2
		}
		absPath, err := filepath.Abs(options.positional[1])
		if err != nil {
			absPath = options.positional[1]
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "path", Value: core.JSONStringValue(absPath)},
		)
		return printValue(options, command, callEngine("inspectIpa", args, stderr), stdout, stderr)
	}
	if command == "auth-status" {
		return printValue(options, command, callEngine("authorizationStatus", core.JSONObjectValue(), stderr), stdout, stderr)
	}
	if command == "import-auth" {
		if len(options.positional) < 2 {
			fmt.Fprint(stderr, "用法: iosstore-cli import-auth <authorization.fpauth> [--replace]\n")
			return 2
		}
		absPath, err := filepath.Abs(options.positional[1])
		if err != nil {
			absPath = options.positional[1]
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "path", Value: core.JSONStringValue(absPath)},
			core.JSONMember{Key: "replace", Value: core.JSONBoolValue(options.replace)},
		)
		return printValue(options, command, callEngine("importAuthorization", args, stderr), stdout, stderr)
	}
	if command == "remove-auth" {
		return printValue(options, command, callEngine("removeAuthorization", core.JSONObjectValue(), stderr), stdout, stderr)
	}
	if command == "purchases" {
		page := parseStrtoll(options.value("--page", "1"))
		limit := parseStrtoll(options.value("--limit", "50"))
		args := core.JSONObjectValue(
			core.JSONMember{Key: "page", Value: core.JSONIntValue(page)},
			core.JSONMember{Key: "limit", Value: core.JSONIntValue(limit)},
		)
		return printValue(options, command, callEngine("purchases", args, stderr), stdout, stderr)
	}
	if command == "versions" {
		target := parseTarget(options)
		if target.AppID <= 0 && target.BundleID == "" {
			fmt.Fprint(stderr, "用法: iosstore-cli versions <app-id|bundle-id>\n")
			return 2
		}
		args := core.JSONObjectValue(
			core.JSONMember{Key: "appId", Value: core.JSONIntValue(target.AppID)},
			core.JSONMember{Key: "bundleId", Value: core.JSONStringValue(target.BundleID)},
		)
		return printValue(options, command, callEngine("versions", args, stderr), stdout, stderr)
	}

	fmt.Fprintf(stderr, "未知命令: %s\n\n", command)
	usage(stderr)
	return 2
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	options, err := parseOptions(args)
	if err != nil {
		switch e := err.(type) {
		case *unknownOptionError:
			fmt.Fprintf(stderr, "未知选项: %s\n", e.Option)
			usage(stderr)
		case *missingOptionValueError:
			fmt.Fprintf(stderr, "选项 %s 缺少参数\n", e.Option)
		default:
			fmt.Fprintf(stderr, "%s\n", err.Error())
		}
		return 2
	}
	if options.version {
		fmt.Fprintf(stdout, "iosstore-cli %s\n", kVersion)
		return 0
	}
	if options.help || len(options.positional) == 0 {
		if options.help {
			usage(stdout)
			return 0
		}
		usage(stderr)
		return 2
	}
	return execute(options, stdin, stdout, stderr)
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
