package engine

import (
	"context"
	"fmt"
	"os"
	stdruntime "runtime"
	"strings"
	"sync"
	"time"

	"iosstore/adi"
	"iosstore/core"
	"iosstore/fairplay"
	"iosstore/sap"
	"iosstore/store"
)

// SapVersion 是 App Store SAP v200 协议版本号。
const SapVersion uint32 = 200

// Emit 接收引擎进度事件 JSON：{"type":"progress"|"step"|"transfer", ...}。
type Emit func(event core.JSON)

// RuntimeInfo 描述当前纯 Go / 可注入运行时的版本信息。
// PureGo 表示提供方显式声明其内置算法为纯 Go 实现；零值表示未声明，不能
// 仅凭版本字符串推断。
type RuntimeInfo struct {
	OK      bool
	Version string
	PureGo  bool
}

// RuntimeProbe 探测纯 Go 运行时可用性与版本。
type RuntimeProbe func() (RuntimeInfo, error)

// AdiProviderOpener 打开 Store ADI 提供方。
type AdiProviderOpener func(stateDir string) (adi.AmdProvider, error)

// AssetLoader 可选资产加载钩子（纯 Go 默认实现不下载外部资产）。
type AssetLoader func(ctx context.Context) (uint64, error)

// Providers 允许调用方注入自定义的运行时/SAP/ADI 提供方实现。
type Providers struct {
	RuntimeProbe RuntimeProbe
	SapOpener    store.SapSessionOpener
	AdiOpener    AdiProviderOpener
	AssetLoader  AssetLoader
}

// ParseSapSignatureInfo 复用 iosstore/sap 解析动作签名结构，供诊断与校验使用。
func ParseSapSignatureInfo(signature []byte) (core.JSON, error) {
	parsed, err := sap.ParseSignature(signature)
	if err != nil {
		return core.JSON{}, err
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "version", Value: core.JSONUIntValue(uint64(parsed.Version))},
		core.JSONMember{Key: "innerVersion", Value: core.JSONUIntValue(uint64(parsed.InnerVersion))},
		core.JSONMember{Key: "innerLength", Value: core.JSONUIntValue(uint64(parsed.InnerLength))},
		core.JSONMember{Key: "length", Value: core.JSONUIntValue(uint64(parsed.Length))},
	), nil
}

var (
	operationsMu sync.Mutex
	operations   = make(map[int64]*core.Operation)

	providersMu sync.RWMutex
	providers   Providers
)

// SetProviders 配置引擎使用的提供方；未设置的字段会自动回退到纯 Go 默认实现，
// 并同步注入 store 包的 SAP / ADI 打开器。
func SetProviders(p Providers) {
	providersMu.Lock()
	providers = p
	providersMu.Unlock()
	if p.SapOpener != nil {
		store.SetSapSessionOpener(p.SapOpener)
	} else {
		store.SetSapSessionOpener(defaultSapSessionOpener)
	}
	if p.AdiOpener != nil {
		store.SetAmdProviderFactory(store.AmdProviderFactory(p.AdiOpener))
	} else {
		store.SetAmdProviderFactory(defaultAmdProviderFactory)
	}
}

func currentProviders() Providers {
	providersMu.RLock()
	defer providersMu.RUnlock()
	return providers
}

func defaultRuntimeInfo() RuntimeInfo {
	return RuntimeInfo{
		OK:      true,
		Version: fmt.Sprintf("go-%s", strings.TrimPrefix(stdruntime.Version(), "go")),
		PureGo:  true,
	}
}

func probeRuntime() (RuntimeInfo, error) {
	p := currentProviders()
	if p.RuntimeProbe != nil {
		return p.RuntimeProbe()
	}
	return defaultRuntimeInfo(), nil
}

func openSapSession(cfg core.SapConfig, hardwareID [6]byte) (store.SapSession, error) {
	p := currentProviders()
	opener := p.SapOpener
	if opener == nil {
		opener = defaultSapSessionOpener
	}
	if cfg.Version != 0 && cfg.Version != SapVersion {
		return nil, core.Errorf("unsupported SAP version %d (expected %d)", cfg.Version, SapVersion)
	}
	return opener(cfg, hardwareID)
}

func openAdiProvider(stateDir string) (adi.AmdProvider, error) {
	p := currentProviders()
	opener := p.AdiOpener
	if opener == nil {
		opener = defaultAdiProviderOpener
	}
	return opener(stateDir)
}

func jsonText(args core.JSON, key string) string {
	v := args.Get(key)
	if v == nil {
		return ""
	}
	s, ok := v.AsString()
	if !ok {
		return ""
	}
	return s
}

func jsonNumber(args core.JSON, key string) int64 {
	v := args.Get(key)
	if v == nil {
		return 0
	}
	if i, ok := v.AsI64(); ok {
		return i
	}
	if f, ok := v.AsF64(); ok {
		return int64(f)
	}
	if s, ok := v.AsString(); ok {
		if i, ok := core.ParseI64(s); ok {
			return i
		}
	}
	return 0
}

func jsonFlag(args core.JSON, key string, fallback bool) bool {
	v := args.Get(key)
	if v == nil {
		return fallback
	}
	b, ok := v.AsBool()
	if !ok {
		return fallback
	}
	return b
}

func emitStep(emit Emit, id, state, detail string) {
	if emit == nil {
		return
	}
	emit(core.JSONObjectValue(
		core.JSONMember{Key: "type", Value: core.JSONStringValue("step")},
		core.JSONMember{Key: "id", Value: core.JSONStringValue(id)},
		core.JSONMember{Key: "state", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "detail", Value: core.JSONStringValue(detail)},
	))
}

// runOperation 在可取消操作中执行 work，并按 120ms 节流（阶段变化或完成时立即上报）转发进度事件。
func runOperation(id int64, emit Emit, work func(context.Context) (core.JSON, error)) (core.JSON, error) {
	var (
		throttleMu sync.Mutex
		lastMillis int64
		lastStage  string
	)
	op := core.NewOperation(func(progress core.Progress) {
		if emit == nil {
			return
		}
		stage := core.StageName(progress.Stage)
		finished := progress.HasTotal && progress.Completed >= progress.Total
		now := core.MonotonicMillis()

		throttleMu.Lock()
		changed := lastStage != stage
		if !changed && !finished && now-lastMillis < 120 {
			throttleMu.Unlock()
			return
		}
		lastMillis = now
		lastStage = stage
		throttleMu.Unlock()

		total := core.JSONNullValue()
		if progress.HasTotal {
			total = core.JSONUIntValue(progress.Total)
		}
		emit(core.JSONObjectValue(
			core.JSONMember{Key: "type", Value: core.JSONStringValue("progress")},
			core.JSONMember{Key: "stage", Value: core.JSONStringValue(stage)},
			core.JSONMember{Key: "label", Value: core.JSONStringValue(core.StageLabel(progress.Stage))},
			core.JSONMember{Key: "completed", Value: core.JSONUIntValue(progress.Completed)},
			core.JSONMember{Key: "total", Value: total},
		))
	})

	operationsMu.Lock()
	operations[id] = op
	operationsMu.Unlock()
	defer func() {
		operationsMu.Lock()
		delete(operations, id)
		operationsMu.Unlock()
	}()

	var out core.JSON
	err := op.Run(context.Background(), func(ctx context.Context) error {
		var werr error
		out, werr = work(ctx)
		return werr
	})
	if err != nil {
		return core.JSON{}, err
	}
	return out, nil
}

func accountOrNull() (core.JSON, error) {
	account, ok, err := store.LoadAccount()
	if err != nil {
		return core.JSON{}, err
	}
	if !ok {
		return core.JSONNullValue(), nil
	}
	return store.AccountJSON(account), nil
}

func gsaPhoneJSON(p store.GSATrustedPhone) core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "id", Value: core.JSONIntValue(int64(p.ID))},
		core.JSONMember{Key: "numberWithDialCode", Value: core.JSONStringValue(p.NumberWithDialCode)},
		core.JSONMember{Key: "obfuscatedNumber", Value: core.JSONStringValue(p.ObfuscatedNumber)},
		core.JSONMember{Key: "lastTwoDigits", Value: core.JSONStringValue(p.LastTwoDigits)},
		core.JSONMember{Key: "pushMode", Value: core.JSONStringValue(p.PushMode)},
		core.JSONMember{Key: "nonFTEU", Value: core.JSONBoolValue(p.NonFTEU)},
	)
}

func gsaSMSResultJSON(res store.GSASMSDispatchResult) core.JSON {
	phones := make([]core.JSON, 0, len(res.TrustedPhones))
	for _, p := range res.TrustedPhones {
		phones = append(phones, gsaPhoneJSON(p))
	}
	phoneVal := core.JSONNullValue()
	if res.Phone != nil {
		phoneVal = gsaPhoneJSON(*res.Phone)
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "sessionId", Value: core.JSONStringValue(res.SessionID)},
		core.JSONMember{Key: "email", Value: core.JSONStringValue(res.Email)},
		core.JSONMember{Key: "requires2fa", Value: core.JSONBoolValue(res.Requires2FA)},
		core.JSONMember{Key: "sent", Value: core.JSONBoolValue(res.Sent)},
		core.JSONMember{Key: "mode", Value: core.JSONStringValue(res.Mode)},
		core.JSONMember{Key: "phone", Value: phoneVal},
		core.JSONMember{Key: "trustedPhones", Value: core.JSONArrayValue(phones...)},
	)
}

func dispatch(method string, args core.JSON, id int64, emit Emit) (core.JSON, error) {
	switch method {
	case "environmentStatus":
		return EnvironmentStatus()
	case "prepareEnvironment":
		verify := jsonFlag(args, "verifySigner", true)
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			return PrepareEnvironment(ctx, emit, verify)
		})
	case "login":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			if err := core.EnterStage(ctx, core.StagePreparing); err != nil {
				return core.JSON{}, err
			}
			account, err := store.Login(ctx, core.TrimASCII(jsonText(args, "email")), jsonText(args, "password"), core.TrimASCII(jsonText(args, "code")))
			if err != nil {
				return core.JSON{}, err
			}
			return store.AccountJSON(account), nil
		})
	case "smsPhones":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			if err := core.EnterStage(ctx, core.StageAuthenticating); err != nil {
				return core.JSON{}, err
			}
			res, err := store.SendLoginSMSCode(
				ctx,
				core.TrimASCII(jsonText(args, "email")),
				jsonText(args, "password"),
				0,
				core.TrimASCII(jsonText(args, "mode")),
				true,
			)
			if err != nil {
				return core.JSON{}, err
			}
			return gsaSMSResultJSON(res), nil
		})
	case "sendSmsCode":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			if err := core.EnterStage(ctx, core.StageAuthenticating); err != nil {
				return core.JSON{}, err
			}
			res, err := store.SendLoginSMSCode(
				ctx,
				core.TrimASCII(jsonText(args, "email")),
				jsonText(args, "password"),
				int(jsonNumber(args, "phoneId")),
				core.TrimASCII(jsonText(args, "mode")),
				false,
			)
			if err != nil {
				return core.JSON{}, err
			}
			return gsaSMSResultJSON(res), nil
		})
	case "completeSmsLogin":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			if err := core.EnterStage(ctx, core.StageAuthenticating); err != nil {
				return core.JSON{}, err
			}
			account, err := store.CompleteLoginWithSMSCode(
				ctx,
				core.TrimASCII(jsonText(args, "sessionId")),
				core.TrimASCII(jsonText(args, "email")),
				jsonText(args, "password"),
				int(jsonNumber(args, "phoneId")),
				core.TrimASCII(jsonText(args, "code")),
				core.TrimASCII(jsonText(args, "mode")),
			)
			if err != nil {
				return core.JSON{}, err
			}
			return store.AccountJSON(account), nil
		})
	case "sign":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			message := jsonText(args, "message")
			if message == "" {
				return core.JSON{}, core.NewError("signing message is empty")
			}
			sapConfig, err := store.FetchSapConfig()
			if err != nil {
				return core.JSON{}, err
			}
			hardware, err := core.HardwareMACAddress()
			if err != nil {
				return core.JSON{}, err
			}
			signer, err := openSapSession(sapConfig, hardware)
			if err != nil {
				return core.JSON{}, err
			}
			sig, signErr := signer.Sign([]byte(message))
			closeErr := signer.Close()
			if signErr != nil {
				return core.JSON{}, signErr
			}
			if closeErr != nil {
				return core.JSON{}, closeErr
			}
			return core.JSONObjectValue(
				core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(uint64(len(sig)))},
				core.JSONMember{Key: "base64", Value: core.JSONStringValue(core.Base64Encode(sig))},
				core.JSONMember{Key: "hex", Value: core.JSONStringValue(core.HexUpper(sig))},
			), nil
		})
	case "account":
		return accountOrNull()
	case "logout":
		if err := store.Logout(); err != nil {
			return core.JSON{}, err
		}
		return core.JSONObjectValue(
			core.JSONMember{Key: "signedOut", Value: core.JSONBoolValue(true)},
		), nil
	case "purchase":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			owned, err := store.Purchase(ctx, jsonNumber(args, "appId"), jsonText(args, "bundleId"))
			if err != nil {
				return core.JSON{}, err
			}
			return core.JSONObjectValue(
				core.JSONMember{Key: "alreadyOwned", Value: core.JSONBoolValue(owned)},
			), nil
		})
	case "purchases":
		page := jsonNumber(args, "page")
		if page < 1 {
			page = 1
		}
		limit := jsonNumber(args, "limit")
		if limit < 1 {
			limit = 1
		} else if limit > store.OwnedMaxLimit {
			limit = store.OwnedMaxLimit
		}
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			return store.Purchases(ctx, int(page), int(limit))
		})
	case "versions":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			return store.Versions(ctx, jsonNumber(args, "appId"), jsonText(args, "bundleId"))
		})
	case "versionMetadata":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			return store.VersionMetadataAPI(ctx, jsonNumber(args, "appId"), jsonText(args, "bundleId"), jsonText(args, "versionId"))
		})
	case "download":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			req := store.DownloadRequest{
				AppID:             jsonNumber(args, "appId"),
				BundleID:          jsonText(args, "bundleId"),
				ExternalVersionID: jsonText(args, "externalVersionId"),
				OutputDir:         jsonText(args, "outputDir"),
				Purchase:          jsonFlag(args, "purchase", true),
			}
			if req.OutputDir == "" {
				return core.JSON{}, core.NewError("invalid download request: missing field `outputDir`")
			}
			if err := core.CreateDirAll(req.OutputDir, 0o755); err != nil {
				return core.JSON{}, err
			}
			res, err := store.Download(ctx, req)
			if err != nil {
				return core.JSON{}, err
			}
			var size uint64
			if meta, err := core.StatFile(res.Output); err == nil && meta != nil {
				size = meta.Size
			}
			return core.JSONObjectValue(
				core.JSONMember{Key: "output", Value: core.JSONStringValue(res.Output)},
				core.JSONMember{Key: "purchased", Value: core.JSONBoolValue(res.Purchased)},
				core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(size)},
			), nil
		})
	case "decrypt":
		return runOperation(id, emit, func(ctx context.Context) (core.JSON, error) {
			cfg, err := core.Config()
			if err != nil {
				return core.JSON{}, err
			}
			input := jsonText(args, "input")
			output := jsonText(args, "output")
			report := jsonText(args, "report")
			// Validation inside fairplay rejects aliased/colliding destinations
			// before any existing file is touched; force=true lets PublishStaged
			// back up and replace existing files (with rollback on failure)
			// instead of pre-deleting them here.
			authorization := fairplay.AuthorizationSavedPath(cfg.StateDir)
			result, err := fairplay.DecryptIpaWithAuthorization(ctx, input, output, authorization, report, true)
			if err != nil {
				return core.JSON{}, err
			}
			var size uint64
			if meta, err := core.StatFile(output); err == nil && meta != nil {
				size = meta.Size
			}
			reportVal := core.JSONNullValue()
			if report != "" {
				reportVal = core.JSONStringValue(report)
			}
			return core.JSONObjectValue(
				core.JSONMember{Key: "output", Value: core.JSONStringValue(output)},
				core.JSONMember{Key: "report", Value: reportVal},
				core.JSONMember{Key: "encryptedImages", Value: core.JSONUIntValue(uint64(result.EncryptedImages))},
				core.JSONMember{Key: "decryptedPages", Value: core.JSONUIntValue(uint64(result.DecryptedPages))},
				core.JSONMember{Key: "sha256", Value: core.JSONStringValue(result.OutputSHA256)},
				core.JSONMember{Key: "plaintextVerified", Value: core.JSONBoolValue(result.PlaintextVerified)},
				core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(size)},
			), nil
		})
	case "authorizationStatus":
		cfg, err := core.Config()
		if err != nil {
			return core.JSON{}, err
		}
		path := fairplay.AuthorizationSavedPath(cfg.StateDir)
		available, err := fairplay.AuthorizationSavedAvailable(context.Background(), cfg.StateDir)
		if err != nil {
			return core.JSONObjectValue(
				core.JSONMember{Key: "available", Value: core.JSONBoolValue(false)},
				core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(err).Full())},
			), nil
		}
		bytesVal := core.JSONNullValue()
		if meta, merr := core.StatFile(path); merr == nil && meta != nil {
			bytesVal = core.JSONUIntValue(meta.Size)
		}
		return core.JSONObjectValue(
			core.JSONMember{Key: "available", Value: core.JSONBoolValue(available)},
			core.JSONMember{Key: "bytes", Value: bytesVal},
		), nil
	case "importAuthorization":
		cfg, err := core.Config()
		if err != nil {
			return core.JSON{}, err
		}
		source := jsonText(args, "path")
		replace := jsonFlag(args, "replace", false)
		const maxAuthBytes = 16 << 20
		if meta, merr := core.StatFile(source); merr == nil && meta != nil && meta.IsFile() && meta.Size > maxAuthBytes {
			return core.JSON{}, core.NewError("the selected file is not a FairPlay authorization export")
		}
		data, err := core.ReadFileLimit(source, maxAuthBytes)
		if err != nil {
			return core.JSON{}, core.WithContext("read "+source, err)
		}
		defer core.SecureZero(data)
		if len(data) == 0 || len(data) > maxAuthBytes {
			return core.JSON{}, core.NewError("the selected file is not a FairPlay authorization export")
		}
		staging := core.PathJoin(cfg.StateDir, "staging")
		if err := core.CreateDirAll(staging, 0o700); err != nil {
			return core.JSON{}, err
		}
		_ = core.SetPermissions(staging, 0o700)
		staged := core.PathJoin(staging, "import.fpauth")
		_, _ = core.RemoveFile(staged)
		defer func() {
			_, _ = core.RemoveFile(staged)
		}()
		f, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return core.JSON{}, core.IOError("open "+staged, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return core.JSON{}, core.IOError("write "+staged, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return core.JSON{}, core.IOError("sync "+staged, err)
		}
		if err := f.Close(); err != nil {
			return core.JSON{}, core.IOError("close "+staged, err)
		}
		core.SecureZero(data)
		savedPath, err := fairplay.AuthorizationImportSaved(context.Background(), cfg.StateDir, staged, replace)
		if err != nil {
			return core.JSON{}, err
		}
		var size uint64
		if meta, merr := core.StatFile(savedPath); merr == nil && meta != nil {
			size = meta.Size
		}
		return core.JSONObjectValue(
			core.JSONMember{Key: "imported", Value: core.JSONBoolValue(true)},
			core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(size)},
		), nil
	case "removeAuthorization":
		cfg, err := core.Config()
		if err != nil {
			return core.JSON{}, err
		}
		removed, err := core.RemoveFile(fairplay.AuthorizationSavedPath(cfg.StateDir))
		if err != nil {
			return core.JSON{}, err
		}
		return core.JSONObjectValue(
			core.JSONMember{Key: "removed", Value: core.JSONBoolValue(removed)},
		), nil
	case "inspectIpa":
		return InspectIPA(jsonText(args, "path"))
	default:
		return core.JSON{}, core.Errorf("unknown engine method %s", method)
	}
}

// Init 配置引擎目录、硬件标识与凭据口令，返回 JSON 信封字符串。
func Init(configJSON string) string {
	parsed, err := core.ParseJSON(configJSON)
	if err != nil {
		return ErrorEnvelope(core.WithContext("invalid config", err)).Dump()
	}
	cfg := core.EngineConfig{
		StateDir:    jsonText(parsed, "stateDir"),
		CacheDir:    jsonText(parsed, "cacheDir"),
		HardwareMAC: jsonText(parsed, "hardwareMac"),
		Passphrase:  jsonText(parsed, "passphrase"),
	}
	for _, directory := range []string{cfg.StateDir, cfg.CacheDir} {
		if !core.PathIsAbsolute(directory) {
			return ErrorEnvelope(core.NewError("engine directories must be absolute paths")).Dump()
		}
		if err := core.CreateDirAll(directory, 0o700); err != nil {
			return ErrorEnvelope(core.WithContext("create "+directory, err)).Dump()
		}
		if err := core.SetPermissions(directory, 0o700); err != nil {
			return ErrorEnvelope(err).Dump()
		}
	}
	if len(cfg.Passphrase) < 16 {
		return ErrorEnvelope(core.NewError("credential passphrase is too short")).Dump()
	}
	if err := core.CreateDirAll(cfg.TempDir(), 0o700); err != nil {
		return ErrorEnvelope(err).Dump()
	}
	state, cache, mac := cfg.StateDir, cfg.CacheDir, cfg.HardwareMAC
	core.SetConfig(cfg)
	var id strings.Builder
	for i := 0; i < len(mac); i++ {
		if mac[i] != ':' {
			id.WriteString(core.UpperASCII(mac[i : i+1]))
		}
	}
	return OkEnvelope(core.JSONObjectValue(
		core.JSONMember{Key: "stateDir", Value: core.JSONStringValue(state)},
		core.JSONMember{Key: "cacheDir", Value: core.JSONStringValue(cache)},
		core.JSONMember{Key: "hardwareId", Value: core.JSONStringValue(id.String())},
	)).Dump()
}

// Call 分发方法调用并返回 JSON 信封字符串；operation 用于 Cancel(operation)。
func Call(method, argsJSON string, operation int64, emit Emit) string {
	started := core.MonotonicMillis()
	var args core.JSON
	if core.TrimASCII(argsJSON) == "" {
		args = core.JSONObjectValue()
	} else {
		var err error
		args, err = core.ParseJSON(argsJSON)
		if err != nil {
			return ErrorEnvelope(core.WithContext("invalid arguments", err)).Dump()
		}
	}
	value, err := dispatch(method, args, operation, emit)
	elapsed := core.MonotonicMillis() - started
	if err != nil {
		ce := core.ToError(err)
		summary := ce.Full()
		if ce.HasKind(core.ErrorKindCancelled) || ce.HasKind(core.ErrorKindAuthCodeRequired) {
			if len(summary) > 80 {
				summary = summary[:80]
			}
			core.LogInfof("method=%s stopped (%s) after %d ms", method, summary, elapsed)
		} else {
			if len(summary) > 400 {
				summary = summary[:400]
			}
			core.LogWarnf("method=%s failed after %d ms: %s", method, elapsed, summary)
		}
		return ErrorEnvelope(ce).Dump()
	}
	core.LogInfof("method=%s ok in %d ms", method, elapsed)
	return OkEnvelope(value).Dump()
}

// Cancel 取消正在执行的操作；不存在时返回 false。
func Cancel(operation int64) bool {
	operationsMu.Lock()
	target := operations[operation]
	operationsMu.Unlock()
	if target == nil {
		return false
	}
	target.Cancel()
	return true
}

// EnvironmentStatus 返回 Go 运行时、硬件标识、纯 Go SAP/ADI 就绪状态与 FairPlay 授权状态。
func EnvironmentStatus() (core.JSON, error) {
	cfg, err := core.Config()
	if err != nil {
		return core.JSON{}, err
	}
	rtInfo, rtErr := probeRuntime()
	runtimeOK := rtErr == nil && rtInfo.OK
	pureGo := runtimeOK && rtInfo.PureGo
	runtimeInfo := core.JSONObjectValue(
		core.JSONMember{Key: "ok", Value: core.JSONBoolValue(runtimeOK)},
		core.JSONMember{Key: "version", Value: core.JSONStringValue(rtInfo.Version)},
		core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(pureGo)},
	)
	if rtErr != nil {
		runtimeInfo = core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(rtErr).Full())},
		)
	}

	var hardware core.JSON
	if mac, merr := core.HardwareMACAddress(); merr != nil {
		hardware = core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(merr).Full())},
		)
	} else {
		hardware = core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(true)},
			core.JSONMember{Key: "id", Value: core.JSONStringValue(core.HexUpper(mac[:]))},
		)
	}

	var authorization core.JSON
	if available, aerr := fairplay.AuthorizationSavedAvailable(context.Background(), cfg.StateDir); aerr != nil {
		authorization = core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(false)},
			core.JSONMember{Key: "error", Value: core.JSONStringValue(core.ToError(aerr).Full())},
		)
	} else {
		authorization = core.JSONObjectValue(
			core.JSONMember{Key: "ok", Value: core.JSONBoolValue(available)},
		)
	}

	adiProvisioned := adiProvisionedOnDisk(cfg.StateDir)
	providers := core.JSONObjectValue(
		core.JSONMember{
			Key: "sap",
			Value: core.JSONObjectValue(
				core.JSONMember{Key: "ok", Value: core.JSONBoolValue(runtimeOK)},
				core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(pureGo)},
			),
		},
		core.JSONMember{
			Key: "adi",
			Value: core.JSONObjectValue(
				core.JSONMember{Key: "ok", Value: core.JSONBoolValue(runtimeOK)},
				core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(pureGo)},
				core.JSONMember{Key: "provisioned", Value: core.JSONBoolValue(adiProvisioned)},
			),
		},
		core.JSONMember{
			Key: "kbsync",
			Value: core.JSONObjectValue(
				core.JSONMember{Key: "ok", Value: core.JSONBoolValue(runtimeOK)},
				core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(pureGo)},
			),
		},
	)
	return core.JSONObjectValue(
		core.JSONMember{Key: "runtime", Value: runtimeInfo},
		core.JSONMember{Key: "hardware", Value: hardware},
		core.JSONMember{Key: "providers", Value: providers},
		core.JSONMember{Key: "authorization", Value: authorization},
	), nil
}

// PrepareEnvironment 检查 Go 运行时、设备标识与纯 Go SAP/ADI 就绪状态，并在 verifySigner 为真时执行本地 SAP/ADI 检查。
func PrepareEnvironment(ctx context.Context, emit Emit, verifySigner bool) (core.JSON, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := core.Config()
	if err != nil {
		return core.JSON{}, err
	}

	emitStep(emit, "runtime", "running", "Probing runtime")
	rtInfo, err := probeRuntime()
	if err != nil {
		emitStep(emit, "runtime", "failed", core.ToError(err).Full())
		return core.JSON{}, err
	}
	if !rtInfo.OK {
		rerr := core.NewError("runtime probe reported unavailable")
		emitStep(emit, "runtime", "failed", rerr.Error())
		return core.JSON{}, rerr
	}
	emitStep(emit, "runtime", "done", fmt.Sprintf("Runtime %s ready", rtInfo.Version))

	emitStep(emit, "identity", "running", "Reading device identity")
	mac, err := core.HardwareMACAddress()
	if err != nil {
		emitStep(emit, "identity", "failed", core.ToError(err).Full())
		return core.JSON{}, err
	}
	emitStep(emit, "identity", "done", fmt.Sprintf("GUID %s", core.HexUpper(mac[:])))

	if err := core.CheckOp(ctx); err != nil {
		return core.JSON{}, err
	}

	customLoader := currentProviders().AssetLoader
	if customLoader != nil {
		emitStep(emit, "assets", "running", "Loading assets from configured provider")
		stopCh := make(chan struct{})
		var watcherWG sync.WaitGroup
		if emit != nil {
			httpStart := core.BytesReceived()
			watcherWG.Add(1)
			go func() {
				defer watcherWG.Done()
				ticker := time.NewTicker(400 * time.Millisecond)
				defer ticker.Stop()
				for {
					fetched := core.BytesReceived() - httpStart
					emit(core.JSONObjectValue(
						core.JSONMember{Key: "type", Value: core.JSONStringValue("transfer")},
						core.JSONMember{Key: "id", Value: core.JSONStringValue("assets")},
						core.JSONMember{Key: "bytes", Value: core.JSONUIntValue(fetched)},
					))
					select {
					case <-stopCh:
						return
					case <-ticker.C:
					}
				}
			}()
		}
		total, lerr := customLoader(ctx)
		close(stopCh)
		watcherWG.Wait()
		if lerr != nil {
			emitStep(emit, "assets", "failed", core.ToError(lerr).Full())
			return core.JSON{}, lerr
		}
		if total > 0 {
			emitStep(emit, "assets", "done", fmt.Sprintf("Configured asset loader returned %.1f MB", float64(total)/1048576.0))
		} else {
			emitStep(emit, "assets", "done", "Configured asset loader returned 0 B")
		}
	} else {
		emitStep(emit, "providers", "done", "Pure-Go SAP, ADI and KBSync providers built in (no external assets required)")
	}

	signerDetail := core.JSONNullValue()
	if verifySigner {
		if err := core.CheckOp(ctx); err != nil {
			return core.JSON{}, err
		}
		emitStep(emit, "signer", "running", "Establishing Apple SAP & ADI signing session (local check)")
		sapConfig, serr := store.FetchSapConfig()
		if serr != nil {
			serr = core.WithContext("load Store SAP configuration", serr)
			emitStep(emit, "signer", "failed", core.ToError(serr).Full())
			return core.JSON{}, serr
		}
		started := core.MonotonicMillis()
		signer, serr := openSapSession(sapConfig, mac)
		if serr != nil {
			serr = core.WithContext("initialize SAP action signer", serr)
			emitStep(emit, "signer", "failed", core.ToError(serr).Full())
			return core.JSON{}, serr
		}
		sig, signErr := signer.Sign([]byte("ipadownload-environment-check"))
		closeErr := signer.Close()
		if signErr != nil {
			emitStep(emit, "signer", "failed", core.ToError(signErr).Full())
			return core.JSON{}, signErr
		}
		if closeErr != nil {
			emitStep(emit, "signer", "failed", core.ToError(closeErr).Full())
			return core.JSON{}, closeErr
		}
		machine, aerr := openAdiProvider(cfg.StateDir)
		if aerr != nil {
			aerr = core.WithContext("initialize Store ADI runtime", aerr)
			emitStep(emit, "signer", "failed", core.ToError(aerr).Full())
			return core.JSON{}, aerr
		}
		hdrs, herr := machine.Headers()
		if herr != nil {
			herr = core.WithContext("read Store ADI headers", herr)
			emitStep(emit, "signer", "failed", core.ToError(herr).Full())
			return core.JSON{}, herr
		}
		provisioned := hdrs != nil
		millis := core.MonotonicMillis() - started
		signerDetail = core.JSONObjectValue(
			core.JSONMember{Key: "version", Value: core.JSONUIntValue(uint64(sapConfig.Version))},
			core.JSONMember{Key: "signatureBytes", Value: core.JSONUIntValue(uint64(len(sig)))},
			core.JSONMember{Key: "authEndpoint", Value: core.JSONStringValue(sapConfig.AuthEndpoint.String())},
			core.JSONMember{Key: "adiProvisioned", Value: core.JSONBoolValue(provisioned)},
			core.JSONMember{Key: "localOnly", Value: core.JSONBoolValue(true)},
			core.JSONMember{Key: "millis", Value: core.JSONIntValue(millis)},
		)
		switch {
		case provisioned:
			emitStep(emit, "signer", "done", fmt.Sprintf("SAP v%d local sign check passed; ADI headers available (%d ms; no server validation)", sapConfig.Version, millis))
		default:
			emitStep(emit, "signer", "done", fmt.Sprintf("SAP v%d local sign check passed; ADI headers not provisioned (%d ms; no server validation)", sapConfig.Version, millis))
		}
	} else {
		emitStep(emit, "signer", "skipped", "Skipped SAP/ADI session check (--no-verify); runtime, identity and providers were still checked")
	}

	return core.JSONObjectValue(
		core.JSONMember{Key: "runtime", Value: core.JSONStringValue(rtInfo.Version)},
		core.JSONMember{Key: "pureGo", Value: core.JSONBoolValue(rtInfo.PureGo)},
		core.JSONMember{Key: "hardwareId", Value: core.JSONStringValue(core.HexUpper(mac[:]))},
		core.JSONMember{Key: "signer", Value: signerDetail},
	), nil
}
