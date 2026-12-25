package store

import (
	"context"
	"strings"
	"sync"

	"iosstore/core"
)

// Account 表示已登录的 App Store 账户信息。
type Account struct {
	Email               string
	PasswordToken       string
	DirectoryServicesID string
	Name                string
	StoreFront          string
	Password            string
	Pod                 string
}

// AccountJSON 序列化为按键排序的账户信息 JSON。
func AccountJSON(account Account) core.JSON {
	var countryVal core.JSON
	if c, ok := CountryCodeFromStorefront(account.StoreFront); ok {
		countryVal = core.JSONStringValue(c)
	} else {
		countryVal = core.JSONNullValue()
	}
	out := core.JSONObjectValue(
		core.JSONMember{Key: "email", Value: core.JSONStringValue(account.Email)},
		core.JSONMember{Key: "name", Value: core.JSONStringValue(account.Name)},
		core.JSONMember{Key: "directoryServicesId", Value: core.JSONStringValue(account.DirectoryServicesID)},
		core.JSONMember{Key: "storeFront", Value: core.JSONStringValue(account.StoreFront)},
		core.JSONMember{Key: "country", Value: countryVal},
		core.JSONMember{Key: "pod", Value: core.JSONStringValue(account.Pod)},
	)
	out.SortAllObjects()
	return out
}

// ApplicationContext 封装引擎状态目录与加密凭据存储。
type ApplicationContext struct {
	StateDirectory string
	Credentials    CredentialStore
}

// Accounts 返回账户存储包装器。
func (c ApplicationContext) Accounts() *AccountStore {
	return NewAccountStore(c.Credentials)
}

// CurrentApplicationContext 从全局 core.Config() 构造 ApplicationContext。
func CurrentApplicationContext() (ApplicationContext, error) {
	cfg, err := core.Config()
	if err != nil {
		return ApplicationContext{}, err
	}
	if cfg.Passphrase == "" {
		return ApplicationContext{}, core.NewErrorKind(core.ErrorKindCredentialUnlockRequired, "unlock encrypted credential storage to continue")
	}
	creds, err := NewFileCredentials(cfg.StateDir, cfg.Passphrase)
	if err != nil {
		return ApplicationContext{}, core.ToError(err).Context("open encrypted credential store")
	}
	return ApplicationContext{
		StateDirectory: cfg.StateDir,
		Credentials:    creds,
	}, nil
}

var refreshMu sync.Mutex

// NewAccountChangedError 构造 ErrorKindAccountChanged 错误。
func NewAccountChangedError() *core.Error {
	return core.NewErrorKind(core.ErrorKindAccountChanged, "the account changed; reload it and review the operation before retrying")
}

// SameAccountIdentity 比较两个账户是否属于同一身份（DSID + 忽略大小写邮箱 + StoreFront）。
func SameAccountIdentity(left, right Account) bool {
	return left.DirectoryServicesID == right.DirectoryServicesID &&
		core.IEquals(left.Email, right.Email) &&
		left.StoreFront == right.StoreFront
}

// RequireSameIdentity 在活动操作下校验刷新前后账户身份一致。
func RequireSameIdentity(ctx context.Context, before, after Account) error {
	if core.OperationFromContext(ctx) != nil && !SameAccountIdentity(before, after) {
		return NewAccountChangedError()
	}
	return nil
}

// LoginNative 在指定应用上下文下执行原生登录。
func LoginNative(ctx context.Context, appCtx ApplicationContext, input LoginInput) (Account, error) {
	_ = core.EnterStage(ctx, core.StagePreparing)
	backend, err := OpenNativeAuthenticationBackend(appCtx.StateDirectory)
	if err != nil {
		return Account{}, err
	}
	_ = core.EnterStage(ctx, core.StageAuthenticating)
	return LoginWithBackend(ctx, backend, appCtx.Accounts(), input)
}

// RefreshWith 在 REFRESH_LOCK 保护下复用已轮换令牌或重新登录，并校验身份未变。
func RefreshWith(ctx context.Context, accounts *AccountStore, account Account, performLogin func() (Account, error)) (Account, error) {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	if err := core.CheckOp(ctx); err != nil {
		return Account{}, err
	}
	if cur, ok, err := accounts.LoadOptional(); err == nil && ok {
		if err := RequireSameIdentity(ctx, account, cur); err != nil {
			return Account{}, err
		}
		if SameAccountIdentity(account, cur) && cur.PasswordToken != "" && cur.PasswordToken != account.PasswordToken {
			return cur, nil
		}
	}
	refreshed, err := performLogin()
	if err != nil {
		return Account{}, err
	}
	if err := RequireSameIdentity(ctx, account, refreshed); err != nil {
		return Account{}, err
	}
	return refreshed, nil
}

// Refresh 刷新指定账户令牌。
func Refresh(ctx context.Context, appCtx ApplicationContext, account Account) (Account, error) {
	return RefreshWith(ctx, appCtx.Accounts(), account, func() (Account, error) {
		return LoginNative(ctx, appCtx, LoginInput{Email: account.Email, Password: account.Password})
	})
}

// AppIdentity 表示应用查询标识。
type AppIdentity struct {
	AppID            *int64
	BundleIdentifier string
	Platform         *Platform
}

// Validate 校验至少指定了 app ID 或 bundle identifier。
func (id AppIdentity) Validate() error {
	if (id.AppID == nil || *id.AppID <= 0) && id.BundleIdentifier == "" {
		return core.NewError("either the app ID or the bundle identifier must be specified")
	}
	return nil
}

// Resolve 解析为完整 App（若指定 bundle ID 则调用 lookup）。
func (id AppIdentity) Resolve(ctx context.Context, account Account) (App, error) {
	if err := id.Validate(); err != nil {
		return App{}, err
	}
	_ = core.EnterStage(ctx, core.StageMetadata)
	if id.BundleIdentifier != "" {
		country, err := StorefrontCountry(account.StoreFront)
		if err != nil {
			return App{}, err
		}
		return LookupForAccount(NewCatalogClient(), nil, id.BundleIdentifier, country, id.Platform)
	}
	if id.AppID == nil {
		return App{}, core.NewError("app ID is required")
	}
	return App{ID: *id.AppID}, nil
}

// RetryDownload 最多尝试 3 次：令牌过期自动刷新，缺失许可且允许购买时自动触发购买。
func RetryDownload[T any](ctx context.Context, account *Account, acquireLicense bool, refreshFn func(Account) (Account, error), attempt func(Account, *bool, *bool) (T, error)) (T, bool, error) {
	var zero T
	purchaseRequired := false
	purchased := false
	tokenExpired := false
	for i := 0; i < 3; i++ {
		if err := core.CheckOp(ctx); err != nil {
			return zero, false, err
		}
		if tokenExpired {
			refreshed, err := refreshFn(*account)
			if err != nil {
				return zero, false, err
			}
			*account = refreshed
		}
		out, err := attempt(*account, &purchaseRequired, &purchased)
		if err == nil {
			return out, purchased, nil
		}
		if i >= 2 {
			return zero, false, err
		}
		ce := core.ToError(err)
		if ce.HasKind(core.ErrorKindPasswordTokenExpired) {
			tokenExpired = true
		} else if acquireLicense && ce.HasKind(core.ErrorKindLicenseRequired) {
			purchaseRequired = true
			tokenExpired = false
		} else {
			return zero, false, err
		}
	}
	return zero, false, core.NewError("download retry loop always returns on its final attempt")
}

// --- 顶层 Store API ---

// DownloadRequest 表示顶层下载请求参数。
type DownloadRequest struct {
	AppID             int64
	BundleID          string
	ExternalVersionID string
	OutputDir         string
	Purchase          bool
}

// DownloadResult 表示顶层下载结果。
type DownloadResult struct {
	Output    string
	Purchased bool
}

func iphoneIdentity(appID int64, bundleID string) AppIdentity {
	p := PlatformIPhone
	id := AppIdentity{BundleIdentifier: bundleID, Platform: &p}
	if appID > 0 {
		v := appID
		id.AppID = &v
	}
	return id
}

func withAccount[B any, T any](ctx context.Context, appCtx ApplicationContext, prepare func() (B, error), work func(B, Account) (T, error)) (T, error) {
	var zero T
	account, err := appCtx.Accounts().Load()
	if err != nil {
		return zero, err
	}
	backend, err := prepare()
	if err != nil {
		return zero, err
	}
	out, err := work(backend, account)
	if err == nil {
		return out, nil
	}
	if !core.ToError(err).HasKind(core.ErrorKindPasswordTokenExpired) {
		return zero, err
	}
	account, err = Refresh(ctx, appCtx, account)
	if err != nil {
		return zero, err
	}
	if err := core.CheckOp(ctx); err != nil {
		return zero, err
	}
	return work(backend, account)
}

// Login 使用全局配置登录 App Store。
func Login(ctx context.Context, email, password, code string) (Account, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return Account{}, err
	}
	return LoginNative(ctx, appCtx, LoginInput{
		Email:    TrimUnicode(email),
		Password: password,
		AuthCode: TrimUnicode(code),
	})
}

// LoadAccount 读取当前已保存账户。
func LoadAccount() (Account, bool, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return Account{}, false, err
	}
	return appCtx.Accounts().LoadOptional()
}

// Logout 注销保存的账户并删除 Cookie Jar 文件。
func Logout() error {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return err
	}
	if err := appCtx.Accounts().Revoke(); err != nil {
		if !strings.Contains(core.ToError(err).Message(), "not found") {
			return err
		}
	}
	_, _ = core.RemoveFile(core.PathJoin(appCtx.StateDirectory, CookieJarFileName))
	return nil
}

// Purchase 购买免费应用（已拥有返回 true）。
func Purchase(ctx context.Context, appID int64, bundleID string) (bool, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return false, err
	}
	id := iphoneIdentity(appID, bundleID)
	if err := id.Validate(); err != nil {
		return false, err
	}
	return withAccount(ctx, appCtx,
		func() (*NativePurchaseBackend, error) { return OpenNativePurchaseBackend(appCtx.StateDirectory) },
		func(backend *NativePurchaseBackend, account Account) (bool, error) {
			app, err := id.Resolve(ctx, account)
			if err != nil {
				return false, err
			}
			_ = core.EnterStage(ctx, core.StageLicensing)
			if err := PurchaseFreeApp(backend, account, app, id.Platform); err != nil {
				if core.ToError(err).HasKind(core.ErrorKindLicenseAlreadyExists) {
					return true, nil
				}
				return false, err
			}
			return false, nil
		})
}

// Purchases 分页查询已购 iPhone 应用列表。
func Purchases(ctx context.Context, page, limit int) (core.JSON, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return core.JSON{}, err
	}
	if page <= 0 || limit <= 0 || limit > OwnedMaxLimit {
		return core.JSON{}, core.Errorf("page must be positive and max results must be between 1 and %d", OwnedMaxLimit)
	}
	_ = core.EnterStage(ctx, core.StageMetadata)
	p := PlatformIPhone
	out, err := withAccount(ctx, appCtx,
		func() (*NativeOwnedBackend, error) { return OpenNativeOwnedBackend(appCtx.StateDirectory) },
		func(backend *NativeOwnedBackend, account Account) (OwnedAppsOutput, error) {
			return OwnedApps(backend, account, page, limit, &p)
		})
	if err != nil {
		return core.JSON{}, err
	}
	j := OwnedAppsJSON(out)
	j.SortAllObjects()
	return j, nil
}

// Versions 查询应用的历史外部版本列表。
func Versions(ctx context.Context, appID int64, bundleID string) (core.JSON, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return core.JSON{}, err
	}
	id := iphoneIdentity(appID, bundleID)
	if err := id.Validate(); err != nil {
		return core.JSON{}, err
	}
	type backends struct {
		client  *DownloadProductClient
		catalog *CatalogClient
	}
	out, err := withAccount(ctx, appCtx,
		func() (backends, error) {
			c, err := OpenDownloadProductClient(appCtx.StateDirectory, appCtx.Credentials)
			if err != nil {
				return backends{}, err
			}
			return backends{client: c, catalog: NewCatalogClient()}, nil
		},
		func(b backends, account Account) (ListVersionsOutput, error) {
			app, err := id.Resolve(ctx, account)
			if err != nil {
				return ListVersionsOutput{}, err
			}
			p := PlatformIPhone
			if id.Platform != nil {
				p = *id.Platform
			}
			return b.client.ListVersions(b.catalog, account, app, p)
		})
	if err != nil {
		return core.JSON{}, err
	}
	j := ListVersionsJSON(out)
	j.SortAllObjects()
	return j, nil
}

// VersionMetadataAPI 查询指定版本的展示版本号与发布日期。
func VersionMetadataAPI(ctx context.Context, appID int64, bundleID, versionID string) (core.JSON, error) {
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return core.JSON{}, err
	}
	id := iphoneIdentity(appID, bundleID)
	if err := id.Validate(); err != nil {
		return core.JSON{}, err
	}
	if versionID == "" {
		return core.JSON{}, core.NewError("an external version ID is required")
	}
	meta, err := withAccount(ctx, appCtx,
		func() (*DownloadProductClient, error) {
			return OpenDownloadProductClient(appCtx.StateDirectory, appCtx.Credentials)
		},
		func(c *DownloadProductClient, account Account) (VersionMetadata, error) {
			app, err := id.Resolve(ctx, account)
			if err != nil {
				return VersionMetadata{}, err
			}
			return c.GetVersionMetadata(account, app, versionID, id.Platform)
		})
	if err != nil {
		return core.JSON{}, err
	}
	return VersionMetadataJSON(meta), nil
}

func transferIdentityFor(account Account, req DownloadRequest) string {
	var appIDVal, bundleVal core.JSON
	if req.AppID > 0 {
		appIDVal = core.JSONIntValue(req.AppID)
	} else {
		appIDVal = core.JSONNullValue()
	}
	if req.BundleID != "" {
		bundleVal = core.JSONStringValue(req.BundleID)
	} else {
		bundleVal = core.JSONNullValue()
	}
	tuple := core.JSONArrayValue(
		core.JSONStringValue(account.DirectoryServicesID),
		core.JSONStringValue(core.LowerASCII(account.Email)),
		core.JSONStringValue(account.StoreFront),
		appIDVal,
		bundleVal,
		core.JSONStringValue(PlatformIPhone.Name()),
		core.JSONStringValue(req.ExternalVersionID),
	)
	encoded := []byte(tuple.Dump())
	defer core.SecureZero(encoded)
	return core.SHA256Hex(encoded)
}

func downloadInner(ctx context.Context, appCtx ApplicationContext, req DownloadRequest) (DownloadResult, error) {
	_ = core.EnterStage(ctx, core.StagePreparing)
	if req.AppID <= 0 && req.BundleID == "" {
		return DownloadResult{}, core.NewError("either the app ID or the bundle identifier must be specified")
	}
	p := PlatformIPhone
	account, err := appCtx.Accounts().Load()
	if err != nil {
		return DownloadResult{}, err
	}
	_ = core.EnterStage(ctx, core.StageMetadata)
	client, err := OpenDownloadProductClient(appCtx.StateDirectory, appCtx.Credentials)
	if err != nil {
		return DownloadResult{}, err
	}
	catalog := NewCatalogClient()
	notInStorefront := false
	outPath, purchased, err := RetryDownload(ctx, &account, req.Purchase,
		func(cur Account) (Account, error) { return Refresh(ctx, appCtx, cur) },
		func(cur Account, purchaseReq, didPurchase *bool) (string, error) {
			app := App{ID: req.AppID, BundleID: req.BundleID}
			country, err := StorefrontCountry(cur.StoreFront)
			if err != nil {
				return "", err
			}
			missingInRegion := false
			var lookedUp App
			if req.BundleID != "" {
				lookedUp, err = catalog.Lookup(nil, req.BundleID, country, &p)
			} else {
				idCopy := app.ID
				lookedUp, err = catalog.Lookup(&idCopy, "", country, &p)
			}
			if err == nil {
				app = lookedUp
			} else if app.ID > 0 && core.ToError(err).HasKind(core.ErrorKindAppNotFound) {
				missingInRegion = true
			} else {
				return "", err
			}
			notInStorefront = missingInRegion
			if err := core.CheckOp(ctx); err != nil {
				return "", err
			}
			if *purchaseReq {
				_ = core.EnterStage(ctx, core.StageLicensing)
				pb, err := OpenNativePurchaseBackend(appCtx.StateDirectory)
				if err != nil {
					return "", err
				}
				if err := PurchaseFreeApp(pb, cur, app, &p); err != nil {
					ce := core.ToError(err)
					if ce.HasKind(core.ErrorKindLicenseAlreadyExists) {
						// already licensed
					} else if missingInRegion && ce.HasKind(core.ErrorKindStorePurchaseError) {
						return "", AddAccountRegionUnavailable(ce, country)
					} else {
						return "", ce
					}
				}
				*purchaseReq = false
				*didPurchase = true
			}
			_ = core.EnterStage(ctx, core.StageDownloading)
			dest, err := client.DownloadIPA(ctx, catalog, cur, app, req.ExternalVersionID, p, req.OutputDir)
			if err != nil {
				ce := core.ToError(err)
				if missingInRegion && ce.HasKind(core.ErrorKindStoreDownloadError) {
					AddAccountRegionUnavailable(ce, country)
				}
				return "", ce
			}
			return dest, nil
		})
	if err != nil {
		ce := core.ToError(err)
		if notInStorefront && ce.HasKind(core.ErrorKindLicenseRequired) {
			if country, ok := CountryCodeFromStorefront(account.StoreFront); ok {
				AddAccountRegionUnavailable(ce, country)
			}
		}
		return DownloadResult{}, ce
	}
	return DownloadResult{Output: outPath, Purchased: purchased}, nil
}

// Download 执行完整的应用下载流程（含断点续传身份绑定）。
func Download(ctx context.Context, req DownloadRequest) (DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	appCtx, err := CurrentApplicationContext()
	if err != nil {
		return DownloadResult{}, err
	}
	id := iphoneIdentity(req.AppID, req.BundleID)
	if err := id.Validate(); err != nil {
		return DownloadResult{}, err
	}
	if op := core.OperationFromContext(ctx); op != nil {
		account, err := appCtx.Accounts().Load()
		if err != nil {
			return DownloadResult{}, err
		}
		identityHash := transferIdentityFor(account, req)
		WipeAccount(&account)
		ctx = core.WithOperation(ctx, op.WithTransferIdentity(identityHash))
	}
	return downloadInner(ctx, appCtx, req)
}

// FetchSapConfig 从 Apple URL bag 拉取当前环境的 SAP 配置。
func FetchSapConfig() (core.SapConfig, error) {
	cfg, err := core.Config()
	if err != nil {
		return core.SapConfig{}, err
	}
	backend, err := OpenNativeAuthenticationBackend(cfg.StateDir)
	if err != nil {
		return core.SapConfig{}, err
	}
	return backend.SapConfig()
}
