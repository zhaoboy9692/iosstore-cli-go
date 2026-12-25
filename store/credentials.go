package store

import (
	"fmt"
	"io"
	"os"
	"strings"

	"iosstore/core"
)

const (
	// AccountKey 是账户凭据项键名。
	AccountKey = "account"
	// KbsyncCacheKey 是 KBSync 缓存项键名。
	KbsyncCacheKey = "kbsync-v1"

	credNonceBytes   = 12
	credTagBytes     = 16
	credMaxItemBytes = 1024 * 1024
	credKeyLabel     = "ipaengine credential store"
)

// CredentialStore 抽象加密凭据存储后端。
type CredentialStore interface {
	Get(key string) ([]byte, bool, error)
	Set(key string, data []byte) error
	Remove(key string) (bool, error)
}

// FileCredentials 使用 AES-256-GCM 密封保存凭据文件：nonce(12) || ciphertext || tag(16)，AAD=key。
type FileCredentials struct {
	directory string
	key       []byte
}

// NewFileCredentials 创建文件凭据存储实例。
func NewFileCredentials(directory, secret string) (*FileCredentials, error) {
	if secret == "" {
		return nil, core.NewError("credential secret must not be empty")
	}
	meta, err := core.StatFile(directory)
	if err != nil || meta == nil || !meta.IsDir() {
		return nil, core.Errorf("credential directory %s does not exist", directory)
	}
	key, err := core.HKDFSHA256([]byte(secret), nil, []byte(credKeyLabel), 32)
	if err != nil {
		return nil, err
	}
	return &FileCredentials{directory: directory, key: key}, nil
}

// Close 清零内存中的派生密钥。
func (fc *FileCredentials) Close() {
	if fc != nil && fc.key != nil {
		core.SecureZero(fc.key)
		fc.key = nil
	}
}

func (fc *FileCredentials) pathFor(key string) (string, error) {
	valid := key != ""
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			valid = false
			break
		}
	}
	if !valid {
		return "", core.NewError("invalid credential item name")
	}
	return core.PathJoin(fc.directory, key), nil
}

// Get 读取并解密指定键；不存在或认证失败返回 (nil, false, nil)。
func (fc *FileCredentials) Get(key string) ([]byte, bool, error) {
	p, err := fc.pathFor(key)
	if err != nil {
		return nil, false, err
	}
	f, err := openNoFollowReadOnly(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, core.IOError("open "+p, err).Context("read credential item " + key)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, core.IOError("stat "+p, err).Context("read credential item " + key)
	}
	if !fi.Mode().IsRegular() || fi.Size() > credMaxItemBytes {
		return nil, false, nil
	}
	sealed, err := io.ReadAll(io.LimitReader(f, credMaxItemBytes+1))
	if err != nil {
		return nil, false, core.IOError("read credential item", err)
	}
	if len(sealed) < credNonceBytes+credTagBytes {
		return nil, false, nil
	}
	nonce := sealed[:credNonceBytes]
	body := sealed[credNonceBytes:]
	plain, err := core.AESGCMDecrypt(fc.key, nonce, body, []byte(key))
	if err != nil {
		return nil, false, nil
	}
	return plain, true, nil
}

// Set 加密并原子写入指定键。
func (fc *FileCredentials) Set(key string, data []byte) error {
	p, err := fc.pathFor(key)
	if err != nil {
		return err
	}
	nonce, err := core.RandomBytes(credNonceBytes)
	if err != nil {
		return err
	}
	ct, err := core.AESGCMEncrypt(fc.key, nonce, data, []byte(key))
	if err != nil {
		return err
	}
	sealed := make([]byte, 0, len(nonce)+len(ct))
	sealed = append(sealed, nonce...)
	sealed = append(sealed, ct...)
	if err := core.WriteFileAtomic(p, sealed, 0o600); err != nil {
		return core.ToError(err).Context("publish credential item")
	}
	return nil
}

// Remove 删除指定键，返回是否实际删除了文件。
func (fc *FileCredentials) Remove(key string) (bool, error) {
	p, err := fc.pathFor(key)
	if err != nil {
		return false, err
	}
	removed, err := core.RemoveFile(p)
	if err != nil {
		return false, core.ToError(err).Context("remove credential item")
	}
	return removed, nil
}

// --- Account 序列化 ---

// WipeAccount 清零账户中的敏感字段。
func WipeAccount(a *Account) {
	if a == nil {
		return
	}
	for _, field := range []*string{
		&a.Email,
		&a.PasswordToken,
		&a.DirectoryServicesID,
		&a.Name,
		&a.StoreFront,
		&a.Password,
		&a.Pod,
	} {
		b := []byte(*field)
		core.SecureZero(b)
		*field = ""
	}
}

// EncodeAccount 将账户编码为 JSON（省略空字符串字段）。
func EncodeAccount(a Account) string {
	var b strings.Builder
	b.WriteByte('{')
	first := true
	writeField := func(name, val string) {
		if val == "" {
			return
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(core.JSONQuote(name))
		b.WriteByte(':')
		b.WriteString(core.JSONQuote(val))
	}
	writeField("email", a.Email)
	writeField("passwordToken", a.PasswordToken)
	writeField("directoryServicesIdentifier", a.DirectoryServicesID)
	writeField("name", a.Name)
	writeField("storeFront", a.StoreFront)
	writeField("password", a.Password)
	writeField("pod", a.Pod)
	b.WriteByte('}')
	return b.String()
}

// DecodeAccount 解析账户 JSON。
func DecodeAccount(data []byte) (Account, error) {
	val, err := core.ParseJSON(string(data))
	if err != nil {
		return Account{}, core.ToError(err).Context("failed to decode account JSON")
	}
	if _, err := JSONObjectMap(val); err != nil {
		return Account{}, core.ToError(err).Context("failed to decode account JSON")
	}
	text := func(key string) (string, error) {
		f, ok := jsonGet(val, key)
		if !ok {
			return "", nil
		}
		s, ok := f.AsString()
		if !ok {
			return "", invalidTypeErr(JSONTypeName(f), "a string")
		}
		return s, nil
	}
	var a Account
	for _, item := range []struct {
		key string
		dst *string
	}{
		{"email", &a.Email},
		{"passwordToken", &a.PasswordToken},
		{"directoryServicesIdentifier", &a.DirectoryServicesID},
		{"name", &a.Name},
		{"storeFront", &a.StoreFront},
		{"password", &a.Password},
		{"pod", &a.Pod},
	} {
		s, err := text(item.key)
		if err != nil {
			return Account{}, core.ToError(err).Context("failed to decode account JSON")
		}
		*item.dst = s
	}
	return a, nil
}

// AccountStore 封装账户与 KBSync 缓存的凭据读写。
type AccountStore struct {
	credentials CredentialStore
}

// NewAccountStore 创建 AccountStore。
func NewAccountStore(creds CredentialStore) *AccountStore {
	return &AccountStore{credentials: creds}
}

// Credentials 返回底层 CredentialStore。
func (s *AccountStore) Credentials() CredentialStore { return s.credentials }

// Load 加载账户，不存在时返回 ErrorKindAccountNotFound。
func (s *AccountStore) Load() (Account, error) {
	a, ok, err := s.LoadOptional()
	if err != nil {
		return Account{}, err
	}
	if !ok {
		return Account{}, core.NewErrorKind(core.ErrorKindAccountNotFound, "account not found in keychain")
	}
	return a, nil
}

// LoadOptional 加载账户，不存在时返回 (Account{}, false, nil)。
func (s *AccountStore) LoadOptional() (Account, bool, error) {
	data, ok, err := s.credentials.Get(AccountKey)
	if err != nil || !ok {
		return Account{}, false, err
	}
	defer core.SecureZero(data)
	a, err := DecodeAccount(data)
	if err != nil {
		return Account{}, false, err
	}
	return a, true, nil
}

// Save 保存账户到凭据存储。
func (s *AccountStore) Save(a Account) error {
	encoded := []byte(EncodeAccount(a))
	defer core.SecureZero(encoded)
	return s.credentials.Set(AccountKey, encoded)
}

// Revoke 移除账户和 KBSync 缓存。
func (s *AccountStore) Revoke() error {
	var accountErr *core.Error
	var cacheErr *core.Error

	removed, err := s.credentials.Remove(AccountKey)
	if err != nil {
		accountErr = core.ToError(err).Context("failed to remove account from keychain")
	} else if !removed {
		accountErr = core.NewErrorKind(core.ErrorKindAccountNotFound, "account not found in keychain")
	}

	if _, err := s.credentials.Remove(KbsyncCacheKey); err != nil {
		cacheErr = core.ToError(err).Context("failed to remove kbsync cache from keychain")
	}

	if accountErr != nil && cacheErr != nil {
		combined := core.NewError(fmt.Sprintf("%s; %s", accountErr.Full(), cacheErr.Full()))
		if accountErr.HasKind(core.ErrorKindAccountNotFound) {
			combined.With(core.ErrorKindAccountNotFound)
		}
		return combined
	}
	if accountErr != nil {
		return accountErr
	}
	if cacheErr != nil {
		return cacheErr
	}
	return nil
}
