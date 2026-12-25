package core

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// --- POSIX 路径辅助 ---

func PathJoin(base, name string) string {
	if base == "" {
		return name
	}
	if name != "" && name[0] == '/' {
		return name
	}
	if base[len(base)-1] == '/' {
		return base + name
	}
	return base + "/" + name
}

func PathParent(p string) string {
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	slash := strings.LastIndexByte(p, '/')
	if slash < 0 {
		return "."
	}
	if slash == 0 {
		return "/"
	}
	return p[:slash]
}

func PathFileName(p string) string {
	for len(p) > 1 && p[len(p)-1] == '/' {
		p = p[:len(p)-1]
	}
	slash := strings.LastIndexByte(p, '/')
	if slash < 0 {
		return p
	}
	return p[slash+1:]
}

func PathExtension(p string) string {
	name := PathFileName(p)
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 {
		return ""
	}
	return name[dot+1:]
}

func PathWithExtension(p, ext string) string {
	name := PathFileName(p)
	dir := ""
	if len(p) > len(name) {
		dir = p[:len(p)-len(name)]
	}
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		name = name[:dot]
	}
	if ext != "" {
		name += "." + ext
	}
	return dir + name
}

func PathIsAbsolute(p string) bool {
	return len(p) > 0 && p[0] == '/'
}

func PathAbsolute(p string) (string, error) {
	if PathIsAbsolute(p) {
		return p, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", IOError("read current directory", err)
	}
	return PathJoin(wd, p), nil
}

func PathCanonicalize(p string) (string, error) {
	res, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", IOError("resolve "+p, err)
	}
	return filepath.Abs(res)
}

// --- 元数据 ---

type FileMetadata struct {
	Size  uint64
	Mode  os.FileMode
	UID   uint32
	Nlink uint64
	Dev   uint64
	Ino   uint64
	Mtime int64
}

func (m FileMetadata) IsFile() bool    { return m.Mode.IsRegular() }
func (m FileMetadata) IsDir() bool     { return m.Mode.IsDir() }
func (m FileMetadata) IsSymlink() bool { return m.Mode&os.ModeSymlink != 0 }

func metadataFromFileInfo(fi os.FileInfo) FileMetadata {
	m := FileMetadata{
		Size:  uint64(fi.Size()),
		Mode:  fi.Mode(),
		Mtime: fi.ModTime().Unix(),
	}
	fillSysMetadata(fi, &m)
	return m
}

func StatFile(p string) (*FileMetadata, error) {
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil
		}
		return nil, IOError("inspect "+p, err)
	}
	m := metadataFromFileInfo(fi)
	return &m, nil
}

func LstatFile(p string) (*FileMetadata, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil
		}
		return nil, IOError("inspect "+p, err)
	}
	m := metadataFromFileInfo(fi)
	return &m, nil
}

func FileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// --- 读写文件 ---

func ReadFileLimit(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, IOError("open "+p, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, IOError("inspect "+p, err)
	}
	if limit >= 0 && fi.Size() > limit {
		return nil, Errorf("%s exceeds its %d byte limit", p, limit)
	}
	return ReadToEndLimit(f, limit)
}

func ReadTextLimit(p string, limit int64) (string, error) {
	b, err := ReadFileLimit(p, limit)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func WriteFileMode(p string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return IOError("open "+p, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return IOError("write "+p, err)
	}
	if err := f.Close(); err != nil {
		return IOError("close "+p, err)
	}
	return nil
}

func WriteFileAtomic(p string, data []byte, mode os.FileMode) error {
	tmp, err := CreateTempFileIn(PathParent(p), ".tmp")
	if err != nil {
		return err
	}
	defer tmp.Close()
	if _, err := tmp.File().Write(data); err != nil {
		return IOError("write file", err)
	}
	if err := tmp.File().Sync(); err != nil {
		return IOError("sync file", err)
	}
	if err := tmp.File().Chmod(mode); err != nil {
		return IOError("set file permissions", err)
	}
	return tmp.Persist(p)
}

// --- 目录与文件操作 ---

func CreateDir(p string, mode os.FileMode) (bool, error) {
	err := os.Mkdir(p, mode)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrExist) {
		meta, serr := StatFile(p)
		if serr == nil && meta != nil && meta.IsDir() {
			return false, nil
		}
	}
	return false, IOError("create directory "+p, err)
}

func CreateDirAll(p string, mode os.FileMode) error {
	if p == "" {
		return nil
	}
	meta, err := StatFile(p)
	if err != nil {
		return err
	}
	if meta != nil {
		if meta.IsDir() {
			return nil
		}
		return IOErrorCode("create directory "+p, syscall.EEXIST)
	}
	if err := os.MkdirAll(p, mode); err != nil {
		return IOError("create directory "+p, err)
	}
	return nil
}

func SetPermissions(p string, mode os.FileMode) error {
	if err := os.Chmod(p, mode); err != nil {
		return IOError("set permissions of "+p, err)
	}
	return nil
}

func RemoveFile(p string) (bool, error) {
	err := os.Remove(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, IOError("remove "+p, err)
}

func RemoveDirAll(p string) error {
	if err := os.RemoveAll(p); err != nil {
		return IOError("remove "+p, err)
	}
	return nil
}

func RenameFile(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return IOError("rename "+from+" to "+to, err)
	}
	return nil
}

// RenameNoReplace 原子发布且不覆盖已有目标；若目标已存在则返回 ErrorKindIo + EEXIST。
// 说明：纯 Go 标准库下在 macOS/Linux 宿主采用 os.Link + os.Remove 实现原子不覆盖语义。
// 若未来在 Android SELinux（禁止 link(2)）下部署，需由平台层替换为 SYS_renameat2(RENAME_NOREPLACE)。
func RenameNoReplace(from, to string) error {
	if err := os.Link(from, to); err != nil {
		return IOError("publish "+to, err)
	}
	if err := os.Remove(from); err != nil {
		return IOError("remove "+from, err)
	}
	return nil
}

func ListDir(p string) ([]string, error) {
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, IOError("read directory "+p, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// --- FileRandomAccess ---

type FileRandomAccess struct {
	file *os.File
	size uint64
}

func OpenFileRandomAccess(p string) (*FileRandomAccess, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, IOError("open "+p, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, IOError("inspect "+p, err)
	}
	return &FileRandomAccess{file: f, size: uint64(fi.Size())}, nil
}

func (f *FileRandomAccess) Size() uint64 { return f.size }

func (f *FileRandomAccess) ReadAt(offset uint64, buf []byte) (int, error) {
	if offset >= f.size {
		return 0, io.EOF
	}
	if rem := f.size - offset; rem < uint64(len(buf)) {
		buf = buf[:rem]
	}
	n, err := f.file.ReadAt(buf, int64(offset))
	if err != nil && err != io.EOF {
		return n, IOError("read file", err)
	}
	return n, err
}

func (f *FileRandomAccess) Close() error {
	if f == nil || f.file == nil {
		return nil
	}
	return f.file.Close()
}

// --- TempFile / TempDir ---

const tempAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomTempSuffix() string {
	var b [8]byte
	max := big.NewInt(int64(len(tempAlphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			b[i] = tempAlphabet[i]
			continue
		}
		b[i] = tempAlphabet[n.Int64()]
	}
	return string(b[:])
}

type TempFile struct {
	path   string
	file   *os.File
	active bool
}

func CreateTempFileIn(dir, prefix string) (*TempFile, error) {
	if prefix == "" {
		prefix = ".tmp"
	}
	for range 64 {
		p := PathJoin(dir, prefix+randomTempSuffix())
		f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return &TempFile{path: p, file: f, active: true}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, IOError("create temporary file in "+dir, err)
		}
	}
	return nil, IOErrorCode("create temporary file in "+dir, syscall.EEXIST)
}

func (t *TempFile) Path() string   { return t.path }
func (t *TempFile) File() *os.File { return t.file }

func (t *TempFile) Persist(dest string) error {
	if t.file != nil {
		_ = t.file.Close()
		t.file = nil
	}
	if err := RenameFile(t.path, dest); err != nil {
		return err
	}
	t.active = false
	return nil
}

func (t *TempFile) PersistNoClobber(dest string) error {
	if t.file != nil {
		_ = t.file.Close()
		t.file = nil
	}
	if err := RenameNoReplace(t.path, dest); err != nil {
		return err
	}
	t.active = false
	return nil
}

func (t *TempFile) Keep() string {
	t.active = false
	return t.path
}

func (t *TempFile) Close() {
	if t.file != nil {
		_ = t.file.Close()
		t.file = nil
	}
	if t.active && t.path != "" {
		_ = os.Remove(t.path)
		t.active = false
	}
}

type TempDir struct {
	path   string
	active bool
}

func CreateTempDirIn(dir, prefix string) (*TempDir, error) {
	if prefix == "" {
		prefix = ".tmpdir"
	}
	for range 64 {
		p := PathJoin(dir, prefix+randomTempSuffix())
		err := os.Mkdir(p, 0o700)
		if err == nil {
			return &TempDir{path: p, active: true}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, IOError("create temporary directory in "+dir, err)
		}
	}
	return nil, IOErrorCode("create temporary directory in "+dir, syscall.EEXIST)
}

func (t *TempDir) Path() string { return t.path }

func (t *TempDir) Close() {
	if t.active && t.path != "" {
		_ = os.RemoveAll(t.path)
		t.active = false
	}
}

// OpenPrivateFile 打开私有普通文件（禁止符号链接、禁止组/其他用户权限、须属主为当前用户、大小不超过 maxSize）。
func OpenPrivateFile(p string, maxSize uint64) (*os.File, error) {
	return openPrivateFilePlatform(p, maxSize)
}
