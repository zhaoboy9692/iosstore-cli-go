package store

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"iosstore/core"
)

type archiveManifestEntry struct {
	bundle string
	index  int
}

type ipaArchiveIndex struct {
	bundle    string
	hasBundle bool
	infoIndex int
	manifests []archiveManifestEntry
	entries   map[string]struct{}
}

func scanIPAArchive(ctx context.Context, archive *core.ZipArchive) (ipaArchiveIndex, error) {
	idx := ipaArchiveIndex{entries: make(map[string]struct{})}
	for i := 0; i < archive.Len(); i++ {
		if err := core.CheckOp(ctx); err != nil {
			return idx, err
		}
		entry := archive.Entry(i)
		name := core.UTF8Lossy(string(entry.Name))
		parts := strings.Split(name, "/")
		if len(parts) == 3 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") && len(parts[1]) > 4 &&
			parts[2] == "Info.plist" && !idx.hasBundle {
			idx.bundle = parts[1]
			idx.infoIndex = i
			idx.hasBundle = true
		}
		if len(parts) == 4 && parts[0] == "Payload" && strings.HasSuffix(parts[1], ".app") &&
			parts[2] == "SC_Info" && parts[3] == "Manifest.plist" {
			idx.manifests = append(idx.manifests, archiveManifestEntry{bundle: parts[1], index: i})
		}
		if strings.HasPrefix(name, "Payload/") && entry.Size > 0 {
			idx.entries[name] = struct{}{}
		}
	}
	return idx, nil
}

func readPlistEntry(archive *core.ZipArchive, index int) (core.Plist, error) {
	data, err := archive.Read(index, -1)
	if err != nil {
		return core.Plist{}, core.ToError(err).Context("read IPA plist entry")
	}
	p, err := core.ParsePlist(data)
	if err != nil {
		return core.Plist{}, core.ToError(err).Context("decode IPA plist")
	}
	return p, nil
}

func manifestIndexFor(idx ipaArchiveIndex, bundle string) (int, bool) {
	for _, m := range idx.manifests {
		if m.bundle == bundle {
			return m.index, true
		}
	}
	return 0, false
}

func sinfPaths(ctx context.Context, archive *core.ZipArchive, count int) ([]string, error) {
	idx, err := scanIPAArchive(ctx, archive)
	if err != nil {
		return nil, err
	}
	if !idx.hasBundle {
		return nil, core.NewError("IPA has no top-level app Info.plist")
	}
	if mIdx, ok := manifestIndexFor(idx, idx.bundle); ok {
		manifest, err := readPlistEntry(archive, mIdx)
		if err != nil {
			return nil, err
		}
		pathsVal, ok := plistGet(manifest, "SinfPaths")
		if !ok || pathsVal.Type() != core.PlistArrayType {
			return nil, core.NewError("IPA SINF manifest has no paths")
		}
		arr := plistArr(pathsVal)
		if len(arr) != count {
			return nil, core.NewError("IPA SINF manifest count does not match Store SINF count")
		}
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			rel, ok := v.AsString()
			if !ok {
				return nil, core.NewError("invalid IPA SINF path")
			}
			unsafe := rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\\')
			for _, part := range strings.Split(rel, "/") {
				if part == "" || part == "." || part == ".." {
					unsafe = true
				}
			}
			if unsafe {
				return nil, core.NewError("unsafe IPA SINF path")
			}
			out = append(out, fmt.Sprintf("Payload/%s/%s", idx.bundle, rel))
		}
		return out, nil
	}
	info, err := readPlistEntry(archive, idx.infoIndex)
	if err != nil {
		return nil, err
	}
	execVal, ok := plistGet(info, "CFBundleExecutable")
	if !ok {
		return nil, core.NewError("IPA has no valid CFBundleExecutable")
	}
	name, ok := execVal.AsString()
	if !ok || name == "" || strings.ContainsAny(name, "/\\") {
		return nil, core.NewError("IPA has no valid CFBundleExecutable")
	}
	return []string{fmt.Sprintf("Payload/%s/SC_Info/%s.sinf", idx.bundle, name)}, nil
}

func manifestRequiresMissingSinf(ctx context.Context, archive *core.ZipArchive) (bool, error) {
	idx, err := scanIPAArchive(ctx, archive)
	if err != nil {
		return false, err
	}
	if !idx.hasBundle {
		return false, nil
	}
	mIdx, ok := manifestIndexFor(idx, idx.bundle)
	if !ok {
		return false, nil
	}
	manifest, err := readPlistEntry(archive, mIdx)
	if err != nil {
		return false, err
	}
	pathsVal, ok := plistGet(manifest, "SinfPaths")
	if !ok || pathsVal.Type() != core.PlistArrayType || len(plistArr(pathsVal)) == 0 {
		return false, nil
	}
	for _, v := range plistArr(pathsVal) {
		rel, ok := v.AsString()
		if !ok {
			return true, nil
		}
		if _, exists := idx.entries[fmt.Sprintf("Payload/%s/%s", idx.bundle, rel)]; !exists {
			return true, nil
		}
	}
	return false, nil
}

func createPatchedOutputTemp(parent, destination string) (*core.TempFile, error) {
	var (
		existingMode os.FileMode
		hasExisting  bool
	)
	meta, err := core.StatFile(destination)
	if err != nil {
		return nil, core.ToError(err).Context("inspect existing IPA permissions")
	}
	if meta != nil {
		existingMode = meta.Mode & 0o7777
		hasExisting = true
	}
	out, err := core.CreateTempFileIn(parent, ".tmp")
	if err != nil {
		return nil, err
	}
	var mode os.FileMode
	if hasExisting {
		mode = existingMode
	} else {
		mode = defaultFileMode()
	}
	if err := out.File().Chmod(mode); err != nil {
		out.Close()
		ce := core.IOError("chmod temp IPA", err)
		if hasExisting {
			ce.Context("preserve existing IPA permissions")
		}
		return nil, ce
	}
	return out, nil
}

// PatchIPA 原子重写带账户元数据、封面图与 SINF 的 IPA。
func PatchIPA(ctx context.Context, source, destination string, metadata core.Plist, appleID string, artwork []byte, sinfs []core.Plist) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !core.FileExists(source) {
		return core.IOErrorCode("open "+source, syscall.ENOENT).Context("open IPA " + source)
	}
	archive, err := core.OpenZipFile(source)
	if err != nil {
		return core.ToError(err).Context("open downloaded IPA ZIP")
	}
	defer archive.Close()

	parent := core.PathParent(destination)
	if parent == "" {
		parent = "."
	}
	output, err := createPatchedOutputTemp(parent, destination)
	if err != nil {
		return core.ToError(err).Context("create temporary IPA in " + parent)
	}
	defer output.Close()

	additions, err := core.CreateTempFileIn(parent, ".tmp")
	if err != nil {
		return core.ToError(err).Context("create temporary IPA entries in " + parent)
	}
	defer additions.Close()

	writer := core.NewZipWriter(additions.File())
	opts := core.DefaultZipFileOptions()
	if len(artwork) > 0 {
		if err := writer.StartFile("iTunesArtwork", opts); err != nil {
			return core.ToError(err).Context("create IPA artwork entry")
		}
		if _, err := writer.Write(artwork); err != nil {
			return core.ToError(err).Context("write IPA artwork")
		}
	}
	if metadata.Type() != core.PlistDictType {
		return core.NewError("Store IPA metadata is not a dictionary")
	}
	patched := plistClone(metadata)
	patched.Set("apple-id", core.PlistStringValue(appleID))
	patched.Set("userName", core.PlistStringValue(appleID))
	if err := writer.StartFile("iTunesMetadata.plist", opts); err != nil {
		return core.ToError(err).Context("create IPA metadata entry")
	}
	encoded := patched.ToBinary()
	if _, err := writer.Write(encoded); err != nil {
		return core.ToError(err).Context("write IPA metadata")
	}
	if len(sinfs) > 0 {
		paths, err := sinfPaths(ctx, archive, len(sinfs))
		if err != nil {
			return err
		}
		for i := 0; i < len(paths) && i < len(sinfs); i++ {
			sinf := sinfs[i]
			if sinf.Type() != core.PlistDictType {
				return core.NewError("Store SINF entry is not a dictionary")
			}
			var data []byte
			if field, ok := plistGet(sinf, "sinf"); ok {
				b, isData := field.AsData()
				if !isData {
					return core.NewError("Store SINF data has an invalid type")
				}
				data = b
			}
			if err := writer.StartFile(paths[i], opts); err != nil {
				return core.ToError(err).Context("create IPA SINF entry")
			}
			if _, err := writer.Write(data); err != nil {
				return core.ToError(err).Context("write IPA SINF")
			}
		}
	} else {
		needs, err := manifestRequiresMissingSinf(ctx, archive)
		if err != nil {
			return err
		}
		if needs {
			return core.NewErrorKind(core.ErrorKindLicenseRequired, "a license is required for this app")
		}
	}
	if err := writer.Finish(""); err != nil {
		return core.ToError(err).Context("finalize IPA replacement entries")
	}
	if _, err := output.File().Seek(0, io.SeekStart); err != nil {
		return core.IOError("seek temp IPA", err)
	}
	if err := RepackIPA(ctx, source, additions.Path(), output.File()); err != nil {
		return core.ToError(err).Context("repack IPA ZIP")
	}
	if err := output.File().Sync(); err != nil {
		return core.IOError("sync patched IPA", err)
	}
	_, preserveExisting := core.TransferIdentityFromContext(ctx)
	return core.Publish(ctx, func(_ context.Context) error {
		var pubErr error
		if preserveExisting {
			pubErr = output.PersistNoClobber(destination)
		} else {
			pubErr = output.Persist(destination)
		}
		if pubErr != nil {
			return core.ToError(pubErr).Context("publish patched IPA " + destination)
		}
		return nil
	})
}
