package fairplay

import (
	"bytes"
	"sort"
	"strings"

	"iosstore/core"
)

const manifestSuffix = "/SC_Info/Manifest.plist"

func canonicalPath(path string) bool {
	if path == "" || path[0] == '/' || strings.ContainsRune(path, '\\') || strings.ContainsRune(path, 0) ||
		path == "." || path == ".." || strings.HasPrefix(path, "../") {
		return false
	}
	return CleanSlashPath(path) == path
}

func manifestMember(root, relative string) (string, error) {
	if !canonicalPath(relative) || !HasSinfExtension(relative) || !strings.Contains("/"+relative, "/SC_Info/") {
		return "", core.NewError("unsafe SINF manifest path")
	}
	return root + "/" + relative, nil
}

type manifest struct {
	sources  []string
	replicas []string
}

func parseManifest(data []byte) (manifest, error) {
	root, err := core.ParsePlist(data)
	if err != nil {
		return manifest{}, err
	}
	if _, ok := root.AsDict(); !ok {
		return manifest{}, core.NewError("invalid type: expected struct Manifest")
	}
	stringsOf := func(key string) ([]string, error) {
		var result []string
		value := root.Get(key)
		if value == nil {
			return result, nil
		}
		array, ok := value.AsArray()
		if !ok {
			return nil, core.NewError("invalid type: expected a sequence")
		}
		for _, item := range array {
			text, ok := item.AsString()
			if !ok {
				return nil, core.NewError("invalid type: expected a string")
			}
			result = append(result, text)
		}
		return result, nil
	}
	var m manifest
	if m.sources, err = stringsOf("SinfPaths"); err != nil {
		return manifest{}, err
	}
	if m.replicas, err = stringsOf("SinfReplicationPaths"); err != nil {
		return manifest{}, err
	}
	return m, nil
}

// CleanSlashPath lexically collapses slash-separated paths.
func CleanSlashPath(path string) string {
	absolute := strings.HasPrefix(path, "/")
	var parts []string
	start := 0
	for {
		end := strings.IndexByte(path[start:], '/')
		var part string
		if end < 0 {
			part = path[start:]
		} else {
			end += start
			part = path[start:end]
		}
		switch {
		case part == "" || part == ".":
		case part == "..":
			if len(parts) > 0 && parts[len(parts)-1] != ".." {
				parts = parts[:len(parts)-1]
			} else if !absolute {
				parts = append(parts, part)
			}
		default:
			parts = append(parts, part)
		}
		if end < 0 {
			break
		}
		start = end + 1
	}
	cleaned := strings.Join(parts, "/")
	if absolute {
		return "/" + cleaned
	}
	if cleaned == "" {
		return "."
	}
	return cleaned
}

// AdjacentSinf returns the canonical SC_Info SINF path for an image member.
func AdjacentSinf(image string) (string, error) {
	if !canonicalPath(image) {
		return "", core.NewError("encrypted image has a noncanonical member path")
	}
	if slash := strings.LastIndexByte(image, '/'); slash >= 0 {
		return image[:slash] + "/SC_Info/" + image[slash+1:] + ".sinf", nil
	}
	return "SC_Info/" + image + ".sinf", nil
}

// LicenseAssociations resolves explicit target-SINF to declared-source-SINF mappings.
func LicenseAssociations(names MemberNames, read MemberReader) (map[string]string, error) {
	var manifests []string
	for name := range names {
		if strings.HasSuffix(name, manifestSuffix) {
			manifests = append(manifests, name)
		}
	}
	sort.Strings(manifests)
	if len(manifests) > 256 {
		return nil, core.NewError("IPA has too many SINF manifests")
	}
	result := make(map[string]string)
	for _, name := range manifests {
		root := name[:len(name)-len(manifestSuffix)]
		if !canonicalPath(root) {
			return nil, core.NewError("invalid SINF manifest root")
		}
		data, err := read(name)
		if err != nil {
			return nil, err
		}
		if data.Len() > 4*1024*1024 {
			return nil, core.NewError("SINF manifest exceeds its size limit")
		}
		m, err := parseManifest(data.Bytes())
		data.Wipe()
		if err != nil {
			return nil, core.WithContext("parse SINF manifest", err)
		}
		if len(m.sources) == 0 || len(m.sources) > 4096 || len(m.replicas) > 4096 {
			return nil, core.NewError("SINF manifest has an invalid source or replica count")
		}
		sources := make(map[string]*core.SecretBytes)
		var sourceKeys []string
		sourceBytes := 0
		for _, relative := range m.sources {
			member, err := manifestMember(root, relative)
			if err != nil {
				return nil, err
			}
			if _, ok := names[member]; !ok {
				return nil, core.NewError("SINF manifest source is missing")
			}
			if _, dup := sources[member]; dup {
				return nil, core.NewError("SINF manifest contains a duplicate source")
			}
			source, err := read(member)
			if err != nil {
				return nil, err
			}
			if source.Len() > 1024*1024 {
				return nil, core.NewError("SINF exceeds its size limit")
			}
			next, ok := checkedAdd(sourceBytes, source.Len())
			if !ok {
				return nil, core.NewError("SINF source size overflow")
			}
			sourceBytes = next
			if sourceBytes > 64*1024*1024 {
				return nil, core.NewError("manifest SINF sources exceed their total size limit")
			}
			sources[member] = source
			sourceKeys = append(sourceKeys, member)
		}
		sort.Strings(sourceKeys)
		for _, relative := range m.replicas {
			target, err := manifestMember(root, relative)
			if err != nil {
				return nil, err
			}
			if _, dup := result[target]; dup {
				return nil, core.NewError("multiple manifest mappings for one SINF")
			}
			var source string
			if _, ok := sources[target]; ok {
				source = target
			} else if _, ok := names[target]; ok {
				data, err := read(target)
				if err != nil {
					return nil, err
				}
				if data.Len() > 1024*1024 {
					return nil, core.NewError("SINF exceeds its size limit")
				}
				found := false
				for _, key := range sourceKeys {
					if bytes.Equal(sources[key].Bytes(), data.Bytes()) {
						source = key
						found = true
						break
					}
				}
				data.Wipe()
				if !found {
					return nil, core.NewError("target SINF differs from every declared source")
				}
			} else {
				firstKey := sourceKeys[0]
				first := sources[firstKey]
				for _, key := range sourceKeys[1:] {
					if !bytes.Equal(sources[key].Bytes(), first.Bytes()) {
						return nil, core.NewError("missing target SINF has multiple distinct declared sources")
					}
				}
				source = firstKey
			}
			result[target] = source
		}
		for _, s := range sources {
			s.Wipe()
		}
	}
	return result, nil
}

// ImageLicense resolves the SINF member licensing an encrypted Mach-O image.
func ImageLicense(image string, names MemberNames, mappings map[string]string) (string, error) {
	target, err := AdjacentSinf(image)
	if err != nil {
		return "", err
	}
	if source, ok := mappings[target]; ok {
		return source, nil
	}
	if _, ok := names[target]; ok {
		return target, nil
	}
	return "", core.NewError("encrypted Mach-O has no declared or adjacent SINF")
}
