package store

import (
	"strings"

	"iosstore/core"
)

// Platform 表示 App Store 目标平台。
type Platform int

const (
	PlatformUnknown Platform = iota
	PlatformIPhone
	PlatformIPad
	PlatformAppleTV
	PlatformWatchOS
	PlatformVisionOS
	PlatformMacOS
)

// Name 返回 serde lowercase 平台名称。
func (p Platform) Name() string {
	switch p {
	case PlatformUnknown:
		return "unknown"
	case PlatformIPhone:
		return "iphone"
	case PlatformIPad:
		return "ipad"
	case PlatformAppleTV:
		return "appletv"
	case PlatformWatchOS:
		return "watchos"
	case PlatformVisionOS:
		return "visionos"
	case PlatformMacOS:
		return "macos"
	default:
		return "unknown"
	}
}

// PlatformName 返回 serde lowercase 平台名称。
func PlatformName(p Platform) string { return p.Name() }

// PlatformFromName 按 serde lowercase 名称反序列化。
func PlatformFromName(name string) (Platform, bool) {
	for _, p := range []Platform{
		PlatformUnknown,
		PlatformIPhone,
		PlatformIPad,
		PlatformAppleTV,
		PlatformWatchOS,
		PlatformVisionOS,
		PlatformMacOS,
	} {
		if name == p.Name() {
			return p, true
		}
	}
	return PlatformUnknown, false
}

// ParsePlatform 支持常见别名（"" 返回 nil, nil）。
func ParsePlatform(value string) (*Platform, error) {
	lower := strings.ToLower(value)
	var p Platform
	switch lower {
	case "":
		return nil, nil
	case "iphone", "ios":
		p = PlatformIPhone
	case "ipad", "ipados":
		p = PlatformIPad
	case "appletv", "apple-tv", "tvos":
		p = PlatformAppleTV
	case "watch", "watchos", "applewatch", "apple-watch":
		p = PlatformWatchOS
	case "vision", "visionos", "visionpro", "xros", "realitydevice":
		p = PlatformVisionOS
	case "mac", "macos", "osx":
		p = PlatformMacOS
	default:
		return nil, core.Errorf("invalid platform %q", value)
	}
	return &p, nil
}

// SearchEntity 返回平台对应的 iTunes Search entity。
func SearchEntity(p Platform) string {
	switch p {
	case PlatformUnknown, PlatformIPhone:
		return "software"
	case PlatformIPad:
		return "iPadSoftware"
	case PlatformAppleTV:
		return "software,tvSoftware"
	case PlatformWatchOS:
		return "software,watchSoftware"
	case PlatformVisionOS:
		return "xrosSoftware"
	case PlatformMacOS:
		return "macSoftware"
	default:
		return "software"
	}
}

// LookupEntity 返回平台对应的 iTunes Lookup entity。
func LookupEntity(p Platform) string {
	switch p {
	case PlatformUnknown, PlatformIPhone:
		return "software"
	case PlatformIPad:
		return "iPadSoftware"
	case PlatformAppleTV:
		return "tvSoftware"
	case PlatformWatchOS:
		return "watchSoftware"
	case PlatformVisionOS:
		return "xrosSoftware"
	case PlatformMacOS:
		return "macSoftware"
	default:
		return "software"
	}
}

// SearchEntityFor 返回可选平台对应的 Search entity。
func SearchEntityFor(p *Platform) string {
	if p == nil {
		return "software,iPadSoftware"
	}
	return SearchEntity(*p)
}

// LookupEntityFor 返回可选平台对应的 Lookup entity。
func LookupEntityFor(p *Platform) string {
	if p == nil {
		return "software,iPadSoftware"
	}
	return LookupEntity(*p)
}
