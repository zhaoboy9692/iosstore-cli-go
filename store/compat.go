package store

import (
	"iosstore/core"
)

func cloneHeaders(h core.Headers) core.Headers {
	var out core.Headers
	for _, item := range h.Items() {
		out.Add(item.Name, item.Value)
	}
	return out
}

func urlHasPassword(u *core.URL) bool {
	if u == nil {
		return false
	}
	_, ok := u.Password()
	return ok
}

func urlHasQuery(u *core.URL) bool {
	if u == nil {
		return false
	}
	_, ok := u.Query()
	return ok
}

func urlHasFragment(u *core.URL) bool {
	if u == nil {
		return false
	}
	_, ok := u.Fragment()
	return ok
}

func urlHasNonDefaultPort(u *core.URL) bool {
	if u == nil {
		return false
	}
	p, ok := u.Port()
	return ok && p != 443
}

func plistGet(p core.Plist, key string) (core.Plist, bool) {
	v := p.Get(key)
	if v == nil {
		return core.Plist{}, false
	}
	return *v, true
}

func plistDict(p core.Plist) core.PlistDict {
	d, _ := p.AsDict()
	return d
}

func plistArr(p core.Plist) core.PlistArray {
	a, _ := p.AsArray()
	return a
}

func plistClone(p core.Plist) core.Plist {
	b := p.ToBinary()
	cp, err := core.ParsePlistBinary(b)
	if err != nil {
		return p
	}
	return cp
}

func jsonGet(j core.JSON, key string) (core.JSON, bool) {
	v := j.Get(key)
	if v == nil {
		return core.JSON{}, false
	}
	return *v, true
}

func jsonObj(j core.JSON) core.JSONObject {
	o, _ := j.AsObject()
	return o
}

func jsonArr(j core.JSON) core.JSONArray {
	a, _ := j.AsArray()
	return a
}

func plistFromJSON(j core.JSON) core.Plist {
	switch j.Type() {
	case core.JSONBool:
		b, _ := j.AsBool()
		return core.PlistBoolValue(b)
	case core.JSONInt:
		i, _ := j.AsI64()
		return core.PlistIntValue(i)
	case core.JSONUInt:
		u, _ := j.AsU64()
		return core.PlistIntValue(int64(u))
	case core.JSONDouble:
		f, _ := j.AsF64()
		return core.PlistRealValue(f)
	case core.JSONString:
		s, _ := j.AsString()
		return core.PlistStringValue(s)
	case core.JSONArrayType:
		arr := jsonArr(j)
		items := make([]core.Plist, 0, len(arr))
		for _, el := range arr {
			items = append(items, plistFromJSON(el))
		}
		return core.PlistArrayValue(items...)
	case core.JSONObjectType:
		obj := jsonObj(j)
		members := make([]core.PlistMember, 0, len(obj))
		for _, m := range obj {
			members = append(members, core.PlistMember{Key: m.Key, Value: plistFromJSON(m.Value)})
		}
		return core.PlistDictValue(members...)
	default:
		return core.PlistStringValue("")
	}
}
