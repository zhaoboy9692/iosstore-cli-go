package fairplay

import (
	"crypto/sha256"
	"testing"

	"iosstore/core"
)

func optionalSha1Hex(d *Sha1Digest) string {
	if d == nil {
		return "null"
	}
	return Hex(d[:])
}

func optionalText(v core.JSON) string {
	if s, ok := v.AsString(); ok {
		return s
	}
	return "null"
}

func filesOf(t *testing.T, obj core.JSON) map[string][]byte {
	t.Helper()
	m, ok := obj.AsObject()
	if !ok {
		t.Fatalf("expected object")
	}
	out := make(map[string][]byte, len(m))
	for _, entry := range m {
		out[entry.Key] = jsonBytes(t, entry.Value)
	}
	return out
}

func slicesOf(t *testing.T, arrVal core.JSON) []MachOSlice {
	t.Helper()
	arr, ok := arrVal.AsArray()
	if !ok {
		t.Fatalf("expected array")
	}
	out := make([]MachOSlice, 0, len(arr))
	for _, item := range arr {
		out = append(out, MachOSlice{
			Offset: int(jsonU64(t, jsonField(t, item, "offset"))),
			Size:   int(jsonU64(t, jsonField(t, item, "size"))),
			Layout: MachOLayout{
				CPUType:         uint32(jsonU64(t, jsonField(t, item, "cpu_type"))),
				CPUSubtype:      uint32(jsonU64(t, jsonField(t, item, "cpu_subtype"))),
				CryptOffset:     int(jsonU64(t, jsonField(t, item, "crypt_offset"))),
				CryptSize:       int(jsonU64(t, jsonField(t, item, "crypt_size"))),
				CryptID:         uint32(jsonU64(t, jsonField(t, item, "crypt_id"))),
				SignatureOffset: int(jsonU64(t, jsonField(t, item, "signature_offset"))),
				SignatureSize:   int(jsonU64(t, jsonField(t, item, "signature_size"))),
			},
		})
	}
	return out
}

func syntheticTrust(t *testing.T, vectors core.JSON) *Trust {
	t.Helper()
	return NewSyntheticTrust(
		jsonBytes(t, jsonField(t, vectors, "authority_modulus")),
		jsonBytes(t, jsonField(t, vectors, "authority_exponent")),
	)
}

func TestKeyTablesClassesVariantsPageMappingAndSignatureBindingsMatchPinnedGo(t *testing.T) {
	vectors := loadVectors(t, "fairplay-key-table-public-vectors.json")
	trust := syntheticTrust(t, vectors)
	controls, ok := jsonField(t, vectors, "controls").AsArray()
	if !ok || len(controls) != 39 {
		t.Fatalf("expected 39 controls, got %d", len(controls))
	}
	for _, control := range controls {
		name := jsonString(t, jsonField(t, control, "name"))
		files := filesOf(t, jsonField(t, control, "files"))
		names := make(MemberNames, len(files))
		for k := range files {
			names[k] = struct{}{}
		}
		slices := slicesOf(t, jsonField(t, control, "slices"))
		read := func(file string) (*core.SecretBytes, error) {
			data, ok := files[file]
			if !ok {
				return nil, core.NewError("missing")
			}
			return core.NewSecretBytes(data), nil
		}
		member, table, err := SelectKeyTable("Payload/A.app/A", names, slices, read, trust)
		accepted := err == nil
		wantAccepted := jsonBool(t, jsonField(t, control, "accepted"))
		if accepted != wantAccepted {
			t.Fatalf("key-table control disagrees with Go: %s (accepted=%v, want=%v, err=%v)", name, accepted, wantAccepted, err)
		}
		if !accepted {
			continue
		}
		if want := optionalText(jsonField(t, control, "member")); member != want {
			t.Fatalf("%s: member=%q, want %q", name, member, want)
		}
		if want := jsonU64(t, jsonField(t, control, "variant")); uint64(table.Variant) != want {
			t.Fatalf("%s: variant=%d, want %d", name, table.Variant, want)
		}
		var arches core.JSONArray
		if v := control.Get("architectures"); v != nil {
			if a, ok := v.AsArray(); ok {
				arches = a
			}
		}
		if len(table.Architectures) != len(arches) {
			t.Fatalf("%s: arch len=%d, want %d", name, len(table.Architectures), len(arches))
		}
		for i, exp := range arches {
			act := table.Architectures[i]
			if uint64(act.CPUType) != jsonU64(t, jsonField(t, exp, "cpu_type")) {
				t.Fatalf("%s[%d]: cpu_type mismatch", name, i)
			}
			if uint64(act.CPUSubtype) != jsonU64(t, jsonField(t, exp, "cpu_subtype")) {
				t.Fatalf("%s[%d]: cpu_subtype mismatch", name, i)
			}
			if uint64(len(act.Records)) != jsonU64(t, jsonField(t, exp, "pages")) {
				t.Fatalf("%s[%d]: pages mismatch", name, i)
			}
			h := sha256.New()
			for _, rec := range act.Records {
				h.Write(rec[:])
			}
			if got := Hex(h.Sum(nil)); got != jsonString(t, jsonField(t, exp, "records_sha256")) {
				t.Fatalf("%s[%d]: records_sha256 mismatch: %s", name, i, got)
			}
			var sigSha1Val core.JSON
			if v := exp.Get("signature_sha1"); v != nil {
				sigSha1Val = *v
			}
			if got := optionalSha1Hex(act.SignatureSha1); got != optionalText(sigSha1Val) {
				t.Fatalf("%s[%d]: signature_sha1 mismatch: %s", name, i, got)
			}
		}
		var univSigVal core.JSON
		if v := control.Get("universal_signature_sha1"); v != nil {
			univSigVal = *v
		}
		if got := optionalSha1Hex(table.UniversalSignatureSha1); got != optionalText(univSigVal) {
			t.Fatalf("%s: universal_signature_sha1 mismatch: %s", name, got)
		}
		source := make([]byte, int(jsonU64(t, jsonField(t, control, "source_bytes"))))
		chunks, _ := jsonField(t, control, "signature_chunks").AsArray()
		for _, chunk := range chunks {
			data := jsonBytes(t, jsonField(t, chunk, "bytes"))
			off := int(jsonU64(t, jsonField(t, chunk, "offset")))
			copy(source[off:], data)
		}
		if jsonBool(t, jsonField(t, control, "changed_signature")) {
			off := int(jsonU64(t, jsonField(t, chunks[0], "offset")))
			source[off] ^= 1
		}
		bindingErr := table.ValidateSignatureBindings(source, slices)
		wantBinding := jsonBool(t, jsonField(t, control, "binding_accepted"))
		if (bindingErr == nil) != wantBinding {
			t.Fatalf("%s: signature binding disagrees with Go: err=%v, want=%v", name, bindingErr, wantBinding)
		}
		if table.Variant == 1 || table.Variant == 4 {
			if _, _, err := SelectKeyTable("Payload/A.app/A", names, slices, read, PinnedTrust()); err == nil {
				t.Fatalf("%s: synthetic trust must be rejected by PinnedTrust", name)
			}
		}
	}
}

func TestLicensesManifestRelationshipsMatchPinnedGoControls(t *testing.T) {
	vectors := loadVectors(t, "fairplay-license-associations-public-vectors.json")
	controls, ok := vectors.AsArray()
	if !ok || len(controls) < 20 {
		t.Fatalf("expected >= 20 license controls, got %d", len(controls))
	}
	for _, control := range controls {
		name := jsonString(t, jsonField(t, control, "name"))
		entries := filesOf(t, jsonField(t, control, "entries"))
		names := make(MemberNames, len(entries))
		for k := range entries {
			names[k] = struct{}{}
		}
		read := func(entry string) (*core.SecretBytes, error) {
			data, ok := entries[entry]
			if !ok {
				return nil, core.NewError("missing member")
			}
			return core.NewSecretBytes(data), nil
		}
		got, err := LicenseAssociations(names, read)
		wantAccepted := jsonBool(t, jsonField(t, control, "accepted"))
		if (err == nil) != wantAccepted {
			t.Fatalf("license control %s: err=%v, wantAccepted=%v", name, err, wantAccepted)
		}
		if !wantAccepted {
			continue
		}
		expectedObj, _ := jsonField(t, control, "mappings").AsObject()
		if len(got) != len(expectedObj) {
			t.Fatalf("license control %s: len=%d, want %d", name, len(got), len(expectedObj))
		}
		for _, m := range expectedObj {
			if got[m.Key] != jsonString(t, m.Value) {
				t.Fatalf("license control %s: mapping[%s]=%q, want %q", name, m.Key, got[m.Key], jsonString(t, m.Value))
			}
		}
	}
}

func TestLicensesDoNotGuessFromElsewhereInArchive(t *testing.T) {
	names := MemberNames{"Payload/A.app/SC_Info/A.sinf": {}}
	if _, err := ImageLicense("Payload/A.app/PlugIns/B.appex/B", names, nil); err == nil {
		t.Fatalf("expected error for unrelated SINF")
	}
	for _, img := range []string{"./Payload/A.app/A", "Payload//A.app/A", "Payload/B/../A.app/A", "/Payload/A.app/A", `Payload\A.app\A`} {
		if _, err := AdjacentSinf(img); err == nil {
			t.Fatalf("expected error for noncanonical path %q", img)
		}
	}
	if got, err := AdjacentSinf("Payload/A.app/A"); err != nil || got != "Payload/A.app/SC_Info/A.sinf" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := AdjacentSinf("A"); err != nil || got != "SC_Info/A.sinf" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLicensesCleanSlashPathMatchesGoPathClean(t *testing.T) {
	cases := [][2]string{
		{"", "."}, {"a/b", "a/b"}, {"a//b", "a/b"}, {"a/./b", "a/b"}, {"a/../b", "b"},
		{"../a", "../a"}, {"a/../../b", "../b"}, {"/../a", "/a"}, {"/", "/"}, {"a/b/", "a/b"},
		{"./", "."}, {"a/..", "."}, {"//a//b//", "/a/b"},
	}
	for _, c := range cases {
		if got := CleanSlashPath(c[0]); got != c[1] {
			t.Fatalf("CleanSlashPath(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestScinfoSignedKeyfileVariantsAndCertificatePolicyMatchGo(t *testing.T) {
	vectors := loadVectors(t, "fairplay-scinfo-public-vectors.json")
	trust := syntheticTrust(t, vectors)
	controls, ok := jsonField(t, vectors, "controls").AsArray()
	if !ok || len(controls) != 16 {
		t.Fatalf("expected 16 scinfo controls, got %d", len(controls))
	}
	for _, control := range controls {
		variant := uint8(jsonU64(t, jsonField(t, control, "variant")))
		supp := variant == 1 || variant == 4
		keyfile := jsonBytes(t, jsonField(t, control, "keyfile"))
		accepts := func(auth *Trust, data []byte, asSupp bool) bool {
			_, err := auth.Keyfile(data, asSupp)
			return err == nil
		}
		want := jsonBool(t, jsonField(t, control, "accepted"))
		if accepts(trust, keyfile, supp) != want {
			t.Fatalf("scinfo variant %d mismatch: want %v", variant, want)
		}
		if accepts(PinnedTrust(), keyfile, supp) {
			t.Fatalf("PinnedTrust must reject synthetic keyfile")
		}
		if accepts(trust, keyfile, !supp) {
			t.Fatalf("wrong file class must be rejected")
		}
		if want {
			changed := append([]byte(nil), keyfile...)
			env, err := ParseEnvelope(changed)
			if err != nil {
				t.Fatalf("ParseEnvelope: %v", err)
			}
			changed[len(env.Prefix)-1] ^= 1
			if accepts(trust, changed, supp) {
				t.Fatalf("tampered prefix must be rejected")
			}
			changed = append([]byte(nil), keyfile...)
			changed[len(changed)-1] ^= 1
			if accepts(trust, changed, supp) {
				t.Fatalf("tampered signature must be rejected")
			}
			for length := 0; length < len(keyfile); length++ {
				if accepts(trust, keyfile[:length], supp) {
					t.Fatalf("truncated keyfile (len=%d) must be rejected", length)
				}
			}
			trailing := append(append([]byte(nil), keyfile...), 0)
			if accepts(trust, trailing, supp) {
				t.Fatalf("trailing byte must be rejected")
			}
		}
	}
}

func TestScinfoMalformedLengthFieldsAreBounded(t *testing.T) {
	for _, variant := range []byte{1, 3, 4, 5} {
		for length := 0; length < 64; length++ {
			data := make([]byte, length)
			for i := range data {
				data[i] = 0xff
			}
			if length > 0 {
				data[0] = variant
			}
			if _, err := ParseEnvelope(data); err == nil {
				t.Fatalf("expected error for variant %d length %d", variant, length)
			}
		}
	}
}
