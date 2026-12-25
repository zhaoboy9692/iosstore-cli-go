package fairplay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func TestAccountClassKeysMatchPinnedGo(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-recovery-public-vectors.json")
	classes, ok := jsonField(t, vectors, "classes").AsArray()
	if !ok || len(classes) != 32 {
		t.Fatalf("expected 32 classes, got %d", len(classes))
	}
	ctx := context.Background()
	for i, item := range classes {
		hw := jsonBytes(t, jsonField(t, item, "hardware"))
		user := uint32(jsonU64(t, jsonField(t, item, "user")))
		key := uint32(jsonU64(t, jsonField(t, item, "key")))
		got, err := AccountKey(ctx, hw, user, key)
		if err != nil {
			t.Fatalf("class[%d]: AccountKey error: %v", i, err)
		}
		want := jsonBytes(t, jsonField(t, item, "class_key"))
		if !bytes.Equal(got.Data(), want) {
			t.Fatalf("class[%d]: mismatch", i)
		}
	}
}

func TestAuthenticatesCurrentContainersAndRecoversIdenticalModelsAndRoutes(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-recovery-public-vectors.json")
	controls, ok := jsonField(t, vectors, "controls").AsArray()
	if !ok || len(controls) != 2 {
		t.Fatalf("expected 2 controls, got %d", len(controls))
	}
	highSlot := false
	for _, c := range controls {
		if jsonU64(t, jsonField(t, c, "slot")) >= 14 {
			highSlot = true
		}
	}
	if !highSlot {
		t.Fatalf("expected at least one high slot >= 14")
	}
	routeFields := [][2]string{
		{"root_version", "RootVersion"},
		{"account_version", "AccountVersion"},
		{"type_cursor", "TypeCursor"},
		{"type_length", "TypeLength"},
		{"sign_cursor", "SignCursor"},
		{"sign_length", "SignLength"},
		{"value_cursor", "ValueCursor"},
		{"value_length", "ValueLength"},
		{"selected_record_index", "SelectedRecordIndex"},
		{"selected_payload_offset", "SelectedPayloadOffset"},
		{"selected_window_offset", "SelectedWindowOffset"},
	}
	ctx := context.Background()
	for i, c := range controls {
		container := jsonBytes(t, jsonField(t, c, "container"))
		hw := jsonBytes(t, jsonField(t, c, "hardware"))
		sinf := jsonBytes(t, jsonField(t, c, "sinf"))
		decoded, err := Decode(ctx, container, hw)
		if err != nil {
			t.Fatalf("control[%d]: Decode: %v", i, err)
		}
		if got := SHA256Hex(decoded.Body.Bytes()); got != jsonString(t, jsonField(t, c, "body_sha256")) {
			t.Fatalf("control[%d]: body_sha256=%s", i, got)
		}
		res, err := Recover(ctx, container, hw, sinf)
		if err != nil {
			t.Fatalf("control[%d]: Recover: %v", i, err)
		}
		if got := SHA256Hex(res.Model.Bytes()); got != jsonString(t, jsonField(t, c, "model_sha256")) {
			t.Fatalf("control[%d]: model_sha256=%s", i, got)
		}
		if res.StateSHA256 != jsonString(t, jsonField(t, c, "state_sha256")) {
			t.Fatalf("control[%d]: state_sha256=%s", i, res.StateSHA256)
		}
		if uint64(res.Layout.SelectedSlot) != jsonU64(t, jsonField(t, c, "slot")) {
			t.Fatalf("control[%d]: slot mismatch", i)
		}
		if uint64(res.Layout.SourceBytes) != jsonU64(t, jsonField(t, c, "source_bytes")) {
			t.Fatalf("control[%d]: source_bytes mismatch", i)
		}
		route := res.Route.ToJSON()
		refRoute := jsonField(t, c, "route")
		for _, pair := range routeFields {
			if route.Get(pair[0]).Dump() != refRoute.Get(pair[1]).Dump() {
				t.Fatalf("control[%d]: route field %s mismatch: %s vs %s", i, pair[0], route.Get(pair[0]).Dump(), refRoute.Get(pair[1]).Dump())
			}
		}
		model, err := ParseCurrentSinfModel(res.Model.Bytes())
		if err != nil {
			t.Fatalf("control[%d]: ParseCurrentSinfModel: %v", i, err)
		}
		if _, err := model.LogicalKey(sinf); err != nil {
			t.Fatalf("control[%d]: LogicalKey: %v", i, err)
		}
		diag, err := InspectSinf(sinf)
		if err != nil || !diag.CurrentLayout {
			t.Fatalf("control[%d]: InspectSinf current_layout=%v err=%v", i, diag.CurrentLayout, err)
		}
	}
}

func TestRejectsMetadataFallbackTamperingUnknownTagsAndCancellation(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-recovery-public-vectors.json")
	controls, _ := jsonField(t, vectors, "controls").AsArray()
	ctx := context.Background()
	for i, c := range controls {
		container := jsonBytes(t, jsonField(t, c, "container"))
		hw := jsonBytes(t, jsonField(t, c, "hardware"))
		sinf := jsonBytes(t, jsonField(t, c, "sinf"))
		if _, err := Recover(ctx, container, hw, jsonBytes(t, jsonField(t, c, "trap_sinf"))); err == nil {
			t.Fatalf("control[%d]: trap_sinf must fail", i)
		}
		for _, off := range []int{0, len(container) / 2, len(container) - 1} {
			changed := append([]byte(nil), container...)
			changed[off] ^= 1
			if _, err := Recover(ctx, changed, hw, sinf); err == nil {
				t.Fatalf("control[%d]: tampered container at %d must fail", i, off)
			}
		}
		sel, err := ParseSinfSelector(sinf)
		if err != nil {
			t.Fatalf("control[%d]: ParseSinfSelector: %v", i, err)
		}
		decoded, err := Decode(ctx, container, hw)
		if err != nil {
			t.Fatalf("control[%d]: Decode: %v", i, err)
		}
		decoded.Body.Bytes()[decoded.Layout.RootCursor+4] ^= 1
		if _, err := Select(ctx, decoded.Body.Bytes(), hw, sel); err == nil {
			t.Fatalf("control[%d]: mutated tag must fail", i)
		}
		otherHW := append([]byte(nil), hw...)
		otherHW[0] ^= 1
		if _, err := Recover(ctx, container, otherHW, sinf); err == nil {
			t.Fatalf("control[%d]: wrong hardware must fail", i)
		}
		expectCancelled(t, func(cctx context.Context) error {
			_, err := Recover(cctx, container, hw, sinf)
			return err
		})
	}
}

func TestRecoveryFailuresCarryModelPreparationContext(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-recovery-public-vectors.json")
	controls, _ := jsonField(t, vectors, "controls").AsArray()
	c := controls[0]
	container := jsonBytes(t, jsonField(t, c, "container"))
	hw := jsonBytes(t, jsonField(t, c, "hardware"))
	container[len(container)-1] ^= 1
	_, err := Recover(context.Background(), container, hw, jsonBytes(t, jsonField(t, c, "sinf")))
	expectErrorMsg(t, err, "Model preparation checks failed")
}

func TestOuterCompleteSemanticIterationsMatchPinnedGo(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-outer-public-vectors.json")
	iterations, ok := jsonField(t, vectors, "iterations").AsArray()
	if !ok || len(iterations) != 32 {
		t.Fatalf("expected 32 iterations, got %d", len(iterations))
	}
	kX1 := [3]uint32{0x60319d83, 0x60319e4b, 0x60319d87}
	ctx := context.Background()
	for _, vec := range iterations {
		n := uint32(jsonU64(t, jsonField(t, vec, "index")))
		var table [167]uint32
		for i := uint32(0); i < 167; i++ {
			table[i] = (i+1)*0x9e3779b9 ^ n*0x1234567
		}
		var state OuterState
		for i := uint32(0); i < 5; i++ {
			state.Words[i] = (i+1)*0x31415927 ^ n*0x1b2b3b4b
		}
		for i := uint32(0); i < 6; i++ {
			state.Hardware[i] = byte(n*17 + i*37)
		}
		state.HardwareIndex = int(n % 6)
		for i := range state.Codec {
			state.Codec[i] = byte(uint32(i)*29 + n*13)
		}
		for i := range state.Source {
			state.Source[i] = byte(uint32(i)*31 + n*19)
		}
		for i := range state.Tail {
			state.Tail[i] = byte(uint32(i)*41 + n*3)
		}
		for i := range state.Writer {
			state.Writer[i] = byte(uint32(i)*43 + n*5)
		}
		state.OptionalWord = 0
		x1 := kX1[n%3]
		seed := n*0xf1234567 + 0x0a782fec
		next, err := FullIteration(ctx, &table, (n*13)%167, &state, &x1, &seed)
		if err != nil {
			t.Fatalf("iter[%d]: FullIteration: %v", n, err)
		}
		if uint64(next) != jsonU64(t, jsonField(t, vec, "next")) {
			t.Fatalf("iter[%d]: next=%d, want %d", n, next, jsonU64(t, jsonField(t, vec, "next")))
		}
		h := sha256.New()
		putWord := func(w uint32) {
			var le [4]byte
			binary.LittleEndian.PutUint32(le[:], w)
			h.Write(le[:])
		}
		for _, w := range table {
			putWord(w)
		}
		for _, w := range state.Words {
			putWord(w)
		}
		h.Write(state.Hardware[:])
		h.Write([]byte{byte(state.HardwareIndex)})
		h.Write(state.Codec[:])
		h.Write(state.Source[:])
		h.Write(state.Tail[:])
		h.Write(state.Writer[:])
		putWord(state.OptionalWord)
		putWord(x1)
		putWord(seed)
		if got := Hex(h.Sum(nil)); got != jsonString(t, jsonField(t, vec, "sha256")) {
			t.Fatalf("iter[%d]: sha256=%s, want %s", n, got, jsonString(t, jsonField(t, vec, "sha256")))
		}
	}
}

func TestOuterDerivesContentSelectedBoundaryAndSourceMatchingGo(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-outer-public-vectors.json")
	container := jsonBytes(t, jsonField(t, vectors, "container"))
	hw := jsonBytes(t, jsonField(t, vectors, "hardware"))
	ctx := context.Background()
	derived, err := DeriveSelectionSource(ctx, container, hw)
	if err != nil {
		t.Fatalf("DeriveSelectionSource: %v", err)
	}
	layout := jsonField(t, vectors, "layout")
	expected := OuterLayout{
		CodecBytes:      int(jsonU64(t, jsonField(t, layout, "codec_bytes"))),
		PayloadOffset:   int(jsonU64(t, jsonField(t, layout, "payload_offset"))),
		PayloadBytes:    int(jsonU64(t, jsonField(t, layout, "payload_bytes"))),
		SourceBytes:     int(jsonU64(t, jsonField(t, layout, "source_bytes"))),
		SelectorModulus: int(jsonU64(t, jsonField(t, layout, "selector_modulus"))),
		SelectedSlot:    int(jsonU64(t, jsonField(t, layout, "selected_slot"))),
		RootCursor:      int(jsonU64(t, jsonField(t, layout, "root_cursor"))),
		Iterations:      int(jsonU64(t, jsonField(t, layout, "iterations"))),
	}
	if derived.Layout != expected {
		t.Fatalf("layout mismatch: %+v vs %+v", derived.Layout, expected)
	}
	if got := SHA256Hex(derived.Source.Bytes()); got != jsonString(t, jsonField(t, vectors, "source_sha256")) {
		t.Fatalf("source_sha256=%s", got)
	}
	changed := append([]byte(nil), container...)
	changed[derived.Layout.PayloadOffset+17] ^= 1
	other, err := DeriveSelectionSource(ctx, changed, hw)
	if err != nil {
		t.Fatalf("DeriveSelectionSource(changed payload): %v", err)
	}
	if !bytes.Equal(other.Source.Bytes(), derived.Source.Bytes()) {
		t.Fatalf("payload change should not alter selection source")
	}
	if _, err := DeriveSelectionSource(ctx, container[:len(container)-1], hw); err == nil {
		t.Fatalf("truncated container must fail")
	}
	if _, err := DeriveSelectionSource(ctx, container, hw[:5]); err == nil {
		t.Fatalf("short hardware must fail")
	}
	changed[3] ^= 1
	if _, err := DeriveSelectionSource(ctx, changed, hw); err == nil {
		t.Fatalf("header change must fail")
	}
	expectCancelled(t, func(cctx context.Context) error {
		_, err := DeriveSelectionSource(cctx, container, hw)
		return err
	})
}

func TestStateAuthenticatesKnownAnswerAndRejectsChangedBoundaries(t *testing.T) {
	source := make([]byte, 256)
	for i := 0; i < 16; i++ {
		source[i] = byte(i) ^ 0x1b
	}
	container := append([]byte{0, 7, 0, 11}, []byte("public synthetic authentication fixture")...)
	container = append(container, 0x75, 0xd6, 0x82, 0xd7, 0x3c, 0xa1, 0x53, 0x47,
		0x16, 0xa0, 0x2f, 0xa2, 0x47, 0x9b, 0x3f, 0xae)
	ctx := context.Background()
	if err := AuthenticateContainer(ctx, container, source); err != nil {
		t.Fatalf("AuthenticateContainer: %v", err)
	}
	for _, off := range []int{0, 4, len(container) - 1} {
		changed := append([]byte(nil), container...)
		changed[off] ^= 1
		if err := AuthenticateContainer(ctx, changed, source); err == nil {
			t.Fatalf("changed byte at %d must fail", off)
		}
	}
	source[0] ^= 1
	if err := AuthenticateContainer(ctx, container, source); err == nil {
		t.Fatalf("changed source must fail")
	}
	for _, length := range []int{0, 15, 32, 255, 257, 321, 336} {
		if err := AuthenticateContainer(ctx, container, make([]byte, length)); err == nil {
			t.Fatalf("source length %d must fail", length)
		}
	}
}

func TestTagsMatchPinnedGoCodebooks(t *testing.T) {
	vectors := loadVectors(t, "fairplay-current-tag-public-vectors.json")
	items, ok := vectors.AsArray()
	if !ok || len(items) != 32 {
		t.Fatalf("expected 32 tag vectors, got %d", len(items))
	}
	ctx := context.Background()
	for i, vec := range items {
		hw := jsonBytes(t, jsonField(t, vec, "hardware"))
		before := append([]byte(nil), hw...)
		cb, err := GenerateCodebook(ctx, hw)
		if err != nil {
			t.Fatalf("tag[%d]: GenerateCodebook: %v", i, err)
		}
		h := sha256.New()
		for _, word := range cb.Words {
			var be [4]byte
			binary.BigEndian.PutUint32(be[:], word)
			h.Write(be[:])
		}
		if got := Hex(h.Sum(nil)); got != jsonString(t, jsonField(t, vec, "sha256")) {
			t.Fatalf("tag[%d]: sha256 mismatch: %s", i, got)
		}
		if !bytes.Equal(hw, before) {
			t.Fatalf("tag[%d]: mutated hardware slice", i)
		}
	}
}

func TestTagsRejectInvalidIdentityAndObserveCancellation(t *testing.T) {
	ctx := context.Background()
	for _, length := range []int{0, 5, 7} {
		if _, err := GenerateCodebook(ctx, make([]byte, length)); err == nil {
			t.Fatalf("length %d must fail", length)
		}
	}
	expectCancelled(t, func(cctx context.Context) error {
		_, err := GenerateCodebook(cctx, []byte{0, 1, 2, 3, 4, 5})
		return err
	})
}

func TestPageMatchesGoPageKeyVectors(t *testing.T) {
	var logical, wrapped Key16
	for i := 0; i < 16; i++ {
		logical[i] = byte(i + 1)
		wrapped[i] = byte(i + 0x40)
	}
	if got := AppMaskFromLogicalKey(logical); got != hex16(t, "788a1ded63ac217fa650e6fc2e1ac183") {
		t.Fatalf("AppMaskFromLogicalKey mismatch: %x", got)
	}
	if got := PageFold(wrapped); got != hex16(t, "7932f6cfdf98456cc67a6a6d742174e2") {
		t.Fatalf("PageFold mismatch: %x", got)
	}
	deriver, err := PageKeyDeriverFromLogicalKey(logical)
	if err != nil {
		t.Fatalf("PageKeyDeriverFromLogicalKey: %v", err)
	}
	if got := deriver.PageKey(wrapped[:], 0x4000); got != hex16(t, "1ab89876c564bd74ad78399082aac803") {
		t.Fatalf("PageKey(0x4000) mismatch: %x", got)
	}
	if got := deriver.PageKey(wrapped[:], 0x5000); got != hex16(t, "69697c739ee6d719220cdf18efe879e4") {
		t.Fatalf("PageKey(0x5000) mismatch: %x", got)
	}
}
