package fairplay

import (
	"context"

	"iosstore/core"
)

var currentTreeMask = [16]byte{0x49, 0x8b, 0x22, 0x11, 0x82, 0xb3, 0x19, 0x85,
	0x70, 0xdd, 0x90, 0x4f, 0xd9, 0x8c, 0x93, 0x17}

type currentTreeNode struct {
	offset     int
	length     int
	children   []int
	tag        string
	identifier *uint32
}

// RouteEvidence describes the selected SIDB route.
type RouteEvidence struct {
	RootVersion            uint32
	AccountVersion         uint32
	TypeCursor             int
	TypeLength             int
	SignCursor             int
	SignLength             int
	ValueCursor            int
	ValueLength            int
	SelectedRecordIndex    int
	SelectedPayloadOffset  int
	SelectedWindowOffset   int
}

// ToJSON renders route evidence as an ordered JSON object.
func (r RouteEvidence) ToJSON() core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "root_version", Value: core.JSONUIntValue(uint64(r.RootVersion))},
		core.JSONMember{Key: "account_version", Value: core.JSONUIntValue(uint64(r.AccountVersion))},
		core.JSONMember{Key: "type_cursor", Value: core.JSONUIntValue(uint64(r.TypeCursor))},
		core.JSONMember{Key: "type_length", Value: core.JSONUIntValue(uint64(r.TypeLength))},
		core.JSONMember{Key: "sign_cursor", Value: core.JSONUIntValue(uint64(r.SignCursor))},
		core.JSONMember{Key: "sign_length", Value: core.JSONUIntValue(uint64(r.SignLength))},
		core.JSONMember{Key: "value_cursor", Value: core.JSONUIntValue(uint64(r.ValueCursor))},
		core.JSONMember{Key: "value_length", Value: core.JSONUIntValue(uint64(r.ValueLength))},
		core.JSONMember{Key: "selected_record_index", Value: core.JSONUIntValue(uint64(r.SelectedRecordIndex))},
		core.JSONMember{Key: "selected_payload_offset", Value: core.JSONUIntValue(uint64(r.SelectedPayloadOffset))},
		core.JSONMember{Key: "selected_window_offset", Value: core.JSONUIntValue(uint64(r.SelectedWindowOffset))},
	)
}

// SelectedValue is the selected encrypted value and its route evidence.
type SelectedValue struct {
	Ciphertext SecretKey16
	Evidence   RouteEvidence
}

func treeRaw(data []byte, offset int) uint32 {
	var value uint32
	for i := 0; i < 4; i++ {
		value = (value << 8) | uint32(data[offset+i]^currentTreeMask[(offset+i+12)%16])
	}
	return value
}

func treeWord(data []byte, offset, size int, prefix uint32) uint32 {
	var value uint32
	for i := 0; i < size; i++ {
		value = (value << 8) | uint32(data[offset+i]^currentTreeMask[(offset+i+12)%16])
	}
	bits := uint32(size) * 8
	width := value >> (bits - prefix)
	if width == 0 {
		width = bits
	}
	if width == 32 {
		return value
	}
	return value & ((uint32(1) << width) - 1)
}

func parseCurrentTree(ctx context.Context, data []byte, offset, limit, depth int, nodes *[]currentTreeNode) (int, error) {
	if err := core.CheckOp(ctx); err != nil {
		return 0, err
	}
	if depth > 32 || len(*nodes) >= 4096 || limit > len(data) || offset > limit || limit-offset < 20 {
		return 0, core.NewError("invalid or excessive SIDB tree geometry")
	}
	length := int(treeWord(data, offset, 4, 5))
	if length < 20 || length > limit-offset {
		return 0, core.NewError("invalid SIDB node extent")
	}
	count := int(treeWord(data, offset+14, 2, 4))
	if count > 4096-len(*nodes)-1 {
		return 0, core.NewError("excessive SIDB child count")
	}
	index := len(*nodes)
	*nodes = append(*nodes, currentTreeNode{offset: offset, length: length})
	end := offset + length
	if count == 0 {
		return end, nil
	}
	cursor := offset + 20
	for i := 0; i < count; i++ {
		child := len(*nodes)
		(*nodes)[index].children = append((*nodes)[index].children, child)
		next, err := parseCurrentTree(ctx, data, cursor, end, depth+1, nodes)
		if err != nil {
			return 0, err
		}
		cursor = next
	}
	if cursor != end {
		return 0, core.NewError("SIDB children do not fill their parent")
	}
	return end, nil
}

func uniqueTreeNode(nodes []currentTreeNode, parent int, tag string, id *uint32) (int, error) {
	found := -1
	for _, index := range nodes[parent].children {
		node := nodes[index]
		if node.tag != tag || (id != nil && (node.identifier == nil || *node.identifier != *id)) {
			continue
		}
		if found >= 0 {
			return 0, core.NewError("duplicate selected SIDB route tag")
		}
		found = index
	}
	if found < 0 {
		return 0, core.NewError("missing selected SIDB route tag")
	}
	return found, nil
}

func unsupportedTreeNode(nodes []currentTreeNode, parent int, tags ...string) error {
	for _, index := range nodes[parent].children {
		for _, tag := range tags {
			if nodes[index].tag == tag {
				return core.NewError("unsupported selected SIDB route")
			}
		}
	}
	return nil
}

func treeVersion(data []byte, node currentTreeNode) (uint32, error) {
	if len(node.children) != 0 || node.length < 36 {
		return 0, core.NewError("invalid SIDB version leaf")
	}
	var value uint32
	for i := 0; i < 4; i++ {
		value = (value << 8) | (treeWord(data, node.offset+20+4*i, 4, 5) & 255)
	}
	if value != 0x10001 && value != 0x10002 {
		return 0, core.NewError("unsupported SIDB schema version")
	}
	return value, nil
}

// Select deterministically selects an encrypted SIDB value for selector.
func Select(ctx context.Context, body, hardware []byte, selector SinfSelector) (SelectedValue, error) {
	if len(body) > 1<<20 {
		return SelectedValue{}, core.NewError("SIDB body exceeds the supported bound")
	}
	cursor, err := RootCursor(hardware)
	if err != nil {
		return SelectedValue{}, err
	}
	codebook, err := GenerateCodebook(ctx, hardware)
	if err != nil {
		return SelectedValue{}, err
	}
	defer codebook.Wipe()
	var nodes []currentTreeNode
	end, err := parseCurrentTree(ctx, body, cursor, len(body), 1, &nodes)
	if err != nil {
		return SelectedValue{}, err
	}
	if len(body)-end > 15 {
		return SelectedValue{}, core.NewError("excessive SIDB trailing padding")
	}
	for i := range nodes {
		node := &nodes[i]
		code := treeRaw(body, node.offset+4)
		position := -1
		for j, word := range codebook.Words {
			if word == code {
				position = j
				break
			}
		}
		if position < 0 {
			return SelectedValue{}, core.NewError("unknown SIDB tag constructor code")
		}
		node.tag = SemanticTags[position]
		if node.tag == "user" {
			value := treeRaw(body, node.offset+8)*0xa46fd0ff + 0xfe063531
			node.identifier = &value
		} else if node.tag == "key " || node.tag == "vers" || node.tag == "type" || node.tag == "sign" {
			value := treeWord(body, node.offset+8, 4, 5)
			node.identifier = &value
		}
	}
	if nodes[0].tag != "sean" {
		return SelectedValue{}, core.NewError("unsupported SIDB root tag")
	}
	if err := unsupportedTreeNode(nodes, 0, "divi"); err != nil {
		return SelectedValue{}, err
	}
	one := uint32(1)
	versIndex, err := uniqueTreeNode(nodes, 0, "vers", &one)
	if err != nil {
		return SelectedValue{}, err
	}
	rootVersion, err := treeVersion(body, nodes[versIndex])
	if err != nil {
		return SelectedValue{}, err
	}
	group, err := uniqueTreeNode(nodes, 0, "grup", nil)
	if err != nil {
		return SelectedValue{}, err
	}
	user, err := uniqueTreeNode(nodes, group, "user", &selector.User)
	if err != nil {
		return SelectedValue{}, err
	}
	userVers, err := uniqueTreeNode(nodes, user, "vers", &one)
	if err != nil {
		return SelectedValue{}, err
	}
	accountVersion, err := treeVersion(body, nodes[userVers])
	if err != nil {
		return SelectedValue{}, err
	}
	if accountVersion != 0x10002 {
		return SelectedValue{}, core.NewError("unsupported SIDB account schema")
	}
	if err := unsupportedTreeNode(nodes, user, "gval"); err != nil {
		return SelectedValue{}, err
	}
	key, err := uniqueTreeNode(nodes, user, "key ", &selector.Key)
	if err != nil {
		return SelectedValue{}, err
	}
	typeIndex, err := uniqueTreeNode(nodes, key, "type", &one)
	if err != nil {
		return SelectedValue{}, err
	}
	typeNode := nodes[typeIndex]
	if len(typeNode.children) != 0 || typeNode.length != 24 {
		return SelectedValue{}, core.NewError("unsupported SIDB type leaf")
	}
	signIndex, err := uniqueTreeNode(nodes, key, "sign", &one)
	if err != nil {
		return SelectedValue{}, err
	}
	sign := nodes[signIndex]
	if len(sign.children) != 0 || sign.length != 148 {
		return SelectedValue{}, core.NewError("unsupported SIDB sign leaf")
	}
	if err := unsupportedTreeNode(nodes, key, "salt", "iviv", "dong"); err != nil {
		return SelectedValue{}, err
	}
	valueIndex, err := uniqueTreeNode(nodes, key, "valu", nil)
	if err != nil {
		return SelectedValue{}, err
	}
	value := nodes[valueIndex]
	if len(nodes[key].children) == 0 || nodes[key].children[0] != valueIndex || len(value.children) != 0 ||
		value.length != 36 {
		return SelectedValue{}, core.NewError("unsupported SIDB selected value leaf")
	}
	offset := value.offset + 20
	var selected SelectedValue
	for i := 0; i < 4; i++ {
		v := treeRaw(body, offset+i*4)*0xa46fd0ff + 0xfe063531
		putBE32(selected.Ciphertext.Bytes[i*4:i*4+4], v)
	}
	recordIndex := 0
	for i := 0; i < valueIndex; i++ {
		if len(nodes[i].children) == 0 && nodes[i].length == 36 {
			recordIndex++
		}
	}
	selected.Evidence = RouteEvidence{
		RootVersion:           rootVersion,
		AccountVersion:        accountVersion,
		TypeCursor:            typeNode.offset,
		TypeLength:            typeNode.length,
		SignCursor:            sign.offset,
		SignLength:            sign.length,
		ValueCursor:           value.offset,
		ValueLength:           value.length,
		SelectedRecordIndex:   recordIndex,
		SelectedPayloadOffset: offset,
		SelectedWindowOffset:  0,
	}
	for i := range nodes {
		nodes[i].offset = 0
		nodes[i].length = 0
		nodes[i].identifier = nil
	}
	return selected, nil
}
