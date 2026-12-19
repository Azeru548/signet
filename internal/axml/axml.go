// Package axml parses Android binary XML files (AndroidManifest.xml).
// It reads the chunk format directly so no Android SDK is needed.
package axml

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf16"
)

const (
	chunkStringPool   = 0x0001
	chunkResourceMap  = 0x0180
	chunkStartElement = 0x0102
	chunkEndElement   = 0x0103
)

// Node is one element in the XML tree. Attrs holds attribute local names
// (for example "name" or "exported") mapped to their string values.
type Node struct {
	Name     string
	Attrs    map[string]string
	Children []*Node
}

// Attr returns the value of an attribute, or "" when it is missing.
func (n *Node) Attr(name string) string {
	if n == nil {
		return ""
	}
	return n.Attrs[name]
}

// Child returns the first child with the given name, or nil.
func (n *Node) Child(name string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// ChildrenNamed returns all children with the given name.
func (n *Node) ChildrenNamed(name string) []*Node {
	if n == nil {
		return nil
	}
	var out []*Node
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

type parser struct {
	data   []byte
	pool   []string
	resMap []uint32
}

// Parse decodes a binary XML document and returns its root element.
func Parse(data []byte) (*Node, error) {
	if len(data) < 8 {
		return nil, errors.New("manifest too short")
	}
	typ := binary.LittleEndian.Uint16(data[0:2])
	if typ != 0x0003 {
		return nil, fmt.Errorf("not a binary XML file (chunk type 0x%04x)", typ)
	}
	p := &parser{data: data}
	var root *Node
	var stack []*Node

	off := int(binary.LittleEndian.Uint16(data[2:4]))
	if off < 8 {
		off = 8
	}
	for off+8 <= len(data) {
		ct := binary.LittleEndian.Uint16(data[off : off+2])
		hs := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		cs := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if cs < 8 || off+cs > len(data) {
			break
		}
		switch ct {
		case chunkStringPool:
			if err := p.parseStringPool(off, hs); err != nil {
				return nil, err
			}
		case chunkResourceMap:
			n := (cs - hs) / 4
			p.resMap = make([]uint32, 0, n)
			for i := 0; i < n; i++ {
				pos := off + hs + i*4
				if pos+4 > off+cs {
					break
				}
				p.resMap = append(p.resMap, binary.LittleEndian.Uint32(data[pos:pos+4]))
			}
		case chunkStartElement:
			node, err := p.parseStartElement(off, cs)
			if err != nil {
				return nil, err
			}
			if len(stack) == 0 {
				if root == nil {
					root = node
				} else {
					root.Children = append(root.Children, node)
				}
			} else {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, node)
			}
			stack = append(stack, node)
		case chunkEndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
		off += cs
	}
	if root == nil {
		return nil, errors.New("no root element in manifest")
	}
	return root, nil
}

func (p *parser) parseStringPool(off, hs int) error {
	if hs < 28 || off+28 > len(p.data) {
		return errors.New("bad string pool header")
	}
	count := int(binary.LittleEndian.Uint32(p.data[off+8 : off+12]))
	flags := binary.LittleEndian.Uint32(p.data[off+16 : off+20])
	stringsStart := int(binary.LittleEndian.Uint32(p.data[off+20 : off+24]))
	isUTF8 := flags&(1<<8) != 0
	base := off + stringsStart
	p.pool = make([]string, count)
	for i := 0; i < count; i++ {
		pos := off + hs + i*4
		if pos+4 > len(p.data) {
			break
		}
		so := int(binary.LittleEndian.Uint32(p.data[pos : pos+4]))
		s, err := readPoolString(p.data, base+so, isUTF8)
		if err != nil {
			continue
		}
		p.pool[i] = s
	}
	return nil
}

func readPoolString(data []byte, pos int, isUTF8 bool) (string, error) {
	if pos < 0 || pos >= len(data) {
		return "", errors.New("string out of range")
	}
	if isUTF8 {
		_, n := readLen8(data, pos)
		pos += n
		blen, n2 := readLen8(data, pos)
		pos += n2
		if pos+blen > len(data) {
			return "", errors.New("string out of range")
		}
		return string(data[pos : pos+blen]), nil
	}
	if pos+2 > len(data) {
		return "", errors.New("string out of range")
	}
	v := uint32(uint16(data[pos]) | uint16(data[pos+1])<<8)
	pos += 2
	if v&0x8000 != 0 {
		if pos+2 > len(data) {
			return "", errors.New("string out of range")
		}
		v2 := uint32(uint16(data[pos]) | uint16(data[pos+1])<<8)
		pos += 2
		v = ((v & 0x7fff) << 16) | v2
	}
	n := int(v)
	if n < 0 || pos+n*2 > len(data) {
		return "", errors.New("string out of range")
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(data[pos+i*2]) | uint16(data[pos+i*2+1])<<8
	}
	return string(utf16.Decode(u)), nil
}

func readLen8(data []byte, pos int) (int, int) {
	if pos >= len(data) {
		return 0, 0
	}
	b := data[pos]
	if b&0x80 != 0 {
		if pos+1 >= len(data) {
			return 0, 1
		}
		return int(b&0x7f)<<8 | int(data[pos+1]), 2
	}
	return int(b), 1
}

func (p *parser) parseStartElement(off, cs int) (*Node, error) {
	// ResXMLTree_node (16 bytes) + attrExt (20 bytes).
	if off+36 > len(p.data) {
		return nil, errors.New("truncated start element")
	}
	nameIdx := int(binary.LittleEndian.Uint32(p.data[off+20 : off+24]))
	attrStart := int(binary.LittleEndian.Uint16(p.data[off+24 : off+26]))
	attrSize := int(binary.LittleEndian.Uint16(p.data[off+26 : off+28]))
	attrCount := int(binary.LittleEndian.Uint16(p.data[off+28 : off+30]))
	if attrSize < 20 {
		attrSize = 20
	}
	node := &Node{Name: p.str(nameIdx), Attrs: map[string]string{}}
	pos := off + 16 + attrStart
	for i := 0; i < attrCount; i++ {
		a := pos + i*attrSize
		if a+20 > off+cs || a+20 > len(p.data) {
			break
		}
		nameI := int(binary.LittleEndian.Uint32(p.data[a+4 : a+8]))
		raw := binary.LittleEndian.Uint32(p.data[a+8 : a+12])
		dataType := p.data[a+15]
		data := binary.LittleEndian.Uint32(p.data[a+16 : a+20])
		key := p.str(nameI)
		if key == "" {
			continue
		}
		node.Attrs[key] = p.value(raw, dataType, data)
	}
	return node, nil
}

func (p *parser) str(i int) string {
	if i >= 0 && i < len(p.pool) {
		return p.pool[i]
	}
	return ""
}

func (p *parser) value(raw uint32, dataType byte, data uint32) string {
	if raw != 0xFFFFFFFF {
		return p.str(int(raw))
	}
	switch dataType {
	case 0x03: // TYPE_STRING
		return p.str(int(data))
	case 0x12: // TYPE_INT_BOOLEAN
		if data != 0 {
			return "true"
		}
		return "false"
	case 0x10, 0x11: // TYPE_INT_DEC, TYPE_INT_HEX
		return fmt.Sprintf("%d", int32(data))
	case 0x01: // TYPE_REFERENCE
		return fmt.Sprintf("@0x%08x", data)
	case 0x04: // TYPE_FLOAT
		return fmt.Sprintf("%g", math.Float32frombits(data))
	default:
		return fmt.Sprintf("0x%x", data)
	}
}
