// Package arsc reads Android resource tables (resources.arsc).
// It resolves a resource id, such as an app label reference from the manifest,
// to its string value. No Android SDK is needed.
package arsc

import (
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

const (
	chunkStringPool = 0x0001
	chunkTable      = 0x0002
	chunkPackage    = 0x0200
	chunkType       = 0x0201
)

// type flags inside a ResTable_type chunk.
const (
	typeFlagSparse   = 0x01
	typeFlagOffset16 = 0x02
)

// entry flags inside a ResTable_entry.
const (
	entryFlagComplex = 0x0001
	entryFlagCompact = 0x0008
)

const (
	typeReference = 0x01
	typeString    = 0x03
)

type packageChunk struct {
	id     uint32
	start  int
	end    int
	header int
}

type table struct {
	data     []byte
	strings  []string
	packages []packageChunk
}

// Lookup resolves a resource id (for example 0x7f0e0000) to its string value.
// When several configurations exist, the default one is preferred.
func Lookup(data []byte, resID uint32) (string, bool) {
	t, err := parseTable(data)
	if err != nil {
		return "", false
	}
	return t.resolve(resID, 0)
}

func parseTable(data []byte) (*table, error) {
	if len(data) < 12 {
		return nil, errors.New("resource table too short")
	}
	if u16(data, 0) != chunkTable {
		return nil, errors.New("not a resource table")
	}
	hs := int(u16(data, 2))
	size := int(u32(data, 4))
	if hs < 12 || hs > len(data) {
		return nil, errors.New("bad resource table header")
	}
	if size < hs || size > len(data) {
		size = len(data)
	}
	t := &table{data: data}
	for off := hs; off+8 <= size; {
		ct := u16(data, off)
		chs := int(u16(data, off+2))
		csz := int(u32(data, off+4))
		if chs < 8 || csz < chs || off+csz > size {
			break
		}
		switch ct {
		case chunkStringPool:
			if pool, err := parseStringPool(data[:size], off, csz); err == nil {
				t.strings = pool
			}
		case chunkPackage:
			if chs >= 12 {
				t.packages = append(t.packages, packageChunk{
					id:     u32(data, off+8),
					start:  off,
					end:    off + csz,
					header: chs,
				})
			}
		}
		off += csz
	}
	if len(t.packages) == 0 && t.strings == nil {
		return nil, errors.New("no packages in resource table")
	}
	return t, nil
}

func (t *table) resolve(resID uint32, depth int) (string, bool) {
	if depth > 4 {
		return "", false
	}
	pkgID := (resID >> 24) & 0xff
	typeID := (resID >> 16) & 0xff
	entryIdx := int(resID & 0xffff)

	var fallback string
	haveFallback := false
	for _, p := range t.packages {
		if p.id != pkgID {
			continue
		}
		for off := p.start + p.header; off+8 <= p.end; {
			ct := u16(t.data, off)
			chs := int(u16(t.data, off+2))
			csz := int(u32(t.data, off+4))
			if chs < 8 || csz < chs || off+csz > p.end {
				break
			}
			if ct == chunkType && int(t.data[off+8]) == int(typeID) {
				if typ, val, ok := typeEntry(t.data, off, p.end, entryIdx); ok {
					switch typ {
					case typeReference:
						if s, ok := t.resolve(val, depth+1); ok {
							return s, true
						}
					case typeString:
						if int(val) < len(t.strings) {
							s := t.strings[val]
							if isDefaultConfig(t.data, off) {
								return s, true
							}
							if !haveFallback {
								fallback, haveFallback = s, true
							}
						}
					}
				}
			}
			off += csz
		}
	}
	return fallback, haveFallback
}

// typeEntry reads entry idx from one ResTable_type chunk.
func typeEntry(data []byte, off, pkgEnd, idx int) (typ uint8, val uint32, ok bool) {
	hs := int(u16(data, off+2))
	csz := int(u32(data, off+4))
	if hs < 20 || csz < hs || off+csz > pkgEnd {
		return 0, 0, false
	}
	end := off + csz
	flags := data[off+9]
	count := int(u32(data, off+12))
	entriesStart := int(u32(data, off+16))
	if entriesStart < hs || off+entriesStart > end {
		return 0, 0, false
	}
	offsetsAt := off + hs
	entryOff := -1

	switch {
	case flags&typeFlagSparse != 0:
		for k := 0; k < count; k++ {
			at := offsetsAt + 4*k
			if at+4 > end {
				break
			}
			if int(u16(data, at)) == idx {
				entryOff = 4 * int(u16(data, at+2))
				break
			}
		}
	case flags&typeFlagOffset16 != 0:
		if idx >= count {
			return 0, 0, false
		}
		at := offsetsAt + 2*idx
		if at+2 > end {
			return 0, 0, false
		}
		if v := u16(data, at); v != 0xffff {
			entryOff = 4 * int(v)
		}
	default:
		if idx >= count {
			return 0, 0, false
		}
		at := offsetsAt + 4*idx
		if at+4 > end {
			return 0, 0, false
		}
		if v := u32(data, at); v != 0xffffffff {
			entryOff = int(v)
		}
	}
	if entryOff < 0 {
		return 0, 0, false
	}

	at := off + entriesStart + entryOff
	if at+8 > end {
		return 0, 0, false
	}
	eflags := u16(data, at+2)
	if eflags&entryFlagCompact != 0 {
		// Compact entry: key (2), flags (2), data (4); data type is in the high byte of flags.
		return uint8(eflags >> 8), u32(data, at+4), true
	}
	if eflags&entryFlagComplex != 0 {
		return 0, 0, false
	}
	size := int(u16(data, at))
	valAt := at + size
	if size < 8 || valAt+8 > end {
		return 0, 0, false
	}
	return data[valAt+3], u32(data, valAt+4), true
}

// isDefaultConfig reports whether the ResTable_config at the type chunk is the default one.
// A configuration with only its size field set (all other bytes zero) is the default.
func isDefaultConfig(data []byte, off int) bool {
	if off+24 > len(data) {
		return false
	}
	cfgStart := off + 20
	cfgSize := int(u32(data, cfgStart))
	if cfgSize < 4 || cfgSize > 256 || cfgStart+cfgSize > len(data) {
		return false
	}
	for _, b := range data[cfgStart+4 : cfgStart+cfgSize] {
		if b != 0 {
			return false
		}
	}
	return true
}

func parseStringPool(data []byte, off, chunkSize int) ([]string, error) {
	if off+28 > len(data) || chunkSize < 28 {
		return nil, errors.New("bad string pool")
	}
	hs := int(u16(data, off+2))
	if hs < 28 || off+hs > len(data) {
		return nil, errors.New("bad string pool header")
	}
	end := off + chunkSize
	if end > len(data) {
		end = len(data)
	}
	count := int(u32(data, off+8))
	if max := (chunkSize - hs) / 4; count > max {
		count = max
	}
	if count < 0 {
		count = 0
	}
	flags := u32(data, off+16)
	isUTF8 := flags&(1<<8) != 0
	base := off + int(u32(data, off+20))
	pool := make([]string, count)
	for i := 0; i < count; i++ {
		pos := off + hs + i*4
		if pos+4 > end {
			break
		}
		so := int(u32(data, pos))
		s, ok := readPoolString(data[:end], base+so, isUTF8)
		if ok {
			pool[i] = s
		}
	}
	return pool, nil
}

func readPoolString(data []byte, pos int, isUTF8 bool) (string, bool) {
	if pos < 0 || pos >= len(data) {
		return "", false
	}
	if isUTF8 {
		_, n := readLen8(data, pos)
		pos += n
		blen, n2 := readLen8(data, pos)
		pos += n2
		if blen < 0 || pos+blen > len(data) {
			return "", false
		}
		return string(data[pos : pos+blen]), true
	}
	if pos+2 > len(data) {
		return "", false
	}
	v := uint32(uint16(data[pos]) | uint16(data[pos+1])<<8)
	pos += 2
	if v&0x8000 != 0 {
		if pos+2 > len(data) {
			return "", false
		}
		v2 := uint32(uint16(data[pos]) | uint16(data[pos+1])<<8)
		pos += 2
		v = ((v & 0x7fff) << 16) | v2
	}
	n := int(v)
	if n < 0 || pos+n*2 > len(data) {
		return "", false
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(data[pos+i*2]) | uint16(data[pos+i*2+1])<<8
	}
	return string(utf16.Decode(u)), true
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

func u16(data []byte, off int) uint16 {
	if off < 0 || off+2 > len(data) {
		return 0
	}
	return binary.LittleEndian.Uint16(data[off : off+2])
}

func u32(data []byte, off int) uint32 {
	if off < 0 || off+4 > len(data) {
		return 0
	}
	return binary.LittleEndian.Uint32(data[off : off+4])
}
