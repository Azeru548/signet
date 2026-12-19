// Package testapk builds small APK files in memory for tests.
// It needs no Android SDK and no files from testdata/.
package testapk

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"sync"
	"time"
)

// attr is one manifest attribute. When ref is not zero, the value is a
// resource reference such as 0x7f0e0000, not plain text.
type attr struct {
	name  string
	value string
	ref   uint32
}

type elem struct {
	name  string
	attrs []attr
	kids  []*elem
}

func el(name string, attrs []attr, kids ...*elem) *elem {
	return &elem{name: name, attrs: attrs, kids: kids}
}

var (
	notesOnce sync.Once
	notesAPK  []byte
)

// BuildNotes returns a small signed APK that looks like a notes app:
// package org.fossify.notes, version 1.7.0 (13), label "Notes", four native
// libraries and a tiny DEX file. The result is cached so every call returns
// the same bytes.
func BuildNotes() []byte {
	notesOnce.Do(func() {
		notesAPK = buildNotes()
	})
	return append([]byte(nil), notesAPK...)
}

func buildNotes() []byte {
	root := el("manifest", []attr{
		{name: "package", value: "org.fossify.notes"},
		{name: "versionName", value: "1.7.0"},
		{name: "versionCode", value: "13"},
	},
		el("uses-sdk", []attr{
			{name: "minSdkVersion", value: "24"},
			{name: "targetSdkVersion", value: "34"},
		}),
		el("uses-permission", []attr{
			{name: "name", value: "android.permission.INTERNET"},
		}),
		el("application", []attr{
			{name: "label", ref: 0x7f0e0000},
			{name: "allowBackup", value: "false"},
			{name: "usesCleartextTraffic", value: "false"},
		},
			el("activity", []attr{
				{name: "name", value: ".MainActivity"},
				{name: "exported", value: "true"},
			}),
		),
	)

	certDER := newTestCert()
	return makeZip([]zipEntry{
		{"AndroidManifest.xml", buildXML(root)},
		{"resources.arsc", resourceTable(0x7f0e0000, "Notes")},
		{"classes.dex", []byte("dex\n035\x00signet test app classes")},
		{"lib/arm64-v8a/libandroidx.graphics.path.so", []byte("\x7fELF signet test native library")},
		{"lib/arm64-v8a/libnative.so", []byte("\x7fELF signet test native library")},
		{"lib/armeabi-v7a/libnative.so", []byte("\x7fELF signet test native library")},
		{"lib/x86_64/libnative.so", []byte("\x7fELF signet test native library")},
		{"META-INF/CERT.RSA", pkcs7(certDER)},
	})
}

type zipEntry struct {
	name string
	data []byte
}

func makeZip(files []zipEntry) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(f.data); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func newTestCert() []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Notes Test", Organization: []string{"Signet Test"}},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	return der
}

// pkcs7 wraps one certificate in a minimal PKCS#7 SignedData block, like the
// META-INF/CERT.RSA file of a v1-signed APK.
func pkcs7(certDER []byte) []byte {
	sd := struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		ContentInfo      asn1.RawValue
		Certificates     asn1.RawValue
	}{
		Version:          1,
		DigestAlgorithms: asn1.RawValue{Class: 0, Tag: 17, IsCompound: true},
		ContentInfo:      asn1.RawValue{Class: 0, Tag: 16, IsCompound: true},
		Certificates:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: certDER},
	}
	sdBytes, err := asn1.Marshal(sd)
	if err != nil {
		panic(err)
	}
	ci := struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{
		ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2},
		Content:     asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: sdBytes},
	}
	der, err := asn1.Marshal(ci)
	if err != nil {
		panic(err)
	}
	return der
}

func put16(b []byte, v uint16) []byte {
	return binary.LittleEndian.AppendUint16(b, v)
}

func put32(b []byte, v uint32) []byte {
	return binary.LittleEndian.AppendUint32(b, v)
}

func appendLen8(b []byte, n int) []byte {
	if n < 0x80 {
		return append(b, byte(n))
	}
	return append(b, byte(0x80|(n>>8)), byte(n))
}

// stringPool writes an Android string pool chunk with UTF-8 strings.
func stringPool(strs []string) []byte {
	var data []byte
	offs := make([]uint32, len(strs))
	for i, s := range strs {
		offs[i] = uint32(len(data))
		data = appendLen8(data, len([]rune(s))) // UTF-16 length
		data = appendLen8(data, len(s))         // byte length
		data = append(data, s...)
		data = append(data, 0)
	}
	start := 28 + 4*len(strs)
	size := start + len(data)
	b := make([]byte, 0, size)
	b = put16(b, 0x0001) // chunkStringPool
	b = put16(b, 28)     // header size
	b = put32(b, uint32(size))
	b = put32(b, uint32(len(strs))) // string count
	b = put32(b, 0)                 // style count
	b = put32(b, 0x100)             // UTF-8 flag
	b = put32(b, uint32(start))     // strings start
	b = put32(b, 0)                 // styles start
	for _, o := range offs {
		b = put32(b, o)
	}
	b = append(b, data...)
	return b
}

// buildXML encodes an element tree as Android binary XML (AndroidManifest.xml).
func buildXML(root *elem) []byte {
	idx := map[string]uint32{}
	var pool []string
	add := func(s string) uint32 {
		if i, ok := idx[s]; ok {
			return i
		}
		i := uint32(len(pool))
		pool = append(pool, s)
		idx[s] = i
		return i
	}
	var collect func(e *elem)
	collect = func(e *elem) {
		add(e.name)
		for _, a := range e.attrs {
			add(a.name)
			if a.ref == 0 {
				add(a.value)
			}
		}
		for _, k := range e.kids {
			collect(k)
		}
	}
	collect(root)

	var body []byte
	var emit func(e *elem)
	emit = func(e *elem) {
		n := len(e.attrs)
		c := make([]byte, 0, 36+20*n)
		c = put16(c, 0x0102) // chunkStartElement
		c = put16(c, 16)     // header size
		c = put32(c, uint32(36+20*n))
		c = put32(c, 1)          // line number
		c = put32(c, 0xFFFFFFFF) // comment
		c = put32(c, 0xFFFFFFFF) // namespace
		c = put32(c, idx[e.name])
		c = put16(c, 20) // attribute start
		c = put16(c, 20) // attribute size
		c = put16(c, uint16(n))
		c = put16(c, 0) // id index
		c = put16(c, 0) // class index
		c = put16(c, 0) // style index
		for _, a := range e.attrs {
			c = put32(c, 0xFFFFFFFF) // namespace
			c = put32(c, idx[a.name])
			if a.ref != 0 {
				c = put32(c, 0xFFFFFFFF) // raw value: none
				c = put16(c, 8)          // typed value size
				c = append(c, 0, 0x01)   // res0, TYPE_REFERENCE
				c = put32(c, a.ref)
			} else {
				vi := idx[a.value]
				c = put32(c, vi)       // raw value: string index
				c = put16(c, 8)        // typed value size
				c = append(c, 0, 0x03) // res0, TYPE_STRING
				c = put32(c, vi)
			}
		}
		body = append(body, c...)
		for _, k := range e.kids {
			emit(k)
		}
		ec := make([]byte, 0, 24)
		ec = put16(ec, 0x0103) // chunkEndElement
		ec = put16(ec, 16)     // header size
		ec = put32(ec, 24)
		ec = put32(ec, 1)          // line number
		ec = put32(ec, 0xFFFFFFFF) // comment
		ec = put32(ec, 0xFFFFFFFF) // namespace
		ec = put32(ec, idx[e.name])
		body = append(body, ec...)
	}
	emit(root)

	head := make([]byte, 8)
	binary.LittleEndian.PutUint16(head[0:], 0x0003) // XML
	binary.LittleEndian.PutUint16(head[2:], 8)      // header size
	sp := stringPool(pool)
	binary.LittleEndian.PutUint32(head[4:], uint32(8+len(sp)+len(body)))
	out := append(head, sp...)
	return append(out, body...)
}

// resourceTable builds a resources.arsc table with one string entry at resID.
func resourceTable(resID uint32, label string) []byte {
	sp := stringPool([]string{label})
	typeID := byte((resID >> 16) & 0xff)
	entryIdx := int(resID & 0xffff)

	// Type chunk: header (24 bytes), entry offsets, one entry (16 bytes).
	offsetsLen := 4 * (entryIdx + 1)
	entriesStart := 24 + offsetsLen
	typeSize := entriesStart + 16
	tc := make([]byte, 0, typeSize)
	tc = put16(tc, 0x0201) // ResTable_type
	tc = put16(tc, 24)     // header size
	tc = put32(tc, uint32(typeSize))
	tc = append(tc, typeID, 0) // type id, flags
	tc = put16(tc, 0)          // reserved
	tc = put32(tc, uint32(entryIdx+1))
	tc = put32(tc, uint32(entriesStart))
	tc = put32(tc, 4) // config size, default config
	for i := 0; i < entryIdx; i++ {
		tc = put32(tc, 0xFFFFFFFF)
	}
	tc = put32(tc, 0)        // this entry starts at offset 0
	tc = put16(tc, 8)        // ResTable_entry size
	tc = put16(tc, 0)        // flags
	tc = put32(tc, 0)        // key string index
	tc = put16(tc, 8)        // Res_value size
	tc = append(tc, 0, 0x03) // res0, TYPE_STRING
	tc = put32(tc, 0)        // value string index

	// Package chunk: header (12 bytes) + type chunk.
	pkg := make([]byte, 0, 12+len(tc))
	pkg = put16(pkg, 0x0200) // ResTable_package
	pkg = put16(pkg, 12)
	pkg = put32(pkg, uint32(12+len(tc)))
	pkg = put32(pkg, 0x7f) // package id
	pkg = append(pkg, tc...)

	// Table chunk header (12 bytes) + string pool + package.
	size := 12 + len(sp) + len(pkg)
	head := make([]byte, 0, 12)
	head = put16(head, 0x0002) // ResTable
	head = put16(head, 12)
	head = put32(head, uint32(size))
	head = put32(head, 1) // package count
	out := append(head, sp...)
	return append(out, pkg...)
}
