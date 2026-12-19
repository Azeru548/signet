package arsc

import (
	"archive/zip"
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"

	"signet/internal/axml"
	"signet/internal/testapk"
)

func TestLookupRejectsBadData(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("short"), make([]byte, 64)} {
		if s, ok := Lookup(data, 0x7f0e0000); ok {
			t.Errorf("Lookup(%d bytes) = %q, want false", len(data), s)
		}
	}
}

func TestLookupNotesLabel(t *testing.T) {
	apk := testapk.BuildNotes()
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	var manifest, table []byte
	for _, f := range zr.File {
		if f.Name != "AndroidManifest.xml" && f.Name != "resources.arsc" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == "AndroidManifest.xml" {
			manifest = b
		} else {
			table = b
		}
	}
	root, err := axml.Parse(manifest)
	if err != nil {
		t.Fatal(err)
	}
	labelRef := root.Child("application").Attr("label")
	if !strings.HasPrefix(labelRef, "@0x") {
		t.Fatalf("expected a resource reference label in the test APK, got %q", labelRef)
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(labelRef, "@"), 0, 32)
	if err != nil {
		t.Fatalf("bad label reference %q: %v", labelRef, err)
	}
	id := uint32(v)
	got, ok := Lookup(table, id)
	if !ok || got == "" {
		t.Fatalf("Lookup(%s) = %q, %v; want the app label", labelRef, got, ok)
	}
	if _, ok := Lookup(table, 0x7f00ffff); ok {
		t.Error("Lookup of a missing resource id should fail")
	}
}
