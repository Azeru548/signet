package arsc

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"signet/internal/axml"
)

func TestLookupRejectsBadData(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("short"), make([]byte, 64)} {
		if s, ok := Lookup(data, 0x7f0e0000); ok {
			t.Errorf("Lookup(%d bytes) = %q, want false", len(data), s)
		}
	}
}

func TestLookupNotesLabel(t *testing.T) {
	apk := filepath.Join("..", "..", "testdata", "notes.apk")
	if _, err := os.Stat(apk); err != nil {
		t.Skip("testdata/notes.apk is not present")
	}
	zr, err := zip.OpenReader(apk)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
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
