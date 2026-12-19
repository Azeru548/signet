package scan

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"signet/internal/testapk"
)

func notesPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "notes.apk")
	if err := os.WriteFile(p, testapk.BuildNotes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func zipEntry(t *testing.T, apk, name string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(apk)
	if err != nil {
		t.Fatalf("open %s: %v", apk, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s in %s: %v", name, apk, err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s in %s: %v", name, apk, err)
		}
		return b
	}
	t.Fatalf("%s not found in %s", name, apk)
	return nil
}

func writeAPK(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hasFinding(r *Report, titlePart string) bool {
	for _, f := range r.Findings {
		if strings.Contains(f.Title, titlePart) {
			return true
		}
	}
	return false
}

func findingByTitle(r *Report, titlePart string) *Finding {
	for i := range r.Findings {
		if strings.Contains(r.Findings[i].Title, titlePart) {
			return &r.Findings[i]
		}
	}
	return nil
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestScanResolvesLabelAndNativeLibs(t *testing.T) {
	p := notesPath(t)
	rep, err := ScanFile(p)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if rep.App.Label == "" || strings.HasPrefix(rep.App.Label, "@") {
		t.Fatalf("label not resolved: %q", rep.App.Label)
	}
	if rep.Stats.NativeFiles != 4 || len(rep.NativeLibs) != 4 {
		t.Fatalf("native libs = %v (stat %d), want 4", rep.NativeLibs, rep.Stats.NativeFiles)
	}
	if !hasString(rep.NativeLibs, "lib/arm64-v8a/libandroidx.graphics.path.so") {
		t.Errorf("native lib list missing arm64 entry: %v", rep.NativeLibs)
	}
	if rep.Stats.NativeBytes <= 0 {
		t.Errorf("native bytes = %d, want > 0", rep.Stats.NativeBytes)
	}
	if rep.Stats.SplitAPKs != 0 || len(rep.SplitFiles) != 0 {
		t.Errorf("unexpected splits on notes.apk: %v", rep.SplitFiles)
	}
}

func TestScanSplitsAndNativeSignatures(t *testing.T) {
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")
	arscData := zipEntry(t, notes, "resources.arsc")

	dir := t.TempDir()
	base := filepath.Join(dir, "app.apk")
	writeAPK(t, base, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"resources.arsc":      arscData,
	})

	// A split with a DEX file and a native library that carry risky signs.
	split := filepath.Join(dir, "app-splits", "config.en.apk")
	writeAPK(t, split, map[string][]byte{
		"AndroidManifest.xml":       manifest,
		"classes2.dex":              []byte("junk Ldalvik/system/DexClassLoader; http://split.example.net/x"),
		"lib/arm64-v8a/libsplit.so": []byte("\x7fELF com/appsflyer /system/bin/su"),
	})

	rep, err := ScanFile(base)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if rep.App.Label == "" || strings.HasPrefix(rep.App.Label, "@") {
		t.Errorf("label not resolved with splits present: %q", rep.App.Label)
	}
	if len(rep.SplitFiles) != 1 || rep.SplitFiles[0] != "config.en.apk" || rep.Stats.SplitAPKs != 1 {
		t.Errorf("split files = %v (stat %d), want [config.en.apk]", rep.SplitFiles, rep.Stats.SplitAPKs)
	}
	if rep.Stats.DEXFiles != 1 {
		t.Errorf("DEX files = %d, want 1 (from split)", rep.Stats.DEXFiles)
	}
	if !hasString(rep.NativeLibs, "lib/arm64-v8a/libsplit.so") || rep.Stats.NativeFiles != 1 || rep.Stats.NativeBytes <= 0 {
		t.Errorf("native libs = %v (stat %d, bytes %d)", rep.NativeLibs, rep.Stats.NativeFiles, rep.Stats.NativeBytes)
	}
	if rep.Stats.Entries != 5 {
		t.Errorf("entries = %d, want 5 (2 base + 3 split)", rep.Stats.Entries)
	}
	if !hasString(rep.Domains, "split.example.net") {
		t.Errorf("split domain missing: %v", rep.Domains)
	}
	if !hasString(rep.CleartextURLs, "http://split.example.net/x") {
		t.Errorf("split cleartext URL missing: %v", rep.CleartextURLs)
	}
	foundTracker := false
	for _, tr := range rep.Trackers {
		if tr.Name == "AppsFlyer" {
			foundTracker = true
		}
	}
	if !foundTracker {
		t.Errorf("AppsFlyer from native library not found: %v", rep.Trackers)
	}
	if !hasFinding(rep, "Dynamic code loading") {
		t.Errorf("dynamic code finding from split DEX missing: %v", rep.Findings)
	} else {
		f := findingByTitle(rep, "Dynamic code loading")
		if len(f.Evidence) != 1 {
			t.Fatalf("dynamic code evidence = %+v, want 1 entry", f.Evidence)
		}
		ev := f.Evidence[0]
		if ev.File != "classes2.dex" || ev.Match != "Ldalvik/system/DexClassLoader;" {
			t.Errorf("dynamic code evidence = %+v", ev)
		}
		if !strings.Contains(ev.Snippet, "Ldalvik/system/DexClassLoader;") || !strings.Contains(ev.Snippet, "junk") {
			t.Errorf("dynamic code snippet = %q, want context around the match", ev.Snippet)
		}
	}
	if !hasFinding(rep, "Root check") {
		t.Errorf("root check finding from native library missing: %v", rep.Findings)
	} else {
		f := findingByTitle(rep, "Root check")
		if len(f.Evidence) != 1 {
			t.Fatalf("root check evidence = %+v, want 1 entry", f.Evidence)
		}
		ev := f.Evidence[0]
		if ev.File != "lib/arm64-v8a/libsplit.so" {
			t.Errorf("root check evidence file = %q", ev.File)
		}
		if !strings.Contains(ev.Snippet, "/system/bin/su") {
			t.Errorf("root check snippet = %q, want the matched text", ev.Snippet)
		}
	}
}

func TestFindingEvidence(t *testing.T) {
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")

	dir := t.TempDir()
	base := filepath.Join(dir, "app.apk")
	writeAPK(t, base, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"classes.dex":         []byte("prefix words DeviceIdReader getDeviceId tail words\nhttp://helper.example.net/x"),
		"classes2.dex":        []byte("data getImei more"),
		"classes3.dex":        []byte("data getMeid more"),
		"classes4.dex":        []byte("data getSubscriberId more"),
	})

	rep, err := ScanFile(base)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	f := findingByTitle(rep, "Reads device IDs")
	if f == nil {
		t.Fatalf("missing device ID finding: %+v", rep.Findings)
	}
	if len(f.Evidence) != 3 {
		t.Fatalf("evidence = %+v, want 3 entries (cap)", f.Evidence)
	}
	if f.Evidence[0].File != "classes.dex" || f.Evidence[0].Match != "getDeviceId" {
		t.Errorf("evidence[0] = %+v, want classes.dex / getDeviceId", f.Evidence[0])
	}
	if f.Evidence[1].File != "classes2.dex" || f.Evidence[1].Match != "getImei" {
		t.Errorf("evidence[1] = %+v, want classes2.dex / getImei", f.Evidence[1])
	}
	api := f.Evidence[0].Snippet
	for _, want := range []string{"DeviceIdReader", "getDeviceId", "tail words"} {
		if !strings.Contains(api, want) {
			t.Errorf("snippet = %q, want context %q", api, want)
		}
	}
	if strings.ContainsAny(api, "\x00\n\t") {
		t.Errorf("snippet has control characters: %q", api)
	}
	// Manifest-only findings carry no code evidence.
	if b := findingByTitle(rep, "exported"); b != nil && len(b.Evidence) != 0 {
		t.Errorf("manifest finding has code evidence: %+v", b.Evidence)
	}

	// Binary bytes around a match become a single gap, not garbage.
	binary := []byte{0xff, 0x00, 0x01, 'a', 'b', 'c', '/', 's', 'y', 's', 't', 'e', 'm', '/', 'b', 'i', 'n', '/', 's', 'u', 0x00, 0xff, 'z'}
	snip := matchSnippet(binary, 6, 15)
	if !strings.Contains(snip, "abc/system/bin/su z") {
		t.Errorf("binary snippet = %q", snip)
	}
}

func TestMakePermission(t *testing.T) {
	// Normal permissions with weight 0 must not count as sensitive.
	for _, name := range []string{
		"android.permission.INTERNET",
		"android.permission.ACCESS_NETWORK_STATE",
		"android.permission.VIBRATE",
	} {
		p := makePermission(name)
		if p.Dangerous {
			t.Errorf("%s is marked sensitive, want not sensitive (weight 0)", name)
		}
		if p.Weight != 0 {
			t.Errorf("%s weight = %d, want 0", name, p.Weight)
		}
		if p.Label == "" || p.Why == "" || p.Why == "Standard permission." {
			t.Errorf("%s lost its explanation: %+v", name, p)
		}
	}
	// Sensitive permissions keep their weight and flag.
	if p := makePermission("android.permission.READ_CONTACTS"); !p.Dangerous || p.Weight != 8 || p.Label != "Contacts" {
		t.Errorf("READ_CONTACTS = %+v", p)
	}
	// Unknown permissions stay standard.
	if p := makePermission("android.permission.SOME_CUSTOM"); p.Dangerous || p.Weight != 0 || p.Why != "Standard permission." {
		t.Errorf("unknown permission = %+v", p)
	}
}

func TestScoreBreakdown(t *testing.T) {
	rep, err := ScanFile(notesPath(t))
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if rep.Risk.Breakdown == nil {
		t.Fatal("breakdown is nil, want a list")
	}
	sum := 0
	for _, part := range rep.Risk.Breakdown {
		if part.Points <= 0 || part.Label == "" {
			t.Errorf("bad breakdown part: %+v", part)
		}
		sum += part.Points
	}
	wantScore := minInt(100, sum)
	if rep.Risk.Score != wantScore {
		t.Fatalf("score = %d, breakdown sum = %d (capped %d)", rep.Risk.Score, sum, wantScore)
	}
	if len(rep.Risk.Breakdown) < len(rep.Findings) {
		t.Errorf("breakdown has %d parts for %d findings: %+v", len(rep.Risk.Breakdown), len(rep.Findings), rep.Risk.Breakdown)
	}
	for _, f := range rep.Findings {
		want := sevWeight(f.Severity)
		found := false
		for _, part := range rep.Risk.Breakdown {
			if part.Label == f.Title && part.Points == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("finding %q (%s, %d points) missing from breakdown: %+v", f.Title, f.Severity, want, rep.Risk.Breakdown)
		}
	}
}

func TestScanReportsUnreadableSplit(t *testing.T) {
	notes := notesPath(t)
	manifest := zipEntry(t, notes, "AndroidManifest.xml")

	dir := t.TempDir()
	base := filepath.Join(dir, "app.apk")
	writeAPK(t, base, map[string][]byte{"AndroidManifest.xml": manifest})

	bad := filepath.Join(dir, "app-splits", "broken.apk")
	if err := os.MkdirAll(filepath.Dir(bad), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanFile(base)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if len(rep.SplitFiles) != 0 {
		t.Errorf("unreadable split should not be listed as scanned: %v", rep.SplitFiles)
	}
	found := false
	for _, f := range rep.Findings {
		if strings.Contains(f.Title, "split APK could not be read") {
			found = true
			if !strings.Contains(f.Detail, "broken.apk") {
				t.Errorf("split finding should name the file: %s", f.Detail)
			}
		}
	}
	if !found {
		t.Errorf("missing finding for unreadable split: %v", rep.Findings)
	}
}
