package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"signet/internal/testapk"
)

func readNotes(t *testing.T) []byte {
	t.Helper()
	return testapk.BuildNotes()
}

func override(t *testing.T, p *string, v string) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func apkServer(t *testing.T, apk []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(apk)))
		w.Write(apk)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchAPKPureMirror(t *testing.T) {
	apk := readNotes(t)
	srv := apkServer(t, apk)
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	out := filepath.Join(t.TempDir(), "notes.apk")
	var sawTotal bool
	res, err := Fetch(context.Background(), Options{
		Package: "org.fossify.notes",
		Source:  SourceAPKPure,
		Out:     out,
		Progress: func(done, total int64) {
			if done > 0 && total == int64(len(apk)) {
				sawTotal = true
			}
		},
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.Source != SourceAPKPure || res.Path != out || res.Package != "org.fossify.notes" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Version != "1.7.0" || res.VersionCode != "13" {
		t.Fatalf("version = %q (%q), want 1.7.0 (13)", res.Version, res.VersionCode)
	}
	if res.SizeBytes != int64(len(apk)) {
		t.Fatalf("size = %d, want %d", res.SizeBytes, len(apk))
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("saved file differs from served APK (err=%v)", err)
	}
	if !sawTotal {
		t.Fatal("progress callback did not get the total size")
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("part file left behind")
	}
	mark, err := os.ReadFile(out + ".source")
	if err != nil || strings.TrimSpace(string(mark)) != SourceAPKPure {
		t.Fatalf("source sidecar = %q (err=%v), want %q", mark, err, SourceAPKPure)
	}
}

func TestFetchCancelStopsDownload(t *testing.T) {
	oldLook := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = oldLook })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "1048576")
		w.Write(make([]byte, 32*1024))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	dir := t.TempDir()
	out := filepath.Join(dir, "notes.apk")
	_, err := Fetch(ctx, Options{
		Package: "org.fossify.notes",
		Out:     out,
		Progress: func(done, total int64) {
			if done > 0 {
				cancel()
			}
		},
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	<-started
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatal("output file should not exist after cancel")
	}
	if _, statErr := os.Stat(out + ".part"); !os.IsNotExist(statErr) {
		t.Fatal("part file left behind after cancel")
	}
}

func TestFetchAutoFallsBackToMirror(t *testing.T) {
	apk := readNotes(t)
	srv := apkServer(t, apk)
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	oldLook := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = oldLook })

	out := filepath.Join(t.TempDir(), "notes.apk")
	res, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Out: out})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.Source != SourceAPKPure {
		t.Fatalf("source = %q, want apkpure", res.Source)
	}
}

func TestFetchRejectsWrongPackage(t *testing.T) {
	apk := readNotes(t)
	srv := apkServer(t, apk)
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	out := filepath.Join(t.TempDir(), "other.apk")
	_, err := Fetch(context.Background(), Options{Package: "com.example.other", Source: SourceAPKPure, Out: out})
	if err == nil || !strings.Contains(err.Error(), "org.fossify.notes") {
		t.Fatalf("err = %v, want package mismatch", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatal("bad APK was kept")
	}
	if _, statErr := os.Stat(out + ".part"); !os.IsNotExist(statErr) {
		t.Fatal("part file left behind")
	}
}

func TestFetchRejectsWebPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html>Just a moment...</html>")
	}))
	defer srv.Close()
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	out := filepath.Join(t.TempDir(), "notes.apk")
	_, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAPKPure, Out: out})
	if err == nil || !strings.Contains(err.Error(), "web page") {
		t.Fatalf("err = %v, want web page error", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatal("output file should not exist")
	}
}

func TestFetchNotFound(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	_, err := Fetch(context.Background(), Options{
		Package: "com.example.missing",
		Source:  SourceAPKPure,
		Out:     filepath.Join(t.TempDir(), "x.apk"),
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want 404 error", err)
	}
}

func TestFetchUnpacksBundle(t *testing.T) {
	apk := readNotes(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	add("manifest.json", []byte(`{"package_name":"org.fossify.notes"}`))
	add("base.apk", apk)
	add("config.arm64_v8a.apk", []byte("split-arm64"))
	add("config.en.apk", []byte("split-en"))
	add("icon.png", []byte("png"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := apkServer(t, buf.Bytes())
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	dir := t.TempDir()
	out := filepath.Join(dir, "notes.apk")
	res, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAPKPure, Out: out})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	base, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(base, apk) {
		t.Fatalf("base.apk differs (err=%v)", err)
	}
	if len(res.Splits) != 2 {
		t.Fatalf("splits = %v, want 2", res.Splits)
	}
	splitDir := filepath.Join(dir, "notes-splits")
	for _, s := range res.Splits {
		if filepath.Dir(s) != splitDir {
			t.Fatalf("split path = %s, want dir %s", s, splitDir)
		}
	}
	got, err := os.ReadFile(filepath.Join(splitDir, "config.arm64_v8a.apk"))
	if err != nil || string(got) != "split-arm64" {
		t.Fatalf("split content = %q (err=%v)", got, err)
	}
	if _, err := os.Stat(out + ".part"); !os.IsNotExist(err) {
		t.Fatal("part file left behind")
	}
}

func TestFetchUnpacksZipOfAPKs(t *testing.T) {
	apk := readNotes(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) {
		t.Helper()
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	add("readme.txt", []byte("bundle"))
	add("small.apk", []byte("fake split"))
	add("big.apk", apk)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := apkServer(t, buf.Bytes())
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	dir := t.TempDir()
	out := filepath.Join(dir, "notes.apk")
	res, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAPKPure, Out: out})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	base, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(base, apk) {
		t.Fatalf("largest .apk was not taken as base (err=%v)", err)
	}
	if len(res.Splits) != 1 || filepath.Base(res.Splits[0]) != "small.apk" {
		t.Fatalf("splits = %v, want small.apk", res.Splits)
	}
	if res.Version != "1.7.0" {
		t.Fatalf("version = %q, want 1.7.0", res.Version)
	}
}

func TestFetchZipWithNoAPKFails(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(`{"name":"bundle"}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	srv := apkServer(t, buf.Bytes())
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	out := filepath.Join(t.TempDir(), "notes.apk")
	_, err = Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAPKPure, Out: out})
	if err == nil || !strings.Contains(err.Error(), "bad download: zip with no apk") {
		t.Fatalf("err = %v, want bad download: zip with no apk", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Fatal("output file should not exist")
	}
}

func TestFetchNotZipFails(t *testing.T) {
	srv := apkServer(t, []byte("this is not a zip or an apk"))
	override(t, &apkpureURL, srv.URL+"/b/APK/%s?version=latest")

	out := filepath.Join(t.TempDir(), "notes.apk")
	_, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAPKPure, Out: out})
	if err == nil || !strings.Contains(err.Error(), "bad download: not an apk or zip file") {
		t.Fatalf("err = %v, want bad download: not an apk or zip file", err)
	}
}

func TestFetchDevicePull(t *testing.T) {
	apk := readNotes(t)
	oldRun := runCommand
	t.Cleanup(func() { runCommand = oldRun })
	sawSerial := false
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "adb" {
			return nil, fmt.Errorf("unexpected binary %q", name)
		}
		if len(args) >= 2 && args[0] == "-s" {
			if args[1] != "emulator-5554" {
				return nil, fmt.Errorf("unexpected serial %q", args[1])
			}
			sawSerial = true
			args = args[2:]
		}
		joined := strings.Join(args, " ")
		switch {
		case joined == "shell pm path org.fossify.notes":
			return []byte("package:/data/app/~~a==/org.fossify.notes-b==/base.apk\r\npackage:/data/app/~~a==/org.fossify.notes-b==/split_config.arm64_v8a.apk\r\n"), nil
		case len(args) == 3 && args[0] == "pull" && strings.HasSuffix(args[1], "/base.apk"):
			return []byte("1 file pulled, 0 skipped."), os.WriteFile(args[2], apk, 0o644)
		case len(args) == 3 && args[0] == "pull" && strings.HasSuffix(args[1], "/split_config.arm64_v8a.apk"):
			return []byte("1 file pulled, 0 skipped."), os.WriteFile(args[2], []byte("split"), 0o644)
		}
		return nil, fmt.Errorf("unexpected adb call: %s", joined)
	}

	dir := t.TempDir()
	out := filepath.Join(dir, "notes.apk")
	res, err := Fetch(context.Background(), Options{
		Package: "org.fossify.notes",
		Source:  SourceDevice,
		Out:     out,
		Serial:  "emulator-5554",
		ADBPath: "adb",
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !sawSerial {
		t.Fatal("adb was not called with -s emulator-5554")
	}
	if res.Source != SourceDevice || res.SizeBytes != int64(len(apk)) || res.Version != "1.7.0" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.Splits) != 1 || filepath.Base(res.Splits[0]) != "split_config.arm64_v8a.apk" {
		t.Fatalf("splits = %v", res.Splits)
	}
	if filepath.Dir(res.Splits[0]) != filepath.Join(dir, "notes-splits") {
		t.Fatalf("split dir = %s", filepath.Dir(res.Splits[0]))
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("pulled base.apk differs (err=%v)", err)
	}
	split, err := os.ReadFile(res.Splits[0])
	if err != nil || string(split) != "split" {
		t.Fatalf("split content = %q (err=%v)", split, err)
	}
}

func TestListDevices(t *testing.T) {
	oldRun := runCommand
	t.Cleanup(func() { runCommand = oldRun })
	var gotArgs []string
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "adb" {
			return nil, fmt.Errorf("unexpected binary %q", name)
		}
		gotArgs = append([]string{}, args...)
		return []byte("* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\nemulator-5554\tdevice\nR58M123\tunauthorized\n192.168.1.5:5555\toffline\n\n"), nil
	}
	devs, err := ListDevices(context.Background(), Options{ADBPath: "adb"})
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if got := strings.Join(gotArgs, " "); got != "devices" {
		t.Errorf("adb args = %q, want %q", got, "devices")
	}
	want := []Device{
		{Serial: "emulator-5554", State: "device"},
		{Serial: "R58M123", State: "unauthorized"},
		{Serial: "192.168.1.5:5555", State: "offline"},
	}
	if len(devs) != len(want) {
		t.Fatalf("devices = %+v, want %+v", devs, want)
	}
	for i := range want {
		if devs[i] != want[i] {
			t.Errorf("devices[%d] = %+v, want %+v", i, devs[i], want[i])
		}
	}

	// No phones attached is not an error; it returns an empty list.
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("* daemon started successfully\nList of devices attached\n\n"), nil
	}
	devs, err = ListDevices(context.Background(), Options{ADBPath: "adb"})
	if err != nil || len(devs) != 0 {
		t.Fatalf("empty device list: devs=%v err=%v", devs, err)
	}

	// adb failures come back as an error.
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("error: could not install *smartsocket* listener\n"), errors.New("exit status 1")
	}
	if _, err := ListDevices(context.Background(), Options{ADBPath: "adb"}); err == nil || !strings.Contains(err.Error(), "smartsocket") {
		t.Fatalf("adb failure err = %v", err)
	}

	oldLook := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = oldLook })
	if _, err := ListDevices(context.Background(), Options{}); err == nil || !strings.Contains(err.Error(), "adb is not installed") {
		t.Fatalf("missing adb err = %v", err)
	}
}

func TestListDeviceApps(t *testing.T) {
	oldRun := runCommand
	t.Cleanup(func() { runCommand = oldRun })
	var gotArgs []string
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "adb" {
			return nil, fmt.Errorf("unexpected binary %q", name)
		}
		gotArgs = append([]string{}, args...)
		return []byte("package:com.zeta.app\r\npackage:com.alpha.app\nwarning: some noise\npackage:com.alpha.app\npackage:com.mid.app\n"), nil
	}
	apps, err := ListDeviceApps(context.Background(), Options{ADBPath: "adb", Serial: "emulator-5554"})
	if err != nil {
		t.Fatalf("ListDeviceApps: %v", err)
	}
	if got := strings.Join(gotArgs, " "); got != "-s emulator-5554 shell pm list packages -3" {
		t.Errorf("adb args = %q", got)
	}
	want := []string{"com.alpha.app", "com.mid.app", "com.zeta.app"}
	if len(apps) != len(want) {
		t.Fatalf("apps = %+v, want %v", apps, want)
	}
	for i := range want {
		if apps[i].Package != want[i] {
			t.Errorf("apps[%d] = %q, want %q", i, apps[i].Package, want[i])
		}
	}
}

func TestListDeviceAppsErrors(t *testing.T) {
	oldLook := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = oldLook })
	if _, err := ListDeviceApps(context.Background(), Options{}); err == nil || !strings.Contains(err.Error(), "adb is not installed") {
		t.Fatalf("missing adb err = %v", err)
	}

	oldRun := runCommand
	t.Cleanup(func() { runCommand = oldRun })
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("error: no devices/emulators found\n"), errors.New("exit status 1")
	}
	_, err := ListDeviceApps(context.Background(), Options{ADBPath: "adb"})
	if err == nil || !strings.Contains(err.Error(), "no devices") || !strings.Contains(err.Error(), "connect a phone") {
		t.Fatalf("no device err = %v, want hint to connect a phone", err)
	}

	// A phone with no third-party apps is not an error; it returns an empty list.
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte(""), nil
	}
	apps, err := ListDeviceApps(context.Background(), Options{ADBPath: "adb"})
	if err != nil || len(apps) != 0 {
		t.Fatalf("empty list: apps=%v err=%v", apps, err)
	}
}

func TestFetchDeviceNotInstalled(t *testing.T) {
	oldRun := runCommand
	t.Cleanup(func() { runCommand = oldRun })
	runCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("Error: package com.example.missing not found\n"), errors.New("exit status 1")
	}
	_, err := Fetch(context.Background(), Options{
		Package: "com.example.missing",
		Source:  SourceDevice,
		Out:     filepath.Join(t.TempDir(), "x.apk"),
		ADBPath: "adb",
	})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("err = %v, want not installed error", err)
	}
}

func TestParsePMPaths(t *testing.T) {
	in := "package:/data/app/x/base.apk\r\npackage:/data/app/x/split_a.apk\nnoise\npackage:/data/app/x/base.apk\n"
	got := parsePMPaths(in)
	want := []string{"/data/app/x/base.apk", "/data/app/x/split_a.apk"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFetchAptoide(t *testing.T) {
	apk := readNotes(t)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/7/apps/search":
			if r.URL.Query().Get("query") != "org.fossify.notes" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"datalist": map[string]any{"list": []map[string]any{
					{"package": "org.fossify.notes.other", "file": map[string]any{"path": srv.URL + "/wrong.apk"}},
					{"package": "org.fossify.notes", "name": "Fossify Notes", "file": map[string]any{"path": srv.URL + "/dl/notes.apk"}},
				}},
			})
		case "/dl/notes.apk":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(apk)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	override(t, &aptoideURL, srv.URL+"/api/7/apps/search?query=%s&limit=20")

	out := filepath.Join(t.TempDir(), "notes.apk")
	res, err := Fetch(context.Background(), Options{Package: "org.fossify.notes", Source: SourceAptoide, Out: out})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if res.Source != SourceAptoide {
		t.Fatalf("source = %q, want aptoide", res.Source)
	}
	if res.Title != "Fossify Notes" {
		t.Fatalf("title = %q, want Fossify Notes", res.Title)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, apk) {
		t.Fatalf("saved file differs (err=%v)", err)
	}
}

func TestIsPackageName(t *testing.T) {
	for _, s := range []string{"com.whatsapp", "org.fossify.notes", " com.example.app "} {
		if !IsPackageName(s) {
			t.Errorf("IsPackageName(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "whatsapp", "WhatsApp", "notes", "com", "not a package", "../evil"} {
		if IsPackageName(s) {
			t.Errorf("IsPackageName(%q) = true, want false", s)
		}
	}
}

func TestSearchAptoide(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query().Get("query")
		json.NewEncoder(w).Encode(map[string]any{
			"datalist": map[string]any{"list": []map[string]any{
				{"package": "com.whatsapp", "name": "WhatsApp Messenger", "version": map[string]any{"name": "2.24.1"}, "file": map[string]any{"path": "https://dl.example/wa.apk"}},
				{"package": "com.whatsapp", "name": "WhatsApp duplicate", "version": map[string]any{"name": "2.24.0"}, "file": map[string]any{"path": "https://dl.example/wa2.apk"}},
				{"package": "com.whatsapp.w4b", "name": "WhatsApp Business", "file": map[string]any{"path_alt": "https://dl.example/w4b.apk", "vername": "2.24.2"}},
				{"package": "com.nofile", "name": "No download", "file": map[string]any{}},
				{"name": "Missing package", "file": map[string]any{"path": "https://dl.example/x.apk"}},
			}},
		})
	}))
	defer srv.Close()
	override(t, &aptoideURL, srv.URL+"/api/7/apps/search?query=%s&limit=20")

	apps, err := SearchAptoide(context.Background(), "  whatsapp  ", srv.Client())
	if err != nil {
		t.Fatalf("SearchAptoide: %v", err)
	}
	if gotQuery != "whatsapp" {
		t.Errorf("query = %q, want whatsapp", gotQuery)
	}
	if len(apps) != 2 {
		t.Fatalf("apps = %+v, want 2 (duplicates and entries without a download link skipped)", apps)
	}
	if apps[0].Package != "com.whatsapp" || apps[0].Name != "WhatsApp Messenger" || apps[0].Version != "2.24.1" {
		t.Errorf("apps[0] = %+v", apps[0])
	}
	if apps[1].Package != "com.whatsapp.w4b" || apps[1].Name != "WhatsApp Business" || apps[1].Version != "2.24.2" {
		t.Errorf("apps[1] = %+v", apps[1])
	}
}

func TestSearchAptoideErrors(t *testing.T) {
	if _, err := SearchAptoide(context.Background(), "   ", nil); err == nil {
		t.Fatal("empty query should be rejected")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"datalist": map[string]any{"list": []any{}}})
	}))
	defer srv.Close()
	override(t, &aptoideURL, srv.URL+"/api/7/apps/search?query=%s&limit=20")
	_, err := SearchAptoide(context.Background(), "zzzz-no-such-app", srv.Client())
	if err == nil || !strings.Contains(err.Error(), "no apps") {
		t.Fatalf("err = %v, want no apps error", err)
	}
}

func TestPackageAndOutputRules(t *testing.T) {
	for _, pkg := range []string{"", "not a package", "com", "com..app", "1com.app", "../evil"} {
		if _, err := Fetch(context.Background(), Options{Package: pkg, Source: SourceAPKPure}); err == nil {
			t.Fatalf("package %q should be rejected", pkg)
		}
	}
	if _, err := Fetch(context.Background(), Options{Package: "com.example.app", Source: "nope"}); err == nil {
		t.Fatal("unknown source should be rejected")
	}
	if got, _ := resolveOut("", "com.example.app"); got != "com.example.app.apk" {
		t.Fatalf("default out = %q", got)
	}
	dir := t.TempDir()
	if got, _ := resolveOut(dir, "com.example.app"); got != filepath.Join(dir, "com.example.app.apk") {
		t.Fatalf("folder out = %q", got)
	}
	if got, _ := resolveOut("custom.apk", "com.example.app"); got != "custom.apk" {
		t.Fatalf("file out = %q", got)
	}
}
