// Package fetch gets the APK for a Play Store package name.
// It pulls an installed copy from a local Android device with adb,
// or downloads a copy from a public mirror (APKPure or Aptoide).
package fetch

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"signet/internal/axml"
)

// Source names accepted in Options.Source.
const (
	SourceAuto    = "auto"
	SourceDevice  = "device"
	SourceAPKPure = "apkpure"
	SourceAptoide = "aptoide"
)

const (
	maxDownload = 2 << 30 // 2 GiB
	httpTimeout = 15 * time.Minute
)

// Package variables so tests can point at a local server or fake adb.
var (
	apkpureURL = "https://d.apkpure.net/b/APK/%s?version=latest"
	aptoideURL = "https://ws75.aptoide.com/api/7/apps/search?query=%s&limit=20"
	runCommand = defaultRun
	lookPath   = exec.LookPath
	userAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	packageRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
)

// Options controls what to fetch and where to put it.
type Options struct {
	Package  string                  // Android package name, for example com.whatsapp
	Source   string                  // auto (default), device, apkpure or aptoide
	Out      string                  // output APK path or folder; empty means <package>.apk
	Serial   string                  // adb device serial (optional)
	ADBPath  string                  // adb binary; empty means find "adb" in PATH
	Client   *http.Client            // HTTP client (optional)
	Progress func(done, total int64) // called while a file downloads
}

// Result describes a fetched APK.
type Result struct {
	Path        string
	Source      string
	Package     string
	Version     string
	VersionCode string
	SizeBytes   int64
	Splits      []string // local paths of extra split APKs, if any
	Title       string   // app title shown by the mirror, when it has one
}

// Attempt is one source that Fetch tried in auto mode.
type Attempt struct {
	Source string // device, apkpure or aptoide
	Err    error
}

// BadDownloadError means the downloaded file is not a usable APK or bundle.
// Reason is a short plain description, for example "zip with no apk".
type BadDownloadError struct {
	Reason string
}

func (e *BadDownloadError) Error() string {
	return "bad download: " + e.Reason
}

// FetchError means every source failed to give an APK for Package.
type FetchError struct {
	Package  string
	Attempts []Attempt
}

func (e *FetchError) Error() string {
	msgs := make([]string, 0, len(e.Attempts))
	for _, a := range e.Attempts {
		msgs = append(msgs, a.Source+": "+a.Err.Error())
	}
	return fmt.Sprintf("could not fetch %s:\n  %s", e.Package, strings.Join(msgs, "\n  "))
}

// App is one app found by SearchAptoide.
type App struct {
	Package string
	Name    string
	Version string
}

// DeviceApp is one app installed on a connected Android device.
type DeviceApp struct {
	Package string
}

// Device is one phone or emulator seen by adb.
type Device struct {
	Serial string
	State  string // device, unauthorized, offline, ...
}

// IsADBMissing reports whether err means adb was not found on this computer.
func IsADBMissing(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "adb is not installed")
}

// adbBinary returns opt.ADBPath, or finds "adb" in PATH when it is empty.
func adbBinary(opt Options) (string, error) {
	if opt.ADBPath != "" {
		return opt.ADBPath, nil
	}
	p, err := lookPath("adb")
	if err != nil {
		return "", errors.New("adb is not installed or not in PATH — install Android platform-tools")
	}
	return p, nil
}

// ListDevices asks adb which phones and emulators are attached.
func ListDevices(ctx context.Context, opt Options) ([]Device, error) {
	adb, err := adbBinary(opt)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := runCommand(ctx, adb, "devices")
	text := strings.TrimSpace(string(out))
	var devs []Device
	inList := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		// Device lines start after the "List of devices attached" header, so
		// daemon notices and adb error lines are never read as devices.
		if strings.HasPrefix(line, "List of devices") {
			inList = true
			continue
		}
		if !inList || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			devs = append(devs, Device{Serial: fields[0], State: fields[1]})
		}
	}
	if len(devs) == 0 && err != nil {
		return nil, fmt.Errorf("adb failed: %s", adbHint(text, err))
	}
	return devs, nil
}

// ListDeviceApps returns the third-party packages installed on a connected
// Android device (system apps are hidden), sorted by package name.
func ListDeviceApps(ctx context.Context, opt Options) ([]DeviceApp, error) {
	adb, err := adbBinary(opt)
	if err != nil {
		return nil, err
	}
	args := []string{}
	if opt.Serial != "" {
		args = append(args, "-s", opt.Serial)
	}
	args = append(args, "shell", "pm", "list", "packages", "-3")
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := runCommand(ctx, adb, args...)
	text := strings.TrimSpace(string(out))
	var apps []DeviceApp
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		if line == "" || seen[line] || !packageRe.MatchString(line) {
			continue
		}
		seen[line] = true
		apps = append(apps, DeviceApp{Package: line})
	}
	if len(apps) == 0 && err != nil {
		return nil, fmt.Errorf("adb failed: %s", adbHint(text, err))
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Package < apps[j].Package })
	return apps, nil
}

// IsPackageName reports whether s looks like an Android package name (com.whatsapp).
func IsPackageName(s string) bool {
	return packageRe.MatchString(strings.TrimSpace(s))
}

// Fetch gets the APK for opt.Package from a device or a mirror.
func Fetch(ctx context.Context, opt Options) (*Result, error) {
	pkg := strings.TrimSpace(opt.Package)
	if !packageRe.MatchString(pkg) {
		return nil, fmt.Errorf("invalid package name %q — expected something like com.whatsapp", opt.Package)
	}
	opt.Package = pkg

	out, err := resolveOut(opt.Out, pkg)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return nil, fmt.Errorf("cannot create output folder: %w", err)
	}

	src := strings.ToLower(strings.TrimSpace(opt.Source))
	if src == "" {
		src = SourceAuto
	}
	switch src {
	case SourceDevice, SourceAPKPure, SourceAptoide:
		res, err := fetchOne(ctx, opt, out, src)
		if err != nil {
			return nil, err
		}
		writeSourceMark(res.Path, res.Source)
		return res, nil
	case SourceAuto:
		fe := &FetchError{Package: pkg}
		for _, name := range []string{SourceDevice, SourceAPKPure, SourceAptoide} {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			res, err := fetchOne(ctx, opt, out, name)
			if err == nil {
				writeSourceMark(res.Path, res.Source)
				return res, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			fe.Attempts = append(fe.Attempts, Attempt{Source: name, Err: err})
		}
		return nil, fe
	default:
		return nil, fmt.Errorf("unknown source %q — use auto, device, apkpure or aptoide", opt.Source)
	}
}

// writeSourceMark saves the fetch source in a small sidecar file next to the
// APK. A later "signet scan" reads it, so a fetched copy still counts as a
// phone or mirror copy when signers are compared.
func writeSourceMark(apkPath, source string) {
	if apkPath == "" || source == "" {
		return
	}
	_ = os.WriteFile(apkPath+".source", []byte(source+"\n"), 0o644)
}

func fetchOne(ctx context.Context, opt Options, out, source string) (*Result, error) {
	switch source {
	case SourceDevice:
		return fetchDevice(ctx, opt, out)
	case SourceAPKPure:
		return fetchAPKPure(ctx, opt, out)
	case SourceAptoide:
		return fetchAptoide(ctx, opt, out)
	}
	return nil, fmt.Errorf("unknown source %q", source)
}

// ── Device pull (adb) ───────────────────────────────────────────────

func fetchDevice(ctx context.Context, opt Options, out string) (*Result, error) {
	adb, err := adbBinary(opt)
	if err != nil {
		return nil, fmt.Errorf("%w, or use -source apkpure", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	baseArgs := []string{}
	if opt.Serial != "" {
		baseArgs = append(baseArgs, "-s", opt.Serial)
	}
	adbArgs := func(rest ...string) []string {
		return append(append([]string{}, baseArgs...), rest...)
	}

	pmOut, err := runCommand(ctx, adb, adbArgs("shell", "pm", "path", opt.Package)...)
	text := strings.TrimSpace(string(pmOut))
	remotes := parsePMPaths(text)
	if len(remotes) == 0 {
		if strings.Contains(strings.ToLower(text), "not found") {
			return nil, fmt.Errorf("package %s is not installed on the device — install it from Play Store first, or use -source apkpure", opt.Package)
		}
		if err != nil {
			return nil, fmt.Errorf("adb shell pm path failed: %s", adbHint(text, err))
		}
		return nil, fmt.Errorf("package %s is not installed on the device — install it from Play Store first, or use -source apkpure", opt.Package)
	}

	baseRemote := remotes[0]
	for _, r := range remotes {
		if path.Base(r) == "base.apk" {
			baseRemote = r
			break
		}
	}

	tmp := out + ".part"
	removeFile(tmp)
	if pullOut, err := runCommand(ctx, adb, adbArgs("pull", baseRemote, tmp)...); err != nil {
		removeFile(tmp)
		return nil, fmt.Errorf("adb pull failed: %s", adbHint(string(pullOut), err))
	}
	if err := replaceFile(tmp, out); err != nil {
		removeFile(tmp)
		return nil, fmt.Errorf("cannot save %s: %w", out, err)
	}

	var splits []string
	cleanup := func() {
		removeFile(out)
		removeFile(out + ".source")
		if len(splits) > 0 {
			removeAll(splitsDir(out))
		}
	}
	for _, r := range remotes {
		if r == baseRemote {
			continue
		}
		name := path.Base(r)
		if name == "" || name == "." || name == ".." {
			continue
		}
		dir := splitsDir(out)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			cleanup()
			return nil, fmt.Errorf("cannot create %s: %w", dir, err)
		}
		dst := filepath.Join(dir, name)
		removeFile(dst)
		if pullOut, err := runCommand(ctx, adb, adbArgs("pull", r, dst)...); err != nil {
			cleanup()
			return nil, fmt.Errorf("adb pull %s failed: %s", name, adbHint(string(pullOut), err))
		}
		splits = append(splits, dst)
	}

	version, versionCode, size, err := verifyAPK(out, opt.Package)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("device copy check failed: %w", err)
	}
	return &Result{
		Path:        out,
		Source:      SourceDevice,
		Package:     opt.Package,
		Version:     version,
		VersionCode: versionCode,
		SizeBytes:   size,
		Splits:      splits,
	}, nil
}

// parsePMPaths reads the output of "adb shell pm path <package>".
func parsePMPaths(out string) []string {
	var paths []string
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		if line == "" || !strings.HasPrefix(line, "/") || seen[line] {
			continue
		}
		seen[line] = true
		paths = append(paths, line)
	}
	return paths
}

func adbHint(text string, err error) string {
	msg := strings.TrimSpace(text)
	if msg == "" && err != nil {
		msg = err.Error()
	}
	if msg == "" {
		return "unknown adb error"
	}
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "no devices") || strings.Contains(low, "no emulators"):
		return msg + " (connect a phone with USB debugging on)"
	case strings.Contains(low, "more than one device"):
		return msg + " (choose one with -serial <id>)"
	case strings.Contains(low, "unauthorized"):
		return msg + " (accept the USB debugging prompt on the phone)"
	case strings.Contains(low, "offline"):
		return msg + " (the device is offline — reconnect it)"
	}
	return msg
}

// ── Mirrors ─────────────────────────────────────────────────────────

func fetchAPKPure(ctx context.Context, opt Options, out string) (*Result, error) {
	u := fmt.Sprintf(apkpureURL, url.PathEscape(opt.Package))
	return fetchFromURL(ctx, opt, out, SourceAPKPure, "APKPure", u, "")
}

// aptoideApp is one entry in an Aptoide search response.
type aptoideApp struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	Version struct {
		Name string `json:"name"`
	} `json:"version"`
	File struct {
		Path    string `json:"path"`
		PathAlt string `json:"path_alt"`
		Vername string `json:"vername"`
	} `json:"file"`
}

func (a aptoideApp) downloadURL() string {
	if a.File.Path != "" {
		return a.File.Path
	}
	return a.File.PathAlt
}

func (a aptoideApp) versionName() string {
	if a.Version.Name != "" {
		return a.Version.Name
	}
	return a.File.Vername
}

// aptoideSearch asks the Aptoide search API for apps that match query.
func aptoideSearch(ctx context.Context, client *http.Client, query string) ([]aptoideApp, error) {
	search := fmt.Sprintf(aptoideURL, url.QueryEscape(query))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, search, nil)
	if err != nil {
		return nil, fmt.Errorf("Aptoide: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Aptoide search failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Aptoide search returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("Aptoide search failed: %w", err)
	}
	var parsed struct {
		Datalist struct {
			List []aptoideApp `json:"list"`
		} `json:"datalist"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("Aptoide returned an unexpected response: %w", err)
	}
	return parsed.Datalist.List, nil
}

// SearchAptoide finds apps on Aptoide by a full or partial app name.
// It returns apps that have a download link, with no duplicate package names.
func SearchAptoide(ctx context.Context, query string, client *http.Client) ([]App, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, errors.New("type part of an app name first")
	}
	if client == nil {
		client = clientFor(Options{})
	}
	list, err := aptoideSearch(ctx, client, q)
	if err != nil {
		return nil, err
	}
	apps := make([]App, 0, len(list))
	seen := map[string]bool{}
	for _, a := range list {
		if a.Package == "" || seen[a.Package] || a.downloadURL() == "" {
			continue
		}
		seen[a.Package] = true
		name := a.Name
		if name == "" {
			name = a.Package
		}
		apps = append(apps, App{Package: a.Package, Name: name, Version: a.versionName()})
	}
	if len(apps) == 0 {
		return nil, fmt.Errorf("Aptoide found no apps for %q", q)
	}
	return apps, nil
}

func fetchAptoide(ctx context.Context, opt Options, out string) (*Result, error) {
	list, err := aptoideSearch(ctx, clientFor(opt), opt.Package)
	if err != nil {
		return nil, err
	}
	dl := ""
	title := ""
	for _, app := range list {
		if app.Package != opt.Package {
			continue
		}
		dl = app.downloadURL()
		if dl != "" {
			title = app.Name
			break
		}
	}
	if dl == "" {
		return nil, fmt.Errorf("package %s was not found on Aptoide", opt.Package)
	}
	return fetchFromURL(ctx, opt, out, SourceAptoide, "Aptoide", dl, title)
}

func fetchFromURL(ctx context.Context, opt Options, out, source, label, downloadURL, title string) (*Result, error) {
	tmp := out + ".part"
	if err := downloadFile(ctx, clientFor(opt), downloadURL, label, tmp, opt.Progress); err != nil {
		removeFile(tmp)
		return nil, err
	}
	version, versionCode, splits, err := unpackDownload(tmp, out, opt.Package)
	if err != nil {
		return nil, err
	}
	return &Result{
		Path:        out,
		Source:      source,
		Package:     opt.Package,
		Version:     version,
		VersionCode: versionCode,
		SizeBytes:   fileSize(out),
		Splits:      splits,
		Title:       title,
	}, nil
}

func downloadFile(ctx context.Context, client *http.Client, rawurl, label, tmp string, progress func(done, total int64)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.android.package-archive, application/octet-stream, */*")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s download failed: %w", label, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("package was not found on %s (HTTP 404)", label)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", label, resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.HasPrefix(ct, "text/html") {
		return fmt.Errorf("%s returned a web page instead of an APK (app not found, or the mirror blocked the request)", label)
	}

	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("cannot create %s: %w", tmp, err)
	}
	pw := &progressWriter{w: f, total: resp.ContentLength, fn: progress}
	n, copyErr := io.Copy(pw, io.LimitReader(resp.Body, maxDownload+1))
	closeErr := f.Close()
	if copyErr != nil {
		removeFile(tmp)
		return fmt.Errorf("%s download stopped: %w", label, copyErr)
	}
	if closeErr != nil {
		removeFile(tmp)
		return fmt.Errorf("cannot save %s: %w", tmp, closeErr)
	}
	if n > maxDownload {
		removeFile(tmp)
		return errors.New("download is larger than 2 GiB; refusing to save it")
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		removeFile(tmp)
		return fmt.Errorf("%s sent an incomplete file (%d of %d bytes)", label, n, resp.ContentLength)
	}
	return nil
}

type progressWriter struct {
	w     io.Writer
	done  int64
	total int64
	fn    func(done, total int64)
}

func (p *progressWriter) Write(b []byte) (int, error) {
	n, err := p.w.Write(b)
	p.done += int64(n)
	if p.fn != nil {
		p.fn(p.done, p.total)
	}
	return n, err
}

// unpackDownload turns a downloaded file (APK, XAPK or APKS) into an APK at out.
// Split APKs found inside a bundle go to <name>-splits/.
func unpackDownload(tmp, out, wantPkg string) (version, versionCode string, splits []string, err error) {
	cleanup := func() {
		removeFile(tmp)
		removeFile(out)
		if len(splits) > 0 {
			removeAll(splitsDir(out))
		}
	}

	zr, err := zip.OpenReader(tmp)
	if err != nil {
		removeFile(tmp)
		return "", "", nil, &BadDownloadError{Reason: "not an apk or zip file"}
	}

	var base *zip.File
	plain := false
	var splitEntries []*zip.File
	for _, f := range zr.File {
		name := strings.TrimPrefix(f.Name, "./")
		switch {
		case name == "AndroidManifest.xml":
			plain = true
		case name == "base.apk":
			base = f
		case strings.HasSuffix(strings.ToLower(name), ".apk") && !f.FileInfo().IsDir():
			splitEntries = append(splitEntries, f)
		}
	}
	// A zip of APKs with no base.apk name: take the largest .apk as the base
	// and keep the rest as splits.
	if !plain && base == nil && len(splitEntries) > 0 {
		largest := 0
		for i, f := range splitEntries {
			if f.UncompressedSize64 > splitEntries[largest].UncompressedSize64 {
				largest = i
			}
		}
		base = splitEntries[largest]
		splitEntries = append(splitEntries[:largest], splitEntries[largest+1:]...)
	}

	switch {
	case plain:
		zr.Close()
		if err = replaceFile(tmp, out); err != nil {
			removeFile(tmp)
			return "", "", nil, fmt.Errorf("cannot save %s: %w", out, err)
		}
	case base != nil:
		if err = extractEntry(base, out); err != nil {
			zr.Close()
			cleanup()
			return "", "", nil, fmt.Errorf("cannot unpack base.apk: %w", err)
		}
		if len(splitEntries) > 0 {
			dir := splitsDir(out)
			if err = os.MkdirAll(dir, 0o755); err != nil {
				zr.Close()
				cleanup()
				return "", "", nil, fmt.Errorf("cannot create %s: %w", dir, err)
			}
			seen := map[string]bool{}
			for _, f := range splitEntries {
				name := path.Base(strings.TrimPrefix(f.Name, "./"))
				if name == "" || name == "." || name == ".." || !strings.HasSuffix(strings.ToLower(name), ".apk") || seen[name] {
					continue
				}
				seen[name] = true
				dst := filepath.Join(dir, name)
				if err = extractEntry(f, dst); err != nil {
					zr.Close()
					cleanup()
					return "", "", nil, fmt.Errorf("cannot unpack %s: %w", name, err)
				}
				splits = append(splits, dst)
			}
			if len(splits) == 0 {
				removeAll(dir)
			}
		}
		zr.Close()
		removeFile(tmp)
	default:
		zr.Close()
		removeFile(tmp)
		return "", "", nil, &BadDownloadError{Reason: "zip with no apk"}
	}

	version, versionCode, _, err = verifyAPK(out, wantPkg)
	if err != nil {
		cleanup()
		return "", "", nil, err
	}
	return version, versionCode, splits, nil
}

func extractEntry(f *zip.File, dst string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	tmp := dst + ".unpack"
	w, err := os.Create(tmp)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(w, io.LimitReader(rc, maxDownload+1))
	closeErr := w.Close()
	if copyErr != nil {
		removeFile(tmp)
		return copyErr
	}
	if closeErr != nil {
		removeFile(tmp)
		return closeErr
	}
	if n > maxDownload {
		removeFile(tmp)
		return errors.New("APK inside the bundle is larger than 2 GiB")
	}
	if err := replaceFile(tmp, dst); err != nil {
		removeFile(tmp)
		return err
	}
	return nil
}

// verifyAPK checks that path is an APK for wantPkg and returns its manifest facts.
func verifyAPK(path, wantPkg string) (version, versionCode string, size int64, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", "", 0, err
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", "", 0, errors.New("downloaded file is not a valid APK")
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != "AndroidManifest.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", "", 0, fmt.Errorf("cannot read the manifest: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if err != nil {
			return "", "", 0, fmt.Errorf("cannot read the manifest: %w", err)
		}
		root, err := axml.Parse(data)
		if err != nil {
			return "", "", 0, fmt.Errorf("cannot parse the manifest: %w", err)
		}
		got := root.Attr("package")
		if wantPkg != "" && got != wantPkg {
			return "", "", 0, fmt.Errorf("APK is for package %q, not %q — the source served the wrong file", got, wantPkg)
		}
		return root.Attr("versionName"), root.Attr("versionCode"), st.Size(), nil
	}
	return "", "", 0, errors.New("downloaded file has no AndroidManifest.xml — not an APK")
}

// ── Small helpers ───────────────────────────────────────────────────

func resolveOut(out, pkg string) (string, error) {
	if out == "" {
		return pkg + ".apk", nil
	}
	if strings.HasSuffix(out, "/") || strings.HasSuffix(out, `\`) {
		return filepath.Join(out, pkg+".apk"), nil
	}
	if st, err := os.Stat(out); err == nil && st.IsDir() {
		return filepath.Join(out, pkg+".apk"), nil
	}
	return out, nil
}

func splitsDir(out string) string {
	ext := filepath.Ext(out)
	if strings.EqualFold(ext, ".apk") {
		return strings.TrimSuffix(out, ext) + "-splits"
	}
	return out + "-splits"
}

func clientFor(opt Options) *http.Client {
	if opt.Client != nil {
		return opt.Client
	}
	return &http.Client{Timeout: httpTimeout}
}

func defaultRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Windows does not replace an existing file with Rename.
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(src, dst)
}

func fileSize(path string) int64 {
	if st, err := os.Stat(path); err == nil {
		return st.Size()
	}
	return 0
}

func removeFile(path string) {
	_ = os.Remove(path)
}

func removeAll(path string) {
	_ = os.RemoveAll(path)
}
