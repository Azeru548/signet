// Package scan reads an APK file and builds a plain-language privacy report.
// It is static analysis only: the app is never installed or run.
package scan

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"signet/internal/arsc"
	"signet/internal/axml"
)

// AppInfo holds facts from AndroidManifest.xml.
type AppInfo struct {
	Package          string   `json:"package"`
	Label            string   `json:"label"`
	VersionName      string   `json:"version_name"`
	VersionCode      string   `json:"version_code"`
	MinSDK           string   `json:"min_sdk"`
	TargetSDK        string   `json:"target_sdk"`
	Debuggable       bool     `json:"debuggable"`
	AllowBackup      string   `json:"allow_backup"`
	CleartextTraffic string   `json:"cleartext_traffic"`
	Exported         []string `json:"exported_components"`
	Accessibility    []string `json:"accessibility_services"`
	DeviceAdmin      []string `json:"device_admin_receivers"`
}

// Permission is one permission the app asks for.
type Permission struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	Why       string `json:"why"`
	Dangerous bool   `json:"dangerous"`
	Weight    int    `json:"weight"`
}

// Tracker is a known analytics or advertising library found in the app.
type Tracker struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
}

// Evidence is one place in the app files where a code sign matched.
// File is the DEX file or native library name. Match is the pattern that was
// found. Snippet is a short piece of printable text around the match.
type Evidence struct {
	File    string `json:"file"`
	Match   string `json:"match"`
	Snippet string `json:"snippet"`
}

// Finding is one plain-language result.
type Finding struct {
	Severity string     `json:"severity"` // high, medium, low
	Title    string     `json:"title"`
	Detail   string     `json:"detail"`
	Evidence []Evidence `json:"evidence,omitempty"`
}

// ScorePart is one part of the risk score, such as one finding or the
// sensitive permissions.
type ScorePart struct {
	Label  string `json:"label"`
	Points int    `json:"points"`
}

// Risk is the overall score.
type Risk struct {
	Score     int         `json:"score"`
	Level     string      `json:"level"` // Low, Moderate, High, Critical
	Summary   string      `json:"summary"`
	Breakdown []ScorePart `json:"breakdown"`
}

// Stats holds scan counters.
type Stats struct {
	DEXFiles    int `json:"dex_files"`
	Entries     int `json:"entries"`
	URLs        int `json:"urls"`
	DEXBytes    int `json:"dex_bytes"`
	SplitAPKs   int `json:"split_apks"`
	NativeFiles int `json:"native_files"`
	NativeBytes int `json:"native_bytes"`
	ScanMillis  int `json:"scan_ms"`
}

// Report is the full result for one APK. JSON tags match the API output.
type Report struct {
	ID            string       `json:"id"`
	FileName      string       `json:"file_name"`
	SHA256        string       `json:"sha256"`
	SizeBytes     int64        `json:"size_bytes"`
	ScannedAt     time.Time    `json:"scanned_at"`
	App           AppInfo      `json:"app"`
	Risk          Risk         `json:"risk"`
	Permissions   []Permission `json:"permissions"`
	Signer        *Signer      `json:"signer,omitempty"`
	Trackers      []Tracker    `json:"trackers"`
	Domains       []string     `json:"domains"`
	CleartextURLs []string     `json:"cleartext_urls"`
	Findings      []Finding    `json:"findings"`
	NativeLibs    []string     `json:"native_libraries"`
	SplitFiles    []string     `json:"split_files"`
	Stats         Stats        `json:"stats"`
}

var urlRe = regexp.MustCompile(`https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+`)

type findingSet struct {
	seen map[string]bool
	list []Finding
}

func (f *findingSet) add(sev, key, title, detail string, ev ...Evidence) {
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if f.seen[key] {
		return
	}
	f.seen[key] = true
	var evidence []Evidence
	if len(ev) > 0 {
		evidence = append([]Evidence(nil), ev...)
	}
	f.list = append(f.list, Finding{Severity: sev, Title: title, Detail: detail, Evidence: evidence})
}

// ScanFile scans the APK at path and returns a report.
// When a sibling "<name>-splits" folder holds split APKs (as saved by fetch),
// those splits are read too. Their manifest entries, DEX code and native
// libraries are added to the report.
// ScanFile scans an APK file. If fetch left a "<file>.source" sidecar next to
// it, that source (device, apkpure, aptoide) is used. Otherwise the copy is
// recorded as a local file.
func ScanFile(path string) (*Report, error) {
	source := "file"
	if b, err := os.ReadFile(path + ".source"); err == nil {
		if s := strings.ToLower(strings.TrimSpace(string(b))); s != "" {
			source = s
		}
	}
	return ScanFileFrom(path, source)
}

// ScanFileFrom scans an APK file and records where the copy came from, for
// example "device", "apkpure" or "aptoide". The source is used to compare
// copies of the same app and to remember which signer that copy had.
func ScanFileFrom(path, source string) (*Report, error) {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		source = "file"
	}
	start := time.Now()

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	size, err := io.Copy(h, f)
	f.Close()
	if err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(h.Sum(nil))

	base, err := readArchive(path)
	if err != nil {
		return nil, err
	}

	archives := []*archiveData{base}
	var splitErrs []string
	for _, sp := range splitPaths(path) {
		a, err := readArchive(sp)
		if err != nil {
			splitErrs = append(splitErrs, baseName(sp)+": "+err.Error())
			continue
		}
		archives = append(archives, a)
	}

	rep := &Report{
		ID:        sum[:12],
		FileName:  baseName(path),
		SHA256:    sum,
		SizeBytes: size,
		ScannedAt: time.Now().UTC(),
	}

	findings := &findingSet{}
	for _, se := range splitErrs {
		findings.add("low", "split_unreadable", "A split APK could not be read",
			"A split file next to this APK could not be read ("+se+"). The report does not include that split.")
	}
	domainCount := map[string]int{}

	// ── Manifest facts ──────────────────────────────────────────────
	app := &rep.App
	baseRoot := base.manifest
	app.Package = baseRoot.Attr("package")
	app.VersionName = baseRoot.Attr("versionName")
	app.VersionCode = baseRoot.Attr("versionCode")
	if sdk := baseRoot.Child("uses-sdk"); sdk != nil {
		app.MinSDK = sdk.Attr("minSdkVersion")
		app.TargetSDK = sdk.Attr("targetSdkVersion")
	}
	if app.MinSDK == "" {
		app.MinSDK = baseRoot.Attr("minSdkVersion")
	}
	if app.TargetSDK == "" {
		app.TargetSDK = baseRoot.Attr("targetSdkVersion")
	}
	if appNode := baseRoot.Child("application"); appNode != nil {
		app.Label = appNode.Attr("label")
		app.Debuggable = strings.EqualFold(appNode.Attr("debuggable"), "true")
		app.AllowBackup = appNode.Attr("allowBackup")
		app.CleartextTraffic = appNode.Attr("usesCleartextTraffic")
	}

	permSet := map[string]bool{}
	var perms []Permission
	addPerm := func(name string) {
		if name == "" || permSet[name] {
			return
		}
		permSet[name] = true
		perms = append(perms, makePermission(name))
	}
	for _, a := range archives {
		for _, child := range a.manifest.Children {
			switch child.Name {
			case "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m":
				addPerm(child.Attr("name"))
			}
		}
	}

	for _, a := range archives {
		appNode := a.manifest.Child("application")
		if appNode == nil {
			continue
		}
		if a != base && app.Label == "" {
			app.Label = appNode.Attr("label")
		}
		for _, comp := range appNode.Children {
			switch comp.Name {
			case "activity", "activity-alias", "service", "receiver", "provider":
			default:
				continue
			}
			name := comp.Attr("name")
			perm := comp.Attr("permission")
			if strings.EqualFold(comp.Attr("exported"), "true") && name != "" {
				app.Exported = append(app.Exported, name)
			}
			isAccessibility := perm == "android.permission.BIND_ACCESSIBILITY_SERVICE"
			isDeviceAdmin := perm == "android.permission.BIND_DEVICE_ADMIN"
			for _, filter := range comp.ChildrenNamed("intent-filter") {
				for _, a := range filter.Children {
					switch a.Name {
					case "action":
						switch a.Attr("name") {
						case "android.accessibilityservice.AccessibilityService":
							isAccessibility = true
						case "android.app.action.DEVICE_ADMIN_ENABLED":
							isDeviceAdmin = true
						}
					case "data":
						if host := normalizeHost(a.Attr("host")); host != "" && !isNoiseDomain(host) {
							domainCount[host]++
						}
					}
				}
			}
			if isAccessibility && name != "" {
				app.Accessibility = append(app.Accessibility, name)
			}
			if isDeviceAdmin && name != "" {
				app.DeviceAdmin = append(app.DeviceAdmin, name)
			}
		}
	}

	// The manifest often stores the app name as a resource id (for example
	// @0x7f0e0000). Resolve it to the real text with resources.arsc.
	app.Label = resolveLabel(app.Label, archives)

	// ── Manifest findings ───────────────────────────────────────────
	if len(app.Accessibility) > 0 {
		findings.add("high", "accessibility", "Accessibility service declared",
			"This app offers a system accessibility service ("+strings.Join(app.Accessibility, ", ")+"). Such a service can read everything on screen and tap for the user. Very few apps need this.")
	}
	if len(app.DeviceAdmin) > 0 {
		findings.add("high", "device_admin", "Device admin rights requested",
			"This app registers a device admin receiver ("+strings.Join(app.DeviceAdmin, ", ")+"). It can lock or erase the phone.")
	}
	if app.Debuggable {
		findings.add("high", "debuggable", "App is debuggable",
			"The app was built in debug mode. Someone with the phone can attach a debugger and read its data.")
	}
	if strings.EqualFold(app.CleartextTraffic, "true") {
		findings.add("medium", "cleartext", "Allows unencrypted traffic",
			"The manifest allows plain http:// connections, so data can be read or changed on the network.")
	}
	if strings.EqualFold(app.AllowBackup, "true") {
		findings.add("low", "backup", "Allows backups",
			"Android can copy the app's private data into a backup. The app does not turn this off.")
	}
	if n := len(app.Exported); n > 0 {
		shown := app.Exported
		if len(shown) > 6 {
			shown = shown[:6]
		}
		findings.add("low", "exported", fmt.Sprintf("%d exported %s", n, plural(n, "component", "components")),
			"Other apps can talk to these parts directly: "+strings.Join(shown, ", ")+".")
	}

	has := func(p string) bool { return permSet["android.permission."+p] }
	if has("READ_CONTACTS") && (has("READ_SMS") || has("SEND_SMS") || has("RECEIVE_SMS")) {
		findings.add("high", "contacts_sms", "Contacts plus SMS access",
			"This app can read your contact list and your text messages. This is the usual pattern in loan apps that shame contacts and in SMS-stealing malware.")
	}
	if has("READ_CONTACTS") && has("READ_CALL_LOG") {
		findings.add("high", "contacts_calllog", "Contacts plus call log access",
			"It can read who you know and who you called. Very few normal apps need both.")
	}
	if has("SYSTEM_ALERT_WINDOW") {
		findings.add("medium", "overlay_perm", "Can draw over other apps",
			"The app can put windows on top of other apps. Scam apps use this for fake login screens.")
	}
	if has("REQUEST_INSTALL_PACKAGES") {
		findings.add("high", "install_apps", "Can install other apps",
			"The app can ask to install other APK files. This is how scam apps drop extra malware.")
	}
	if has("READ_SMS") || has("RECEIVE_SMS") || has("SEND_SMS") {
		findings.add("medium", "sms_perm", "Asks for SMS access",
			"It asks to read or send text messages.")
	}

	// ── Signing certificate ─────────────────────────────────────────
	// The certificate shows who signed the APK. The history compares copies
	// of the same app and finds other apps with the same signer.
	var signer *Signer
	if s := readSigner(path); s != nil {
		signer = s
		if app.Package != "" {
			copies, shared := checkSignerHistory(app.Package, source, s.SHA256)
			signer.OtherCopies = copies
			signer.SharedWith = shared
			for _, c := range copies {
				if c.Same {
					continue
				}
				phoneVsMirror := (source == "device" && isMirrorSource(c.Source)) ||
					(isMirrorSource(source) && c.Source == "device")
				title := "Another copy of this app has a different signer"
				if phoneVsMirror {
					title = "Mirror copy has a different signer than the phone copy"
				}
				detail := fmt.Sprintf("This %s copy is signed with %s. The %s copy is signed with %s. A different signer means it is not the same build.",
					signerSourceLabel(source), shortFP(s.SHA256), signerSourceLabel(c.Source), shortFP(c.SHA256))
				findings.add("high", "signer_mismatch", title, detail)
			}
			if len(shared) > 0 {
				shown := shared
				if len(shown) > 6 {
					shown = shown[:6]
				}
				more := ""
				if len(shared) > len(shown) {
					more = fmt.Sprintf(" and %d more", len(shared)-len(shown))
				}
				findings.add("low", "shared_signer", fmt.Sprintf("Signer also signs %d other scanned %s", len(shared), plural(len(shared), "app", "apps")),
					"The same signing certificate is used by: "+strings.Join(shown, ", ")+more+". One developer or group may have made them.")
			}
			recordSignerCopy(app.Package, source, s.SHA256)
		}
	}
	if signer != nil && signer.Expired {
		findings.add("low", "cert_expired", "Signing certificate has expired",
			"The signing certificate expired on "+signer.NotAfter+". Android may refuse updates signed with it.")
	}
	rep.Signer = signer

	// ── Code scanning (DEX, native libraries, split APKs) ───────────
	trackers := map[string]Tracker{}
	ruleHits := map[string]*ruleHit{}
	cleartext := map[string]bool{}
	urlCount := 0
	dexBytes := 0
	dexCount := 0
	nativeBytes := 0
	var nativeLibs []string
	var splitFiles []string

	scanBlob := func(file string, b []byte) {
		for _, sig := range trackerSigs {
			if _, seen := trackers[sig.Name]; seen {
				continue
			}
			slash := []byte(sig.Prefix)
			dot := []byte(strings.ReplaceAll(sig.Prefix, "/", "."))
			if bytes.Contains(b, slash) || bytes.Contains(b, dot) {
				trackers[sig.Name] = Tracker{Name: sig.Name, Evidence: sig.Prefix}
			}
		}
		for _, rule := range apiRules {
			h := ruleHits[rule.Key]
			if h == nil {
				h = &ruleHit{}
				ruleHits[rule.Key] = h
			}
			if len(h.evidence) >= maxEvidence {
				continue
			}
			for _, pat := range rule.Patterns {
				idx := bytes.Index(b, []byte(pat))
				if idx < 0 {
					continue
				}
				h.evidence = append(h.evidence, Evidence{
					File:    file,
					Match:   pat,
					Snippet: matchSnippet(b, idx, len(pat)),
				})
				break
			}
		}
		for _, m := range urlRe.FindAll(b, -1) {
			u := strings.TrimRight(string(m), ".,;:)]}'\"")
			if len(u) < 12 || len(u) > 400 {
				continue
			}
			parsed, err := url.Parse(u)
			if err != nil {
				continue
			}
			host := normalizeHost(parsed.Hostname())
			if host == "" || isNoiseDomain(host) {
				continue
			}
			urlCount++
			domainCount[host]++
			if strings.HasPrefix(strings.ToLower(u), "http://") && len(cleartext) < 60 {
				cleartext[u] = true
			}
		}
	}

	for i, a := range archives {
		if i > 0 {
			splitFiles = append(splitFiles, a.name)
		}
		for _, dex := range a.dex {
			dexCount++
			dexBytes += len(dex.data)
			scanBlob(dex.name, dex.data)
		}
		for _, lib := range a.native {
			nativeBytes += len(lib.data)
			nativeLibs = append(nativeLibs, lib.name)
			scanBlob(lib.name, lib.data)
		}
	}
	sort.Strings(nativeLibs)
	sort.Strings(splitFiles)

	for _, rule := range apiRules {
		if h := ruleHits[rule.Key]; h != nil && len(h.evidence) > 0 {
			findings.add(rule.Severity, rule.Key, rule.Name, rule.Why, h.evidence...)
		}
	}

	trackerList := make([]Tracker, 0, len(trackers))
	for _, t := range trackers {
		trackerList = append(trackerList, t)
	}
	sort.Slice(trackerList, func(i, j int) bool { return trackerList[i].Name < trackerList[j].Name })
	if n := len(trackerList); n > 0 {
		names := make([]string, 0, n)
		for _, t := range trackerList {
			names = append(names, t.Name)
		}
		sev := "low"
		if n >= 5 {
			sev = "medium"
		}
		title := fmt.Sprintf("%d tracking %s detected", n, plural(n, "library", "libraries"))
		findings.add(sev, "trackers", title, "Known analytics or advertising code is built into the app: "+strings.Join(names, ", ")+". These libraries collect device and usage data.")
	}

	cleartextList := make([]string, 0, len(cleartext))
	for u := range cleartext {
		cleartextList = append(cleartextList, u)
	}
	sort.Strings(cleartextList)
	if len(cleartextList) > 0 {
		findings.add("medium", "cleartext", "Uses plain http:// addresses",
			fmt.Sprintf("The app contains %d unencrypted server %s. Data sent there can be read or changed on the network.", len(cleartextList), plural(len(cleartextList), "address", "addresses")))
	}

	// ── Permissions sort and summary ────────────────────────────────
	sort.Slice(perms, func(i, j int) bool {
		if perms[i].Dangerous != perms[j].Dangerous {
			return perms[i].Dangerous
		}
		if perms[i].Weight != perms[j].Weight {
			return perms[i].Weight > perms[j].Weight
		}
		return perms[i].Name < perms[j].Name
	})
	dangerousCount := 0
	for _, p := range perms {
		if p.Dangerous {
			dangerousCount++
		}
	}
	if dangerousCount >= 5 {
		findings.add("medium", "many_perms", fmt.Sprintf("%d sensitive permissions requested", dangerousCount),
			"The app asks for many permissions that touch private data such as contacts, messages, location, camera or files.")
	}

	domains := make([]string, 0, len(domainCount))
	for d := range domainCount {
		domains = append(domains, d)
	}
	sort.Slice(domains, func(i, j int) bool {
		if domainCount[domains[i]] != domainCount[domains[j]] {
			return domainCount[domains[i]] > domainCount[domains[j]]
		}
		return domains[i] < domains[j]
	})
	if len(domains) > 60 {
		domains = domains[:60]
	}

	sort.SliceStable(findings.list, func(i, j int) bool {
		return sevRank(findings.list[i].Severity) < sevRank(findings.list[j].Severity)
	})

	// Every finding adds points for its severity. Sensitive permissions add
	// 2 points each, up to 12. The final score is capped at 100.
	breakdown := make([]ScorePart, 0, len(findings.list)+1)
	score := 0
	for _, f := range findings.list {
		pts := sevWeight(f.Severity)
		score += pts
		breakdown = append(breakdown, ScorePart{Label: f.Title, Points: pts})
	}
	if pts := minInt(12, dangerousCount*2); pts > 0 {
		score += pts
		breakdown = append(breakdown, ScorePart{
			Label:  fmt.Sprintf("%d sensitive %s", dangerousCount, plural(dangerousCount, "permission", "permissions")),
			Points: pts,
		})
	}
	if score > 100 {
		score = 100
	}
	level, summary := riskLevel(score)

	rep.App = *app
	rep.Risk = Risk{Score: score, Level: level, Summary: summary, Breakdown: breakdown}
	rep.Permissions = perms
	rep.Trackers = trackerList
	rep.Domains = domains
	rep.CleartextURLs = cleartextList
	rep.Findings = findings.list
	rep.NativeLibs = nativeLibs
	rep.SplitFiles = splitFiles
	rep.Stats = Stats{
		DEXFiles:    dexCount,
		Entries:     base.entries + splitEntries(archives),
		URLs:        urlCount,
		DEXBytes:    dexBytes,
		SplitAPKs:   len(splitFiles),
		NativeFiles: len(nativeLibs),
		NativeBytes: nativeBytes,
		ScanMillis:  int(time.Since(start).Milliseconds()),
	}
	if rep.Permissions == nil {
		rep.Permissions = []Permission{}
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	if rep.Domains == nil {
		rep.Domains = []string{}
	}
	if rep.CleartextURLs == nil {
		rep.CleartextURLs = []string{}
	}
	if rep.Trackers == nil {
		rep.Trackers = []Tracker{}
	}
	if rep.NativeLibs == nil {
		rep.NativeLibs = []string{}
	}
	if rep.SplitFiles == nil {
		rep.SplitFiles = []string{}
	}
	return rep, nil
}

// archiveData holds the parts of one APK (base or split) that the scan reads.
type archiveData struct {
	name     string
	manifest *axml.Node
	dex      []dexFile
	native   []nativeLib
	arsc     []byte
	entries  int
}

type dexFile struct {
	name string
	data []byte
}

type nativeLib struct {
	name string
	data []byte
}

// ruleHit collects the places where one code rule matched.
type ruleHit struct {
	evidence []Evidence
}

// maxEvidence is the most matches shown for one finding.
const maxEvidence = 3

// matchSnippet returns a short piece of printable text around b[at:at+n],
// with a gap marker for binary bytes. DEX files hold binary data around strings.
func matchSnippet(b []byte, at, n int) string {
	const radius = 32
	start := at - radius
	if start < 0 {
		start = 0
	}
	end := at + n + radius
	if end > len(b) {
		end = len(b)
	}
	var sb strings.Builder
	gap := false
	for _, c := range b[start:end] {
		if c >= 0x20 && c < 0x7f {
			if gap && sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			gap = false
			sb.WriteByte(c)
			continue
		}
		gap = true
	}
	s := strings.TrimSpace(sb.String())
	if start > 0 {
		s = "…" + s
	}
	if end < len(b) {
		s += "…"
	}
	return clipRunes(s, 110)
}

func clipRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func readArchive(path string) (*archiveData, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("this is not a valid APK (zip) file")
	}
	defer zr.Close()

	a := &archiveData{name: baseName(path), entries: len(zr.File)}
	// Read entries in name order so evidence and counts do not depend on zip order.
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	var manifest []byte
	for _, zf := range files {
		name := zf.Name
		switch {
		case name == "AndroidManifest.xml":
			b, err := readZipFile(zf, 8<<20)
			if err != nil {
				return nil, fmt.Errorf("cannot read AndroidManifest.xml: %w", err)
			}
			manifest = b
		case strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex"):
			b, err := readZipFile(zf, 80<<20)
			if err == nil {
				a.dex = append(a.dex, dexFile{name: name, data: b})
			}
		case name == "resources.arsc":
			b, err := readZipFile(zf, 64<<20)
			if err == nil {
				a.arsc = b
			}
		case strings.HasSuffix(strings.ToLower(name), ".so") && !zf.FileInfo().IsDir():
			b, err := readZipFile(zf, 80<<20)
			if err == nil {
				a.native = append(a.native, nativeLib{name: name, data: b})
			}
		}
	}
	if len(manifest) == 0 {
		return nil, fmt.Errorf("no AndroidManifest.xml found — this is not an APK")
	}
	root, err := axml.Parse(manifest)
	if err != nil {
		return nil, fmt.Errorf("cannot parse manifest: %w", err)
	}
	a.manifest = root
	return a, nil
}

// splitPaths returns the split APK files in the sibling "<name>-splits" folder
// that fetch saves next to the base APK. It returns nil when there is no such folder.
func splitPaths(path string) []string {
	dir := splitsDir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".apk") {
			continue
		}
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out
}

func splitsDir(path string) string {
	ext := filepath.Ext(path)
	if strings.EqualFold(ext, ".apk") {
		return strings.TrimSuffix(path, ext) + "-splits"
	}
	return path + "-splits"
}

func splitEntries(archives []*archiveData) int {
	n := 0
	for i, a := range archives {
		if i > 0 {
			n += a.entries
		}
	}
	return n
}

// resolveLabel turns a manifest label into real text. A label can be plain text,
// or a resource id like "@0x7f0e0000" that lives in resources.arsc.
func resolveLabel(label string, archives []*archiveData) string {
	label = strings.TrimSpace(label)
	if label == "" || strings.HasPrefix(label, "res/") {
		return ""
	}
	if !strings.HasPrefix(label, "@") {
		return label
	}
	id, ok := parseResourceID(label)
	if !ok {
		return ""
	}
	for _, a := range archives {
		if len(a.arsc) == 0 {
			continue
		}
		if s, ok := arsc.Lookup(a.arsc, id); ok && s != "" {
			return s
		}
	}
	return ""
}

func parseResourceID(s string) (uint32, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "@")
	if s == "" || strings.ContainsAny(s, "/:") {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func readZipFile(zf *zip.File, limit int64) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func baseName(path string) string {
	i := strings.LastIndexAny(path, `/\`)
	if i >= 0 {
		return path[i+1:]
	}
	return path
}

// makePermission builds the report entry for one permission name.
// A known permission counts as sensitive only when its weight is above 0.
// Normal permissions with weight 0 (internet, network state, vibration) keep
// their plain explanation but are not counted as sensitive.
func makePermission(name string) Permission {
	info, known := dangerousPerms[name]
	if known {
		return Permission{
			Name:      name,
			Label:     info.Label,
			Why:       info.Why,
			Dangerous: info.Weight > 0,
			Weight:    info.Weight,
		}
	}
	return Permission{Name: name, Label: shortPermName(name), Why: "Standard permission."}
}

func shortPermName(name string) string {
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	return strings.ReplaceAll(name, "_", " ")
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "www.")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	if !strings.Contains(h, ".") {
		return ""
	}
	if len(h) > 120 {
		return ""
	}
	for _, r := range h {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	return h
}

func isNoiseDomain(h string) bool {
	if noiseDomains[h] {
		return true
	}
	for n := range noiseDomains {
		if strings.HasSuffix(h, "."+n) {
			return true
		}
	}
	return false
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func sevRank(s string) int {
	switch s {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

func sevWeight(s string) int {
	switch s {
	case "high":
		return 18
	case "medium":
		return 8
	default:
		return 3
	}
}

func riskLevel(score int) (string, string) {
	switch {
	case score >= 70:
		return "Critical", "This app shows several patterns common in scam, spyware or loan apps. Do not install it unless you fully trust the source."
	case score >= 45:
		return "High", "This app shows high-risk signs. Avoid installing it unless you fully trust the source, and read the findings below."
	case score >= 20:
		return "Moderate", "This app has some risky permissions or code. Read the findings before you install it."
	default:
		return "Low", "No strong signs of misuse. The app asks for mostly normal permissions and carries little risky code."
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
