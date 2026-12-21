// Package batch scans a list of Android apps and writes one folder per app
// plus a combined index.html and summary.json.
//
// Each input line is an exact package name (it has dots) or an app name.
// App names are looked up on Aptoide and only accepted when the match is
// clear; otherwise the line is kept as "needs-review". APKs are kept in a
// cache keyed by package and SHA-256, so a second run does not download them
// again. No failure stops the run.
package batch

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"signet/internal/fetch"
	"signet/internal/report"
	"signet/internal/scan"
)

// Row status values.
const (
	StatusOK          = "ok"
	StatusNeedsReview = "needs-review"
	StatusFailed      = "failed"
)

// Defaults for Run.
const (
	DefaultJobs    = 4
	DefaultTimeout = 5 * time.Minute
)

//go:embed index.html
var indexHTML string

var indexTmpl = template.Must(template.New("index").Parse(indexHTML))

// Options controls one batch run.
type Options struct {
	TargetsPath string        // file with one target per line
	OutDir      string        // output folder (default "out")
	Jobs        int           // parallel targets (default 4)
	Timeout     time.Duration // per-target timeout (default 5 minutes)
	CacheDir    string        // APK cache folder (default user cache dir)
	Stdout      io.Writer     // one-line status and final summary
	Now         func() time.Time

	// Fetch, Search and Scan can be replaced in tests. Nil uses the real ones.
	Fetch  func(ctx context.Context, opt fetch.Options) (*fetch.Result, error)
	Search func(ctx context.Context, query string) ([]fetch.App, error)
	Scan   func(path string) (*scan.Report, error)
}

// ListMeta is the optional header in the list file, written as comments:
//
//	# source: where the list came from
//	# fetched: date the list was fetched
type ListMeta struct {
	Source  string `json:"source,omitempty"`
	Fetched string `json:"fetched,omitempty"`
}

// Target is one non-blank, non-comment list line.
type Target struct {
	Line      string
	IsPackage bool   // true when the line has dots and is used as an exact package
	Name      string // target name: a "# Label" comment above a package, or the line itself
}

// Row is the result for one list line. It is saved in summary.json.
type Row struct {
	Input                string   `json:"input"`
	Package              string   `json:"package,omitempty"`
	TargetName           string   `json:"targetName,omitempty"`
	MirrorTitle          string   `json:"mirrorTitle,omitempty"`
	NameMismatch         bool     `json:"nameMismatch"`
	Name                 string   `json:"name,omitempty"`
	Version              string   `json:"version,omitempty"`
	Status               string   `json:"status"`
	Error                string   `json:"error,omitempty"`
	Score                int      `json:"score"`
	Level                string   `json:"level,omitempty"`
	Trackers             int      `json:"trackers"`
	DangerousPermissions int      `json:"dangerous_permissions"`
	TopFindings          []string `json:"top_findings,omitempty"`
	Source               string   `json:"source,omitempty"`
	SHA256               string   `json:"sha256,omitempty"`
	ResolvedVia          string   `json:"resolved_via,omitempty"`
	Cached               bool     `json:"cached,omitempty"`
	ReportJSON           string   `json:"report_json,omitempty"`
	ReportHTML           string   `json:"report_html,omitempty"`
	DurationMS           int64    `json:"duration_ms,omitempty"`
}

// Counts is the number of rows in each status.
type Counts struct {
	OK          int `json:"ok"`
	NeedsReview int `json:"needs_review"`
	Failed      int `json:"failed"`
}

// Summary is saved as summary.json and rendered into index.html.
type Summary struct {
	RunDate       string         `json:"run_date"`
	ListFile      string         `json:"list_file"`
	ListSource    string         `json:"list_source,omitempty"`
	ListFetched   string         `json:"list_fetched,omitempty"`
	SampleSize    int            `json:"sample_size"`
	Counts        Counts         `json:"counts"`
	MirrorSources map[string]int `json:"mirror_sources"`
	Rows          []Row          `json:"rows"`
}

// DefaultCacheDir returns the default APK cache folder.
func DefaultCacheDir() string {
	if d, err := os.UserCacheDir(); err == nil && d != "" {
		return filepath.Join(d, "signet", "batch")
	}
	return filepath.Join(os.TempDir(), "signet-batch-cache")
}

// ReadList reads the target list and its optional header metadata. Blank lines
// and lines starting with # are skipped. A line with a dot is an exact package
// name; any other line is an app name.
func ReadList(path string) ([]Target, ListMeta, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, ListMeta{}, err
	}
	var targets []Target
	var meta ListMeta
	pendingName := ""
	text := strings.TrimPrefix(string(b), "\ufeff")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			k, v, ok := strings.Cut(rest, ":")
			if !ok {
				// A plain "# Label" comment names the target below it.
				pendingName = stripNote(rest)
				continue
			}
			k = strings.ToLower(strings.TrimSpace(k))
			v = strings.TrimSpace(v)
			switch k {
			case "source":
				if meta.Source == "" {
					meta.Source = v
				}
			case "fetched", "date":
				if meta.Fetched == "" {
					meta.Fetched = v
				}
			}
			continue
		}
		t := Target{Line: line, IsPackage: strings.Contains(line, ".")}
		if t.IsPackage {
			t.Name = pendingName
		} else {
			t.Name = line
		}
		pendingName = ""
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return nil, meta, fmt.Errorf("no targets in %s", path)
	}
	return targets, meta, nil
}

// Run processes every target and writes out/<package>/report.json,
// out/<package>/report.html, out/summary.json and out/index.html.
func Run(ctx context.Context, opt Options) (*Summary, error) {
	if strings.TrimSpace(opt.TargetsPath) == "" {
		return nil, errors.New("no target list file")
	}
	if strings.TrimSpace(opt.OutDir) == "" {
		opt.OutDir = "out"
	}
	if opt.Jobs <= 0 {
		opt.Jobs = DefaultJobs
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Fetch == nil {
		opt.Fetch = fetch.Fetch
	}
	if opt.Search == nil {
		opt.Search = func(ctx context.Context, q string) ([]fetch.App, error) {
			return fetch.SearchAptoide(ctx, q, nil)
		}
	}
	if opt.Scan == nil {
		opt.Scan = scan.ScanFile
	}
	if opt.Stdout == nil {
		opt.Stdout = io.Discard
	}
	if strings.TrimSpace(opt.CacheDir) == "" {
		opt.CacheDir = DefaultCacheDir()
	}

	targets, meta, err := ReadList(opt.TargetsPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
		return nil, fmt.Errorf("cannot create output folder: %w", err)
	}
	if err := os.MkdirAll(opt.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("cannot create cache folder: %w", err)
	}

	runDate := opt.Now().UTC()
	rows := make([]Row, len(targets))

	var outMu sync.Mutex
	status := func(format string, args ...any) {
		outMu.Lock()
		defer outMu.Unlock()
		fmt.Fprintf(opt.Stdout, format+"\n", args...)
	}

	jobsCh := make(chan int)
	var wg sync.WaitGroup
	workers := opt.Jobs
	if workers > len(targets) {
		workers = len(targets)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobsCh {
				row := runTarget(ctx, opt, targets[i])
				rows[i] = row
				status("%s", statusLine(row))
			}
		}()
	}
	for i := range targets {
		jobsCh <- i
	}
	close(jobsCh)
	wg.Wait()

	counts := Counts{}
	sources := map[string]int{}
	for _, r := range rows {
		switch r.Status {
		case StatusOK:
			counts.OK++
			src := r.Source
			if src == "" {
				src = "unknown"
			}
			sources[src]++
		case StatusNeedsReview:
			counts.NeedsReview++
		default:
			counts.Failed++
		}
	}

	sum := &Summary{
		RunDate:       runDate.Format("2006-01-02 15:04 UTC"),
		ListFile:      filepath.Base(opt.TargetsPath),
		ListSource:    meta.Source,
		ListFetched:   meta.Fetched,
		SampleSize:    len(targets),
		Counts:        counts,
		MirrorSources: sources,
		Rows:          rows,
	}

	jb, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opt.OutDir, "summary.json"), append(jb, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("cannot write summary.json: %w", err)
	}
	if err := writeIndex(filepath.Join(opt.OutDir, "index.html"), sum); err != nil {
		return nil, fmt.Errorf("cannot write index.html: %w", err)
	}

	status("Done: %d targets — %d ok, %d needs review, %d failed.", len(targets), counts.OK, counts.NeedsReview, counts.Failed)
	status("Wrote %s and %s", filepath.Join(opt.OutDir, "index.html"), filepath.Join(opt.OutDir, "summary.json"))
	return sum, nil
}

func statusLine(r Row) string {
	switch r.Status {
	case StatusOK:
		name := r.Name
		if name == "" {
			name = r.Package
		}
		cached := ""
		if r.Cached {
			cached = "  (cached)"
		}
		return fmt.Sprintf("[ok]      %s (%s)  score %d  trackers %d  dangerous perms %d  source %s%s",
			name, r.Package, r.Score, r.Trackers, r.DangerousPermissions, orDash(r.Source), cached)
	case StatusNeedsReview:
		return fmt.Sprintf("[review]  %s  %s", r.Input, r.Error)
	default:
		return fmt.Sprintf("[failed]  %s  %s", r.Input, r.Error)
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// runTarget resolves, fetches (or reuses the cache), scans and writes one app.
func runTarget(parent context.Context, opt Options, t Target) Row {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, opt.Timeout)
	defer cancel()

	row := Row{Input: t.Line, TargetName: t.Name}
	finish := func() Row {
		row.DurationMS = time.Since(start).Milliseconds()
		return row
	}
	fail := func(msg string) Row {
		row.Status = StatusFailed
		row.Error = msg
		return finish()
	}

	var pkg string
	if t.IsPackage {
		pkg = strings.TrimSpace(t.Line)
		if !fetch.IsPackageName(pkg) {
			return fail("invalid package name")
		}
		row.Package = pkg
	} else {
		res, ok := readResolution(opt.CacheDir, t.Line)
		if !ok {
			apps, err := opt.Search(ctx, t.Line)
			if err != nil {
				if ctx.Err() != nil {
					return fail("timed out after " + opt.Timeout.String())
				}
				return fail("app search failed: " + err.Error())
			}
			app, ok := ConfidentMatch(t.Line, apps)
			if !ok {
				row.Status = StatusNeedsReview
				row.Error = reviewReason(t.Line, apps)
				return finish()
			}
			res = resolution{Package: app.Package, Name: app.Name}
			_ = writeResolution(opt.CacheDir, t.Line, res)
		}
		pkg = res.Package
		row.Package = pkg
		row.Name = res.Name
		row.ResolvedVia = "aptoide"
	}

	apkPath, sha, source, title, cached := lookupCache(opt.CacheDir, pkg)
	if !cached {
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				break
			}
			path, sum, src, ttl, err := fetchToCache(ctx, opt, pkg)
			if err == nil {
				apkPath, sha, source, title, cached = path, sum, src, ttl, false
				lastErr = nil
				break
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		if apkPath == "" {
			if ctx.Err() != nil {
				return fail("timed out after " + opt.Timeout.String())
			}
			if lastErr == nil {
				lastErr = errors.New("download failed")
			}
			return fail("fetch failed after 1 retry: " + lastErr.Error())
		}
	}
	row.SHA256 = sha
	row.Source = source
	row.Cached = cached
	row.MirrorTitle = title

	rep, err := opt.Scan(apkPath)
	if err != nil {
		if ctx.Err() != nil {
			return fail("timed out after " + opt.Timeout.String())
		}
		return fail("scan failed: " + err.Error())
	}

	name := strings.TrimSpace(rep.App.Label)
	if name == "" {
		name = strings.TrimSpace(row.Name)
	}
	if name == "" {
		name = pkg
	}
	row.Name = name
	row.NameMismatch = titleMismatch(row.TargetName, row.MirrorTitle, row.Name)
	row.Version = versionString(rep.App.VersionName, rep.App.VersionCode)
	row.Score = rep.Risk.Score
	row.Level = rep.Risk.Level
	row.Trackers = len(rep.Trackers)
	for _, p := range rep.Permissions {
		if p.Dangerous {
			row.DangerousPermissions++
		}
	}
	row.TopFindings = topFindings(rep.Findings, 3)

	dir := filepath.Join(opt.OutDir, pkg)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fail("cannot create app folder: " + err.Error())
	}
	jb, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fail("cannot encode report.json: " + err.Error())
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), append(jb, '\n'), 0o644); err != nil {
		return fail("cannot write report.json: " + err.Error())
	}
	if err := report.WriteFile(filepath.Join(dir, "report.html"), rep); err != nil {
		return fail("cannot write report.html: " + err.Error())
	}
	row.Status = StatusOK
	row.ReportJSON = pkg + "/report.json"
	row.ReportHTML = pkg + "/report.html"
	return finish()
}

func versionString(name, code string) string {
	name = strings.TrimSpace(name)
	code = strings.TrimSpace(code)
	switch {
	case name != "" && code != "":
		return name + " (" + code + ")"
	case name != "":
		return name
	default:
		return code
	}
}

func sevRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return 0
	case "medium":
		return 1
	default:
		return 2
	}
}

// topFindings returns the first n finding titles, high severity first, each as
// "SEVERITY: title".
func topFindings(findings []scan.Finding, n int) []string {
	list := append([]scan.Finding(nil), findings...)
	sort.SliceStable(list, func(i, j int) bool {
		return sevRank(list[i].Severity) < sevRank(list[j].Severity)
	})
	if len(list) > n {
		list = list[:n]
	}
	out := make([]string, 0, len(list))
	for _, f := range list {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "" {
			sev = "UNKNOWN"
		}
		out = append(out, sev+": "+f.Title)
	}
	return out
}

// ── Name resolution ─────────────────────────────────────────────────

// resolution is a confident app-name -> package lookup, cached per line.
type resolution struct {
	Input   string `json:"input"`
	Package string `json:"package"`
	Name    string `json:"name"`
}

func resolutionPath(cacheDir, line string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(line))))
	return filepath.Join(cacheDir, "resolve", hex.EncodeToString(h[:])+".json")
}

func readResolution(cacheDir, line string) (resolution, bool) {
	var res resolution
	b, err := os.ReadFile(resolutionPath(cacheDir, line))
	if err != nil {
		return res, false
	}
	if err := json.Unmarshal(b, &res); err != nil || !fetch.IsPackageName(res.Package) {
		return resolution{}, false
	}
	return res, true
}

func writeResolution(cacheDir, line string, res resolution) error {
	p := resolutionPath(cacheDir, line)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	res.Input = line
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

// nameTokens splits s into lowercase letter and digit words.
// "OKash: Safe & reliable" -> ["okash", "safe", "reliable"].
func nameTokens(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur = append(cur, r)
			continue
		}
		flush()
	}
	flush()
	return out
}

// stripNote removes a trailing note in brackets, for example
// "EaseMoni (10M+ installs)" -> "EaseMoni".
func stripNote(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, ")") {
		if i := strings.LastIndex(s, " ("); i > 0 {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// normName joins the lowercase words of s with no spaces.
// "Branch - Digital Bank & Loans" -> "branchdigitalbankloans".
func normName(s string) string {
	return strings.Join(nameTokens(s), "")
}

// titleMismatch reports whether the mirror title or the app's own name does
// not contain the target name. It is false when the target name is unknown.
func titleMismatch(target, mirrorTitle, appLabel string) bool {
	want := normName(target)
	if want == "" {
		return false
	}
	got := normName(mirrorTitle)
	if got == "" {
		// The mirror gave no title (a direct APK link), so there is nothing to compare.
		return false
	}
	if !strings.Contains(got, want) {
		return true
	}
	if label := normName(appLabel); label != "" && !strings.Contains(label, want) {
		return true
	}
	return false
}

func tokensEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func tokensPrefix(name, query []string) bool {
	if len(query) == 0 || len(name) < len(query) {
		return false
	}
	for i := range query {
		if name[i] != query[i] {
			return false
		}
	}
	return true
}

// ConfidentMatch picks one search result only when it is a clear match for
// query. A full name match wins; a name that starts with the query is accepted
// only when it is the single such result. Everything else is not confident.
func ConfidentMatch(query string, apps []fetch.App) (fetch.App, bool) {
	q := nameTokens(query)
	if len(q) == 0 {
		return fetch.App{}, false
	}
	type cand struct {
		app    fetch.App
		strong bool
	}
	seen := map[string]bool{}
	var strong, weak []cand
	for _, a := range apps {
		if !fetch.IsPackageName(a.Package) || seen[a.Package] {
			continue
		}
		seen[a.Package] = true
		nt := nameTokens(a.Name)
		switch {
		case tokensEqual(nt, q):
			strong = append(strong, cand{app: a, strong: true})
		case tokensPrefix(nt, q):
			weak = append(weak, cand{app: a})
		}
	}
	if len(strong) == 1 {
		return strong[0].app, true
	}
	if len(strong) == 0 && len(weak) == 1 {
		return weak[0].app, true
	}
	return fetch.App{}, false
}

func reviewReason(line string, apps []fetch.App) string {
	if len(apps) == 0 {
		return "no app found for this name"
	}
	var parts []string
	for _, a := range apps {
		if len(parts) >= 3 {
			break
		}
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = a.Package
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", name, a.Package))
	}
	if len(parts) == 0 {
		return "no app found for this name"
	}
	return "no confident match; candidates: " + strings.Join(parts, ", ")
}

// ── APK cache, keyed by package and SHA-256 ─────────────────────────

func cachePkgDir(cacheDir, pkg string) string {
	return filepath.Join(cacheDir, "apks", pkg)
}

func lookupCache(cacheDir, pkg string) (apkPath, sum, source, title string, ok bool) {
	dir := cachePkgDir(cacheDir, pkg)
	b, err := os.ReadFile(filepath.Join(dir, "current"))
	if err != nil {
		return "", "", "", "", false
	}
	sum = strings.TrimSpace(string(b))
	if !isSHA256(sum) {
		return "", "", "", "", false
	}
	apkPath = filepath.Join(dir, sum, "app.apk")
	if _, err := os.Stat(apkPath); err != nil {
		return "", "", "", "", false
	}
	got, err := fileSHA256(apkPath)
	if err != nil || got != sum {
		return "", "", "", "", false
	}
	return apkPath, sum, readSidecar(apkPath), readTextSidecar(apkPath + ".title"), true
}

// fetchToCache downloads pkg into a staging folder, hashes the APK, then keeps
// it at <cache>/apks/<package>/<sha256>/app.apk and marks it as current.
func fetchToCache(ctx context.Context, opt Options, pkg string) (apkPath, sum, source, title string, err error) {
	dir := cachePkgDir(opt.CacheDir, pkg)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", "", "", err
	}
	staging, err := os.MkdirTemp(dir, "incoming-")
	if err != nil {
		return "", "", "", "", err
	}
	defer os.RemoveAll(staging)

	apk := filepath.Join(staging, "app.apk")
	res, err := opt.Fetch(ctx, fetch.Options{Package: pkg, Source: fetch.SourceAuto, Out: apk})
	if err != nil {
		return "", "", "", "", err
	}
	if res == nil {
		return "", "", "", "", errors.New("fetch returned no result")
	}
	path := res.Path
	if path == "" {
		path = apk
	}
	sum, err = fileSHA256(path)
	if err != nil {
		return "", "", "", "", err
	}
	finalDir := filepath.Join(dir, sum)
	finalAPK := filepath.Join(finalDir, "app.apk")
	if _, statErr := os.Stat(finalAPK); statErr != nil {
		_ = os.RemoveAll(finalDir)
		if err := os.Rename(staging, finalDir); err != nil {
			return "", "", "", "", fmt.Errorf("cannot move download into cache: %w", err)
		}
	}
	source = strings.ToLower(strings.TrimSpace(res.Source))
	if source == "" {
		source = readSidecar(finalAPK)
	}
	title = strings.TrimSpace(res.Title)
	if title != "" {
		_ = os.WriteFile(finalAPK+".title", []byte(title+"\n"), 0o644)
	} else {
		title = readTextSidecar(finalAPK + ".title")
	}
	if err := os.WriteFile(filepath.Join(dir, "current"), []byte(sum+"\n"), 0o644); err != nil {
		return "", "", "", "", err
	}
	return finalAPK, sum, source, title, nil
}

func readSidecar(apkPath string) string {
	return strings.ToLower(readTextSidecar(apkPath + ".source"))
}

func readTextSidecar(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// ── index.html ──────────────────────────────────────────────────────

type sourceView struct {
	Label string
	Count int
}

type indexRow struct {
	Input          string
	Name           string
	TargetName     string
	MirrorTitle    string
	NameMismatch   bool
	Package        string
	Version        string
	Score          string
	ScoreBand      string
	ScoreBandClass string
	Trackers       string
	Dangerous      string
	TopFindings    []string
	StatusClass    string
	StatusLabel    string
	Error          string
	Href           string
}

type indexView struct {
	RunDate     string
	SampleSize  int
	OKCount     int
	ReviewCount int
	FailedCount int
	ListFile    string
	ListSource  string
	ListFetched string
	Sources     []sourceView
	Rows        []indexRow
}

func sourceLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case fetch.SourceDevice:
		return "Connected phone (adb)"
	case fetch.SourceAPKPure:
		return "APKPure"
	case fetch.SourceAptoide:
		return "Aptoide"
	case "", "file":
		return "Local file"
	}
	return s
}

// scoreBand returns the score band label and its pill class.
func scoreBand(score int) (string, string) {
	switch {
	case score >= 90:
		return "90-100", "critical"
	case score >= 70:
		return "70-89", "high"
	case score >= 50:
		return "50-69", "moderate"
	default:
		return "under 50", "low"
	}
}

func buildIndexView(sum *Summary) indexView {
	v := indexView{
		RunDate:     sum.RunDate,
		SampleSize:  sum.SampleSize,
		OKCount:     sum.Counts.OK,
		ReviewCount: sum.Counts.NeedsReview,
		FailedCount: sum.Counts.Failed,
		ListFile:    sum.ListFile,
		ListSource:  sum.ListSource,
		ListFetched: sum.ListFetched,
	}
	if v.ListSource == "" {
		v.ListSource = "not stated in the list file"
	}
	if v.ListFetched == "" {
		v.ListFetched = "not stated in the list file"
	}

	order := []string{fetch.SourceDevice, fetch.SourceAPKPure, fetch.SourceAptoide}
	seen := map[string]bool{}
	for _, src := range order {
		if n := sum.MirrorSources[src]; n > 0 {
			v.Sources = append(v.Sources, sourceView{Label: sourceLabel(src), Count: n})
			seen[src] = true
		}
	}
	var extra []string
	for src := range sum.MirrorSources {
		if !seen[src] {
			extra = append(extra, src)
		}
	}
	sort.Strings(extra)
	for _, src := range extra {
		v.Sources = append(v.Sources, sourceView{Label: sourceLabel(src), Count: sum.MirrorSources[src]})
	}

	var okRows, reviewRows, failedRows []Row
	for _, r := range sum.Rows {
		switch r.Status {
		case StatusOK:
			okRows = append(okRows, r)
		case StatusNeedsReview:
			reviewRows = append(reviewRows, r)
		default:
			failedRows = append(failedRows, r)
		}
	}
	// Risk score from high to low; equal scores by app name.
	sort.SliceStable(okRows, func(i, j int) bool {
		if okRows[i].Score != okRows[j].Score {
			return okRows[i].Score > okRows[j].Score
		}
		return strings.ToLower(okRows[i].Name) < strings.ToLower(okRows[j].Name)
	})

	add := func(r Row) {
		ir := indexRow{
			Input:        r.Input,
			Name:         r.Name,
			TargetName:   r.TargetName,
			MirrorTitle:  r.MirrorTitle,
			NameMismatch: r.NameMismatch,
			Package:      r.Package,
			Version:      r.Version,
			TopFindings:  r.TopFindings,
			Error:        r.Error,
		}
		if ir.Name == "" {
			ir.Name = r.Input
		}
		switch r.Status {
		case StatusOK:
			ir.StatusClass = "ok"
			ir.StatusLabel = "scanned"
			ir.Score = fmt.Sprintf("%d", r.Score)
			ir.ScoreBand, ir.ScoreBandClass = scoreBand(r.Score)
			ir.Trackers = fmt.Sprintf("%d", r.Trackers)
			ir.Dangerous = fmt.Sprintf("%d", r.DangerousPermissions)
			if r.ReportHTML != "" {
				ir.Href = r.ReportHTML
			}
			if ir.Version == "" {
				ir.Version = "—"
			}
		case StatusNeedsReview:
			ir.StatusClass = "review"
			ir.StatusLabel = "needs review"
			ir.Score, ir.Trackers, ir.Dangerous, ir.Version = "—", "—", "—", "—"
		default:
			ir.StatusClass = "failed"
			ir.StatusLabel = "failed"
			ir.Score, ir.Trackers, ir.Dangerous, ir.Version = "—", "—", "—", "—"
		}
		v.Rows = append(v.Rows, ir)
	}
	for _, r := range okRows {
		add(r)
	}
	for _, r := range reviewRows {
		add(r)
	}
	for _, r := range failedRows {
		add(r)
	}
	return v
}

func writeIndex(path string, sum *Summary) error {
	var buf strings.Builder
	if err := indexTmpl.Execute(&buf, buildIndexView(sum)); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(buf.String()), 0o644)
}
