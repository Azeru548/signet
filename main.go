// Signet is a privacy scanner for Android APK files.
// Usage:
//
//	signet tui [file.apk]        interactive terminal UI
//	signet scan <file.apk> [-json] [-html <file.html>]
//	signet report <report.json|app.apk> [--out <file.html>]
//	signet fetch <package>       get a Play Store APK from a device or mirror
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"signet/internal/batch"
	"signet/internal/fetch"
	"signet/internal/report"
	"signet/internal/scan"
	"signet/internal/tui"
)

func usage() {
	fmt.Println(`Signet — see what an Android app really does before you install it.

Usage:
  signet                               open the menu (same as signet tui)
  signet tui [file.apk]                interactive terminal UI (file picker or direct scan)
  signet scan <file.apk> [-json] [--html <file.html>]   scan one APK and print the report
  signet report <report.json|app.apk> [--out <file.html>]   write a self-contained HTML report
  signet fetch <package> [options]     get an APK for a Play Store app (device pull or mirror; package name only)
  signet batch <targets.txt> [options] scan a list of package names or app names

TUI keys:
  menu: 1-5 pick · s scan · f fetch · d phone · b batch scan · enter choose · q quit
  picker: f fetch a Play Store app by name or package · d apps on a connected phone · enter scan a file · q quit
  fetch input: package name fetches it · app name searches Aptoide · enter go
  matches: up/down select · enter fetch and scan · esc back
  phones: up/down select a phone · enter use it · r rescan · esc back
  phone apps: up/down select · enter pull from the phone and scan · r rescan · esc back
  fetching: esc cancel the download
  1-6 tabs · tab next · j/k scroll · e export JSON · w export HTML · s scan another · ? help · q quit

Options for scan:
  -json, --json         print the full report as JSON
  --html <file.html>    also write a self-contained HTML report to that file

Options for report:
  --out <file.html>     where to write the HTML (default signet-<id>.html)

Options for fetch:
  -source auto|device|apkpure|aptoide  where to get the APK (default auto: device, then APKPure, then Aptoide)
  -o <file or folder>                   where to save it (default <package>.apk)
  -serial <id>                          adb device serial, for device pulls

Options for batch:
  -o <folder>          output folder (default out)
  -j <n>               targets to run at the same time (default 4)
  -timeout <duration>  timeout per target (default 5m)
  -cache <folder>      APK cache folder (default user cache dir)

Batch list file: one target per line. A line with dots is an exact package
name; any other line is an app name. Blank lines and lines starting with # are
skipped. Comments can set the list source:
  # source: where the list came from
  # fetched: date the list was fetched`)
}

func main() {
	if len(os.Args) < 2 {
		runTUI(nil)
		return
	}
	switch os.Args[1] {
	case "tui":
		runTUI(os.Args[2:])
	case "scan":
		runScan(os.Args[2:])
	case "report":
		runReport(os.Args[2:])
	case "fetch":
		runFetch(os.Args[2:])
	case "batch":
		runBatch(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}

func runTUI(args []string) {
	start := ""
	for _, a := range args {
		switch a {
		case "-h", "--help", "-help":
			usage()
			os.Exit(0)
		default:
			if !strings.HasPrefix(a, "-") && start == "" {
				start = a
			}
		}
	}
	p := tea.NewProgram(tui.NewModel(start), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "tui error:", err)
		os.Exit(1)
	}
}

func runScan(args []string) {
	// Accept flags in any order: "scan app.apk -json" and "scan -json app.apk".
	asJSON := false
	htmlOut := ""
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-json", "--json", "-json=true", "--json=true":
			asJSON = true
		case "-h", "--help", "-help":
			usage()
			os.Exit(0)
		case "-html", "--html":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s needs a file path\n", a)
				os.Exit(2)
			}
			i++
			htmlOut = args[i]
		default:
			if v, ok := strings.CutPrefix(a, "--html="); ok {
				htmlOut = v
			} else if v, ok := strings.CutPrefix(a, "-html="); ok {
				htmlOut = v
			} else {
				pos = append(pos, a)
			}
		}
	}
	if htmlOut == "" && (strings.Contains(strings.Join(args, " "), "--html=") || strings.Contains(strings.Join(args, " "), "-html=")) {
		fmt.Fprintln(os.Stderr, "error: --html needs a file path")
		os.Exit(2)
	}
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "error: give an APK file path")
		os.Exit(2)
	}
	path := pos[0]

	rep, err := scan.ScanFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan failed:", err)
		os.Exit(1)
	}
	if htmlOut != "" {
		dest := htmlReportPath(htmlOut, rep)
		if err := report.WriteFile(dest, rep); err != nil {
			fmt.Fprintln(os.Stderr, "HTML report failed:", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "Saved HTML report to", dest)
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	printReport(rep)
}

// htmlReportPath turns --out into a file path. A folder gets the default name.
func htmlReportPath(out string, rep *scan.Report) string {
	if strings.TrimSpace(out) == "" {
		return report.DefaultFilename(rep)
	}
	if st, err := os.Stat(out); err == nil && st.IsDir() {
		return filepath.Join(out, report.DefaultFilename(rep))
	}
	return out
}

// isJSONReport guesses if the input is a saved JSON report rather than an APK.
func isJSONReport(path string) bool {
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	return strings.HasPrefix(strings.TrimSpace(string(buf[:n])), "{")
}

// runReport writes an HTML report from a saved JSON report or an APK file.
func runReport(args []string) {
	out := ""
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help" || a == "-help":
			usage()
			os.Exit(0)
		case a == "--out" || a == "-out" || a == "-o":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: %s needs a file path\n", a)
				os.Exit(2)
			}
			i++
			out = args[i]
		case strings.HasPrefix(a, "--out=") || strings.HasPrefix(a, "-out=") || strings.HasPrefix(a, "-o="):
			_, out, _ = strings.Cut(a, "=")
		case strings.HasPrefix(a, "-") && a != "-":
			fmt.Fprintf(os.Stderr, "error: unknown option %s\n", a)
			os.Exit(2)
		default:
			pos = append(pos, a)
		}
	}
	if strings.TrimSpace(out) == "" && (strings.Contains(strings.Join(args, " "), "--out=") || strings.Contains(strings.Join(args, " "), "-out=") || strings.Contains(strings.Join(args, " "), "-o=")) {
		fmt.Fprintln(os.Stderr, "error: --out needs a file path")
		os.Exit(2)
	}
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "error: give one report.json or APK file path")
		os.Exit(2)
	}
	in := pos[0]
	var rep *scan.Report
	var err error
	if isJSONReport(in) {
		f, ferr := os.Open(in)
		if ferr != nil {
			fmt.Fprintln(os.Stderr, "report failed:", ferr)
			os.Exit(1)
		}
		rep, err = report.DecodeJSON(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "report failed: not a valid Signet JSON report:", err)
			os.Exit(1)
		}
	} else {
		rep, err = scan.ScanFile(in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scan failed:", err)
			os.Exit(1)
		}
	}
	dest := htmlReportPath(out, rep)
	if err := report.WriteFile(dest, rep); err != nil {
		fmt.Fprintln(os.Stderr, "report failed:", err)
		os.Exit(1)
	}
	fmt.Printf("Saved HTML report to %s\n", dest)
}

func printSigner(r *scan.Report) {
	fmt.Printf("\n  SIGNER\n")
	s := r.Signer
	if s == nil {
		fmt.Println("    no signing certificate found")
		return
	}
	fmt.Printf("    who:       %s\n", s.Subject)
	fmt.Printf("    sha256:    %s\n", s.SHA256)
	valid := s.NotBefore + " to " + s.NotAfter + "  (" + s.Scheme + " signature)"
	if s.Expired {
		valid += "  EXPIRED"
	}
	fmt.Printf("    valid:     %s\n", valid)
	for _, c := range s.OtherCopies {
		state := "same signer"
		if !c.Same {
			state = "different signer (" + c.SHA256[:16] + "…)"
		}
		fmt.Printf("    %-10s %s: %s\n", signerSourceLabel(c.Source)+" copy", c.Source, state)
	}
	if len(s.SharedWith) > 0 {
		fmt.Printf("    shared:    also signs %s\n", strings.Join(s.SharedWith, ", "))
	}
}

func signerSourceLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "device":
		return "phone (adb)"
	case "apkpure":
		return "APKPure"
	case "aptoide":
		return "Aptoide"
	case "", "file":
		return "local file"
	}
	return s
}

func printReport(r *scan.Report) {
	name := r.App.Label
	if name == "" {
		name = r.App.Package
	}
	fmt.Printf("\n  %s\n", name)
	if r.App.Package != "" && r.App.Package != name {
		fmt.Printf("  %s\n", r.App.Package)
	}
	fmt.Printf("  file: %s  (%d KB)  sha256: %s\n\n", r.FileName, r.SizeBytes/1024, r.SHA256[:16]+"…")
	fmt.Printf("  RISK: %s — %d/100\n", strings.ToUpper(r.Risk.Level), r.Risk.Score)
	fmt.Printf("  %s\n\n", r.Risk.Summary)

	fmt.Printf("  SCORE BREAKDOWN\n")
	if len(r.Risk.Breakdown) == 0 {
		fmt.Println("    no points")
	} else {
		total := 0
		for _, p := range r.Risk.Breakdown {
			total += p.Points
			fmt.Printf("    +%-3d %s\n", p.Points, p.Label)
		}
		if total > r.Risk.Score {
			fmt.Printf("    total %d, capped at %d\n", total, r.Risk.Score)
		} else {
			fmt.Printf("    total %d of 100\n", total)
		}
	}

	fmt.Printf("\n  FINDINGS (%d)\n", len(r.Findings))
	if len(r.Findings) == 0 {
		fmt.Println("    none")
	}
	for _, f := range r.Findings {
		fmt.Printf("    [%-6s] %s\n             %s\n", strings.ToUpper(f.Severity), f.Title, f.Detail)
		for _, ev := range f.Evidence {
			fmt.Printf("             ↳ %s: %s\n", ev.File, ev.Snippet)
		}
	}

	printSigner(r)

	fmt.Printf("\n  PERMISSIONS (%d)\n", len(r.Permissions))
	for _, p := range r.Permissions {
		mark := "  "
		if p.Dangerous {
			mark = "! "
		}
		fmt.Printf("    %s%-22s %s\n", mark, p.Label, p.Why)
	}

	fmt.Printf("\n  TRACKING LIBRARIES (%d)\n", len(r.Trackers))
	if len(r.Trackers) == 0 {
		fmt.Println("    none found")
	}
	for _, t := range r.Trackers {
		fmt.Printf("    - %s (%s)\n", t.Name, t.Evidence)
	}

	fmt.Printf("\n  SERVERS IT TALKS TO (%d shown)\n", len(r.Domains))
	for _, d := range r.Domains {
		fmt.Printf("    - %s\n", d)
	}
	if len(r.CleartextURLs) > 0 {
		fmt.Printf("\n  UNENCRYPTED (http://) ADDRESSES (%d)\n", len(r.CleartextURLs))
		for _, u := range r.CleartextURLs {
			fmt.Printf("    - %s\n", u)
		}
	}

	fmt.Printf("\n  APP FACTS\n")
	fmt.Printf("    version: %s (%s)   min SDK: %s   target SDK: %s\n", r.App.VersionName, r.App.VersionCode, r.App.MinSDK, r.App.TargetSDK)
	fmt.Printf("    debuggable: %v   allowBackup: %s   cleartext traffic: %s\n", r.App.Debuggable, orDash(r.App.AllowBackup), orDash(r.App.CleartextTraffic))
	fmt.Printf("    exported components: %d   accessibility services: %d   device admin: %d\n", len(r.App.Exported), len(r.App.Accessibility), len(r.App.DeviceAdmin))
	fmt.Printf("    split APKs scanned: %d   native libraries: %d\n", len(r.SplitFiles), len(r.NativeLibs))
	for _, s := range r.SplitFiles {
		fmt.Printf("      split: %s\n", s)
	}
	for _, l := range r.NativeLibs {
		fmt.Printf("      native: %s\n", l)
	}
	fmt.Printf("\n  Static analysis only — the app was not run. Scanned in %d ms.\n\n", r.Stats.ScanMillis)
}

func runBatch(args []string) {
	opt := batch.Options{OutDir: "out", Jobs: batch.DefaultJobs, Timeout: batch.DefaultTimeout, Stdout: os.Stdout}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-h" || a == "--help" || a == "-help" {
			usage()
			os.Exit(0)
		}
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		val := ""
		hasVal := false
		if k, v, ok := strings.Cut(name, "="); ok {
			name, val, hasVal = k, v, true
		}
		need := func() string {
			if hasVal {
				return val
			}
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: -%s needs a value\n", name)
				os.Exit(2)
			}
			i++
			return args[i]
		}
		switch name {
		case "o", "out", "output":
			opt.OutDir = need()
		case "j", "jobs":
			n, err := strconv.Atoi(need())
			if err != nil || n < 1 {
				fmt.Fprintln(os.Stderr, "error: -j needs a whole number of 1 or more")
				os.Exit(2)
			}
			opt.Jobs = n
		case "timeout":
			d, err := time.ParseDuration(need())
			if err != nil || d <= 0 {
				fmt.Fprintln(os.Stderr, "error: -timeout needs a duration such as 5m or 90s")
				os.Exit(2)
			}
			opt.Timeout = d
		case "cache":
			opt.CacheDir = need()
		default:
			fmt.Fprintf(os.Stderr, "error: unknown option %s\n", a)
			os.Exit(2)
		}
	}
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "error: give one targets.txt file")
		os.Exit(2)
	}
	opt.TargetsPath = pos[0]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if _, err := batch.Run(ctx, opt); err != nil {
		fmt.Fprintln(os.Stderr, "batch failed:", err)
		os.Exit(1)
	}
}

func runFetch(args []string) {
	opt := fetch.Options{Source: fetch.SourceAuto}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-h" || a == "--help" || a == "-help" {
			usage()
			os.Exit(0)
		}
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		val := ""
		hasVal := false
		if k, v, ok := strings.Cut(name, "="); ok {
			name, val, hasVal = k, v, true
		}
		need := func() string {
			if hasVal {
				return val
			}
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "error: -%s needs a value\n", name)
				os.Exit(2)
			}
			i++
			return args[i]
		}
		switch name {
		case "source":
			opt.Source = need()
		case "o", "out", "output":
			opt.Out = need()
		case "serial":
			opt.Serial = need()
		default:
			fmt.Fprintf(os.Stderr, "error: unknown option %s\n", a)
			os.Exit(2)
		}
	}
	if len(pos) == 0 {
		fmt.Fprintln(os.Stderr, "error: give a package name (for example com.whatsapp)")
		os.Exit(2)
	}
	if len(pos) > 1 {
		fmt.Fprintln(os.Stderr, "error: give one package name only")
		os.Exit(2)
	}
	opt.Package = pos[0]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	last := time.Now().Add(-time.Second)
	progressed := false
	opt.Progress = func(done, total int64) {
		if total <= 0 {
			return
		}
		if now := time.Now(); now.Sub(last) >= 250*time.Millisecond {
			last = now
			progressed = true
			fmt.Fprintf(os.Stderr, "\r  downloading %5.1f%%  (%.1f of %.1f MB)", float64(done)*100/float64(total), mb(done), mb(total))
		}
	}

	fmt.Fprintf(os.Stderr, "  Fetching %s…\n", opt.Package)
	res, err := fetch.Fetch(ctx, opt)
	if progressed {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "fetch cancelled")
		} else {
			fmt.Fprintln(os.Stderr, "fetch failed:", err)
		}
		os.Exit(1)
	}
	printFetchResult(res)
}

func printFetchResult(res *fetch.Result) {
	ver := res.Version
	if res.VersionCode != "" {
		if ver != "" {
			ver += " (" + res.VersionCode + ")"
		} else {
			ver = res.VersionCode
		}
	}
	fmt.Printf("\n  Saved %s\n", res.Path)
	fmt.Printf("  package: %s   source: %s\n", res.Package, res.Source)
	fmt.Printf("  version: %s   size: %.1f MB\n", orDash(ver), float64(res.SizeBytes)/(1<<20))
	if len(res.Splits) > 0 {
		fmt.Printf("  split APKs: %d saved in %s\n", len(res.Splits), filepath.Dir(res.Splits[0]))
	}
	fmt.Printf("\n  Next: signet tui %s\n\n", res.Path)
}

func mb(n int64) float64 {
	return float64(n) / (1 << 20)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
