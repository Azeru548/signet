// Package report writes a Signet report as one self-contained HTML file.
// It uses html/template so every value from the APK is escaped. The file has
// inline CSS only: no network, no external fonts, images or JavaScript.
package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"sort"
	"strings"

	"signet/internal/scan"
)

//go:embed report.html
var templateHTML string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"levelClass": levelClass,
}).Parse(templateHTML))

type findingView struct {
	Severity      string
	SeverityClass string
	Title         string
	Detail        string
	Evidence      []scan.Evidence
}

type copyView struct {
	Source string
	Label  string
	SHA256 string
	Same   bool
}

type reportView struct {
	Report         *scan.Report
	Name           string
	Package        string
	Version        string
	ScanDate       string
	FileSize       string
	Breakdown      []scan.ScorePart
	BreakdownTotal int
	Capped         bool
	Findings       []findingView
	Permissions    []scan.Permission
	DangerousCount int
	Copies         []copyView
	SignerMismatch bool
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func severityClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	}
	return "other"
}

func levelClass(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "moderate", "high", "critical":
		return strings.ToLower(strings.TrimSpace(s))
	}
	return "unknown"
}

func sourceLabel(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "device":
		return "Phone (adb)"
	case "apkpure":
		return "APKPure"
	case "aptoide":
		return "Aptoide"
	case "", "file":
		return "Local file"
	}
	return s
}

func displayName(rep *scan.Report) string {
	for _, s := range []string{rep.App.Label, rep.App.Package, rep.FileName} {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return "Unknown app"
}

func formatBytes(n int64) string {
	if n <= 0 {
		return "—"
	}
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n)
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		v /= 1024
		if v < 1024 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
	}
	return fmt.Sprintf("%.1f PB", v/1024)
}

func buildView(rep *scan.Report) reportView {
	v := reportView{
		Report:   rep,
		Name:     displayName(rep),
		Package:  rep.App.Package,
		ScanDate: "—",
		FileSize: formatBytes(rep.SizeBytes),
	}
	if !rep.ScannedAt.IsZero() {
		v.ScanDate = rep.ScannedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	ver := strings.TrimSpace(rep.App.VersionName)
	if c := strings.TrimSpace(rep.App.VersionCode); c != "" {
		if ver != "" {
			ver += " (" + c + ")"
		} else {
			ver = c
		}
	}
	if ver == "" {
		ver = "—"
	}
	v.Version = ver

	// Score breakdown, with the raw total and the cap made visible.
	for _, p := range rep.Risk.Breakdown {
		v.Breakdown = append(v.Breakdown, p)
		v.BreakdownTotal += p.Points
	}
	v.Capped = v.BreakdownTotal > rep.Risk.Score

	// Findings from high to low. Up to 3 evidence items per finding.
	findings := append([]scan.Finding(nil), rep.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
	})
	for _, f := range findings {
		fv := findingView{
			Severity:      strings.ToUpper(strings.TrimSpace(f.Severity)),
			SeverityClass: severityClass(f.Severity),
			Title:         f.Title,
			Detail:        f.Detail,
		}
		if fv.Severity == "" {
			fv.Severity = "UNKNOWN"
		}
		if len(f.Evidence) > 3 {
			fv.Evidence = f.Evidence[:3]
		} else {
			fv.Evidence = f.Evidence
		}
		v.Findings = append(v.Findings, fv)
	}

	// Permissions: dangerous ones first, each with its explanation.
	perms := append([]scan.Permission(nil), rep.Permissions...)
	sort.SliceStable(perms, func(i, j int) bool {
		return perms[i].Dangerous && !perms[j].Dangerous
	})
	for _, p := range perms {
		if p.Dangerous {
			v.DangerousCount++
		}
	}
	v.Permissions = perms

	if rep.Signer != nil {
		for _, c := range rep.Signer.OtherCopies {
			v.Copies = append(v.Copies, copyView{
				Source: c.Source,
				Label:  sourceLabel(c.Source),
				SHA256: c.SHA256,
				Same:   c.Same,
			})
			if !c.Same {
				v.SignerMismatch = true
			}
		}
	}
	return v
}

// DefaultFilename returns signet-<id>.html. Unsafe characters in the id are
// dropped so a crafted JSON file cannot pick a path outside the folder.
func DefaultFilename(rep *scan.Report) string {
	var b strings.Builder
	if rep != nil {
		for _, r := range strings.TrimSpace(rep.ID) {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				b.WriteRune(r)
				if b.Len() >= 64 {
					break
				}
			}
		}
	}
	id := b.String()
	if id == "" {
		id = "report"
	}
	return "signet-" + id + ".html"
}

// Render writes the HTML report for rep to w.
func Render(w io.Writer, rep *scan.Report) error {
	if rep == nil {
		return fmt.Errorf("no report to render")
	}
	return tmpl.Execute(w, buildView(rep))
}

// WriteFile writes the HTML report to path.
func WriteFile(path string, rep *scan.Report) error {
	var buf strings.Builder
	if err := Render(&buf, rep); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(buf.String()), 0o644)
}

// DecodeJSON reads a saved Signet JSON report.
func DecodeJSON(r io.Reader) (*scan.Report, error) {
	dec := json.NewDecoder(r)
	var rep scan.Report
	if err := dec.Decode(&rep); err != nil {
		return nil, err
	}
	return &rep, nil
}
