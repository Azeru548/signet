package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"signet/internal/scan"
)

func sampleReport(label string) *scan.Report {
	return &scan.Report{
		ID:        "5a56e0e39cc4",
		FileName:  "notes.apk",
		SHA256:    "5a56e0e39cc488e1aabbccddeeff00112233445566778899aabbccddeeff0011",
		SizeBytes: 9528948,
		ScannedAt: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		App: scan.AppInfo{
			Package:     "org.example.notes",
			Label:       label,
			VersionName: "1.7.0",
			VersionCode: "13",
			MinSDK:      "26",
			TargetSDK:   "36",
			AllowBackup: "true",
			Exported:    []string{"org.example.notes.MainActivity"},
		},
		Risk: scan.Risk{
			Score:   42,
			Level:   "Moderate",
			Summary: "This app has some risky permissions or code.",
			Breakdown: []scan.ScorePart{
				{Label: "Accessibility service code", Points: 18},
				{Label: "Sensitive permissions (2)", Points: 14},
				{Label: "Allows backups", Points: 10},
			},
		},
		Permissions: []scan.Permission{
			{Name: "android.permission.INTERNET", Label: "Internet", Why: "Uses the internet."},
			{Name: "android.permission.READ_CONTACTS", Label: "Contacts", Why: "Reads your contact list.", Dangerous: true, Weight: 8},
			{Name: "android.permission.CAMERA", Label: "Camera", Why: "Takes photos and videos.", Dangerous: true, Weight: 4},
		},
		Signer: &scan.Signer{
			Subject:   "CN=Acme Notes, O=Acme Ltd",
			SHA256:    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
			NotBefore: "2020-01-01",
			NotAfter:  "2050-01-01",
			Scheme:    "v2",
			OtherCopies: []scan.SignerCopy{
				{Source: "device", SHA256: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", Same: true},
				{Source: "apkpure", SHA256: "ccddccddeeff00112233445566778899aabbccddeeff00112233445566778899", Same: false},
			},
		},
		Trackers:      []scan.Tracker{{Name: "AppsFlyer", Evidence: "com/appsflyer"}},
		Domains:       []string{"api.example.net", "tracker.example.org"},
		CleartextURLs: []string{"http://api.example.net/collect"},
		Findings: []scan.Finding{
			{Severity: "low", Title: "Allows backups", Detail: "Android can copy the app's private data."},
			{Severity: "high", Title: "Accessibility service code", Detail: "Can read the screen and tap for the user.", Evidence: []scan.Evidence{
				{File: "classes.dex", Match: "Landroid/accessibilityservice/AccessibilityService;", Snippet: "… service Landroid/accessibilityservice/AccessibilityService; bind …"},
				{File: "lib/arm64-v8a/libnotes.so", Match: "accessibilityservice", Snippet: "… accessibilityservice …"},
				{File: "classes2.dex", Match: "AccessibilityService", Snippet: "… AccessibilityService …"},
				{File: "hidden-4th.txt", Match: "never shown", Snippet: "… never shown …"},
			}},
			{Severity: "medium", Title: "Unencrypted traffic", Detail: "Some addresses use http://."},
		},
		NativeLibs: []string{"lib/arm64-v8a/libnotes.so"},
		SplitFiles: []string{"config.en.apk"},
		Stats:      scan.Stats{DEXFiles: 2, Entries: 120, URLs: 4, SplitAPKs: 1, NativeFiles: 1, NativeBytes: 4096, ScanMillis: 900},
	}
}

func render(t *testing.T, rep *scan.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, rep); err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	return buf.String()
}

func TestRenderContainsReportContent(t *testing.T) {
	out := render(t, sampleReport("Notes"))

	want := []string{
		// App, scan and report facts.
		"Notes", "org.example.notes", "1.7.0 (13)", "2026-12-17 12:00 UTC", "5a56e0e39cc4", "notes.apk",
		// Risk score and breakdown with points.
		"42/100", "Moderate", "This app has some risky permissions or code.",
		"Accessibility service code", "+18", "Sensitive permissions (2)", "+14", "+10",
		// Findings: each severity and the evidence file names.
		"HIGH", "MEDIUM", "LOW", "Unencrypted traffic", "Allows backups",
		"classes.dex", "lib/arm64-v8a/libnotes.so", "classes2.dex",
		"Landroid/accessibilityservice/AccessibilityService;", "Can read the screen and tap for the user.",
	}
	for _, s := range want {
		if !strings.Contains(out, s) {
			t.Errorf("HTML report missing %q", s)
		}
	}

	// Findings are ordered high, medium, low.
	hi := strings.Index(out, "Accessibility service code</h3>")
	med := strings.Index(out, "Unencrypted traffic</h3>")
	lo := strings.Index(out, "Allows backups</h3>")
	if hi < 0 || med < 0 || lo < 0 || !(hi < med && med < lo) {
		t.Errorf("findings are not ordered high to low: high=%d medium=%d low=%d", hi, med, lo)
	}

	// At most 3 evidence items per finding.
	if got := strings.Count(out, `class="ev-file"`); got != 3 {
		t.Errorf("evidence files shown = %d, want 3", got)
	}
	if strings.Contains(out, "hidden-4th.txt") {
		t.Errorf("4th evidence item should not be shown")
	}

	// Dangerous permissions come first, with their explanation.
	contacts := strings.Index(out, "Reads your contact list.")
	internet := strings.Index(out, "Uses the internet.")
	if contacts < 0 || internet < 0 || contacts > internet {
		t.Errorf("dangerous permission not first: contacts=%d internet=%d", contacts, internet)
	}

	// Signer, certificate and copy comparison.
	for _, s := range []string{
		"CN=Acme Notes, O=Acme Ltd",
		"aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
		"2020-01-01", "2050-01-01", "v2",
		"Phone (adb)", "APKPure", "same signer", "different signer",
		"The copies do not all have the same signer",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("signer section missing %q", s)
		}
	}

	// Trackers, network and manifest facts.
	for _, s := range []string{
		"AppsFlyer", "com/appsflyer", "api.example.net", "tracker.example.org",
		"http://api.example.net/collect", "Unencrypted http:// addresses",
		"org.example.notes.MainActivity", "config.en.apk",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("report missing %q", s)
		}
	}
	for _, s := range []string{"Debuggable", "Allow backup", "Target SDK", "Split APKs scanned", "Native libraries"} {
		if !strings.Contains(out, s) {
			t.Errorf("manifest facts missing %q", s)
		}
	}

	// Method and limits footer.
	for _, s := range []string{
		"Static analysis only", "never installed or run",
		"clean report is not a guarantee", "signature is not verified",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("method and limits footer missing %q", s)
		}
	}

	// One file, no scripts or external resources, with print CSS.
	for _, bad := range []string{"<script", "<link", "src=", "@import", "url("} {
		if strings.Contains(strings.ToLower(out), bad) {
			t.Errorf("HTML report must not contain %q", bad)
		}
	}
	for _, s := range []string{"@media print", "@page"} {
		if !strings.Contains(out, s) {
			t.Errorf("HTML report missing print CSS %q", s)
		}
	}
}

func TestRenderHostileLabelIsEscaped(t *testing.T) {
	out := render(t, sampleReport(`<script>alert(1)</script>`))
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("hostile label came out as live HTML:\n%s", out)
	}
	if strings.Contains(out, "<script") {
		t.Fatalf("HTML report contains a script tag")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("hostile label was not shown as escaped text")
	}

	// A hostile package name and finding title are escaped too.
	rep := sampleReport("Safe")
	rep.App.Package = `"><img src=x onerror=alert(2)>`
	rep.Findings[0].Title = `<b onmouseover=alert(3)>boom</b>`
	out = render(t, rep)
	if strings.Contains(out, "<img") || strings.Contains(out, "<b onmouseover") {
		t.Fatalf("hostile package or finding title came out as live HTML")
	}
	if !strings.Contains(out, "&lt;img") || !strings.Contains(out, "&lt;b onmouseover") {
		t.Fatalf("hostile values were not shown as escaped text")
	}
}

func TestCappedBreakdownIsShown(t *testing.T) {
	rep := sampleReport("Notes")
	rep.Risk.Score = 100
	rep.Risk.Breakdown = append(rep.Risk.Breakdown, scan.ScorePart{Label: "Huge risk", Points: 70})
	out := render(t, rep)
	if !strings.Contains(out, "raw total 112 points, capped at 100") {
		t.Errorf("capped breakdown note missing")
	}
}

func TestDefaultFilename(t *testing.T) {
	cases := []struct {
		id   string
		want string
	}{
		{"5a56e0e39cc4", "signet-5a56e0e39cc4.html"},
		{"", "signet-report.html"},
		{"../../evil", "signet-evil.html"},
		{`a/b\c d`, "signet-abcd.html"},
	}
	for _, c := range cases {
		rep := &scan.Report{ID: c.id}
		if got := DefaultFilename(rep); got != c.want {
			t.Errorf("DefaultFilename(%q) = %q, want %q", c.id, got, c.want)
		}
	}
}

func TestRenderEmptyReport(t *testing.T) {
	out := render(t, &scan.Report{})
	for _, s := range []string{"Unknown app", "0/100", "No findings.", "No signing certificate was found", "No permissions were found."} {
		if !strings.Contains(out, s) {
			t.Errorf("empty report missing %q", s)
		}
	}
}
