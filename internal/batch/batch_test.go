package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"signet/internal/fetch"
	"signet/internal/scan"
	"signet/internal/testapk"
)

func writeList(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadList(t *testing.T) {
	p := writeList(t, "\ufeff# Signet test list\n# source: FCCPC register + Play top list\n# fetched: 2026-12-21\n\n# Rainy Notes\n  org.fossify.notes  \n# comment\nFairMoney\n")
	targets, meta, err := ReadList(p)
	if err != nil {
		t.Fatalf("ReadList: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %+v, want 2", targets)
	}
	if !targets[0].IsPackage || targets[0].Line != "org.fossify.notes" {
		t.Errorf("targets[0] = %+v, want package org.fossify.notes", targets[0])
	}
	if targets[1].IsPackage || targets[1].Line != "FairMoney" {
		t.Errorf("targets[1] = %+v, want app name FairMoney", targets[1])
	}
	if targets[0].Name != "Rainy Notes" {
		t.Errorf("targets[0].Name = %q, want Rainy Notes", targets[0].Name)
	}
	if targets[1].Name != "FairMoney" {
		t.Errorf("targets[1].Name = %q, want FairMoney", targets[1].Name)
	}
	p2 := writeList(t, "# EaseMoni (10M+ installs)\ncom.example.ease\n")
	t2, _, err := ReadList(p2)
	if err != nil || t2[0].Name != "EaseMoni" {
		t.Errorf("target note was not stripped: %+v (err=%v)", t2, err)
	}
	if meta.Source != "FCCPC register + Play top list" || meta.Fetched != "2026-12-21" {
		t.Errorf("meta = %+v", meta)
	}

	empty := writeList(t, "# only comments\n\n")
	if _, _, err := ReadList(empty); err == nil {
		t.Fatal("a list with no targets should fail")
	}
}

func TestConfidentMatch(t *testing.T) {
	cases := []struct {
		query string
		apps  []fetch.App
		want  string
		ok    bool
	}{
		{"FairMoney", []fetch.App{{Package: "ng.com.fairmoney.fairmoney", Name: "FairMoney: Get Online Loan"}}, "ng.com.fairmoney.fairmoney", true},
		{"PalmCredit", []fetch.App{{Package: "com.transsnetfinancial.palmcredit", Name: "Palmcredit-instant loan online"}}, "com.transsnetfinancial.palmcredit", true},
		{"Carbon", []fetch.App{{Package: "com.carbon.other", Name: "Carbon Tracker"}, {Package: "com.lenddo.mobile.paylater", Name: "Carbon"}}, "com.lenddo.mobile.paylater", true},
		{"Branch", []fetch.App{
			{Package: "com.applepie4.branch", Name: "Branch - Comics"},
			{Package: "com.branch_international.branch.branch_demo_android", Name: "Branch - Digital Bank & Loans"},
		}, "", false},
		{"Umba", []fetch.App{{Package: "com.mas3dstudio.offroad", Name: "Offroad Motorbike"}}, "", false},
		{"notes", nil, "", false},
	}
	for _, c := range cases {
		got, ok := ConfidentMatch(c.query, c.apps)
		if ok != c.ok || (ok && got.Package != c.want) {
			t.Errorf("ConfidentMatch(%q) = %q, %v; want %q, %v", c.query, got.Package, ok, c.want, c.ok)
		}
	}
}

func TestBatchContinuesOnBadLineAndEscapesIndex(t *testing.T) {
	apk := testapk.BuildNotes()
	var mu sync.Mutex
	attempts := map[string]int{}
	fetchFn := func(ctx context.Context, opt fetch.Options) (*fetch.Result, error) {
		mu.Lock()
		attempts[opt.Package]++
		mu.Unlock()
		if opt.Package == "com.example.missing" {
			return nil, errors.New(`package was not found on APKPure (HTTP 404)`)
		}
		if err := os.WriteFile(opt.Out, apk, 0o644); err != nil {
			return nil, err
		}
		return &fetch.Result{Path: opt.Out, Source: fetch.SourceAptoide, Package: opt.Package, Version: "1.7.0"}, nil
	}
	searchFn := func(ctx context.Context, query string) ([]fetch.App, error) {
		return []fetch.App{{Package: "com.example.somethingelse", Name: "Something Else"}}, nil
	}

	list := writeList(t, "# batch test\n# source: unit test list\n# fetched: 2026-12-21\norg.fossify.notes\n<script>alert(1)</script>\ncom.example.missing\n")
	outDir := filepath.Join(t.TempDir(), "out")
	cacheDir := filepath.Join(t.TempDir(), "cache")
	var stdout bytes.Buffer
	opt := Options{
		TargetsPath: list,
		OutDir:      outDir,
		CacheDir:    cacheDir,
		Jobs:        2,
		Timeout:     time.Minute,
		Stdout:      &stdout,
		Now:         func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) },
		Fetch:       fetchFn,
		Search:      searchFn,
	}
	sum, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	if sum.Counts.OK != 1 || sum.Counts.NeedsReview != 1 || sum.Counts.Failed != 1 {
		t.Fatalf("counts = %+v, want 1 ok, 1 needs-review, 1 failed", sum.Counts)
	}
	if len(sum.Rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(sum.Rows))
	}
	notes, review, failed := sum.Rows[0], sum.Rows[1], sum.Rows[2]
	if notes.Status != StatusOK || notes.Package != "org.fossify.notes" || notes.ReportHTML != "org.fossify.notes/report.html" {
		t.Errorf("notes row = %+v", notes)
	}
	if notes.Source != fetch.SourceAptoide || notes.SHA256 == "" {
		t.Errorf("notes row missing source or sha256: %+v", notes)
	}
	if !strings.Contains(review.Error, "no confident match") || review.Status != StatusNeedsReview {
		t.Errorf("review row = %+v", review)
	}
	if failed.Status != StatusFailed || !strings.Contains(failed.Error, "fetch failed after 1 retry") || !strings.Contains(failed.Error, "HTTP 404") {
		t.Errorf("failed row = %+v", failed)
	}
	if attempts["com.example.missing"] != 2 {
		t.Errorf("failed download attempts = %d, want 2 (one retry)", attempts["com.example.missing"])
	}
	if attempts["org.fossify.notes"] != 1 {
		t.Errorf("notes fetch attempts = %d, want 1", attempts["org.fossify.notes"])
	}

	// One folder per scanned app with report.json and report.html.
	appDir := filepath.Join(outDir, "org.fossify.notes")
	jb, err := os.ReadFile(filepath.Join(appDir, "report.json"))
	if err != nil {
		t.Fatalf("report.json: %v", err)
	}
	var rep scan.Report
	if err := json.Unmarshal(jb, &rep); err != nil || rep.App.Package != "org.fossify.notes" {
		t.Fatalf("report.json invalid: %v (%s)", err, jb[:minInt(len(jb), 120)])
	}
	if _, err := os.Stat(filepath.Join(appDir, "report.html")); err != nil {
		t.Fatalf("report.html: %v", err)
	}

	// summary.json has every row.
	sb, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatalf("summary.json: %v", err)
	}
	var saved Summary
	if err := json.Unmarshal(sb, &saved); err != nil {
		t.Fatalf("summary.json invalid: %v", err)
	}
	if len(saved.Rows) != 3 || saved.SampleSize != 3 || saved.Counts.Failed != 1 {
		t.Errorf("summary.json = %+v", saved)
	}
	if saved.ListSource != "unit test list" || saved.ListFetched != "2026-12-21" {
		t.Errorf("summary metadata = %q / %q", saved.ListSource, saved.ListFetched)
	}
	if saved.MirrorSources[fetch.SourceAptoide] != 1 {
		t.Errorf("mirror sources = %v", saved.MirrorSources)
	}

	// index.html: valid, escaped, offline, reports the failure and method.
	ib, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatalf("index.html: %v", err)
	}
	html := string(ib)
	if !strings.HasPrefix(html, "<!doctype html>") || !strings.Contains(html, "</html>") {
		t.Fatal("index.html is not a complete HTML page")
	}
	for _, bad := range []string{"<script", "<link", "<img", "src=", "@import", "url(", "http://", "https://"} {
		if strings.Contains(html, bad) {
			t.Errorf("index.html must be self-contained; found %q", bad)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"unit test list",
		"2026-12-21",
		"2026-12-21 12:00 UTC",
		"Aptoide (1)",
		"com.example.missing",
		"fetch failed after 1 retry",
		"needs review",
		"org.fossify.notes/report.html",
		"Static analysis only",
		"not installed or run",
		"not proof of what Google Play serves",
		"not verified",
		"not a verdict",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	for _, want := range []string{"[ok]", "[review]", "[failed]", "Done: 3 targets — 1 ok, 1 needs review, 1 failed."} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestBatchReusesCachedAPK(t *testing.T) {
	apk := testapk.BuildNotes()
	var mu sync.Mutex
	fetches := 0
	fetchFn := func(ctx context.Context, opt fetch.Options) (*fetch.Result, error) {
		mu.Lock()
		fetches++
		mu.Unlock()
		if err := os.WriteFile(opt.Out, apk, 0o644); err != nil {
			return nil, err
		}
		return &fetch.Result{Path: opt.Out, Source: fetch.SourceAPKPure, Package: opt.Package}, nil
	}
	list := writeList(t, "org.fossify.notes\n")
	outDir := filepath.Join(t.TempDir(), "out")
	cacheDir := filepath.Join(t.TempDir(), "cache")
	opt := Options{
		TargetsPath: list,
		OutDir:      outDir,
		CacheDir:    cacheDir,
		Jobs:        1,
		Timeout:     time.Minute,
		Fetch:       fetchFn,
		Search:      func(context.Context, string) ([]fetch.App, error) { return nil, errors.New("unexpected search") },
	}
	sum1, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatalf("first Run: %v", err)
	}
	if fetches != 1 || sum1.Rows[0].Cached {
		t.Fatalf("first run: fetches=%d cached=%v", fetches, sum1.Rows[0].Cached)
	}
	sha := sum1.Rows[0].SHA256
	cachedAPK := filepath.Join(cacheDir, "apks", "org.fossify.notes", sha, "app.apk")
	if _, err := os.Stat(cachedAPK); err != nil {
		t.Fatalf("cache is not keyed by package and sha256 (%s): %v", cachedAPK, err)
	}

	sum2, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if fetches != 1 {
		t.Fatalf("second run fetched again: fetches=%d, want 1", fetches)
	}
	if !sum2.Rows[0].Cached {
		t.Fatalf("second run row not marked cached: %+v", sum2.Rows[0])
	}
	if sum2.Rows[0].SHA256 != sha || sum2.Rows[0].Score != sum1.Rows[0].Score {
		t.Errorf("second run result differs: %+v vs %+v", sum2.Rows[0], sum1.Rows[0])
	}
	if _, err := os.Stat(filepath.Join(outDir, "index.html")); err != nil {
		t.Fatalf("index.html after second run: %v", err)
	}
}

func TestBatchNameResolutionSortingAndHostileLabel(t *testing.T) {
	searchFn := func(ctx context.Context, query string) ([]fetch.App, error) {
		switch query {
		case "Alpha Loan":
			return []fetch.App{{Package: "com.example.alpha", Name: "Alpha Loan"}}, nil
		case "Beta Loan":
			return []fetch.App{{Package: "com.example.beta", Name: "Beta Loan"}}, nil
		case "Gamma Loan":
			return []fetch.App{
				{Package: "com.example.gamma1", Name: "Gamma Loan One"},
				{Package: "com.example.gamma2", Name: "Gamma Loan Two"},
			}, nil
		}
		return nil, nil
	}
	fetchFn := func(ctx context.Context, opt fetch.Options) (*fetch.Result, error) {
		if err := os.MkdirAll(filepath.Dir(opt.Out), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(opt.Out, []byte("fake apk for "+opt.Package), 0o644); err != nil {
			return nil, err
		}
		return &fetch.Result{Path: opt.Out, Source: fetch.SourceAPKPure, Package: opt.Package}, nil
	}
	scanFn := func(path string) (*scan.Report, error) {
		if strings.Contains(path, "com.example.beta") {
			return &scan.Report{
				App:  scan.AppInfo{Package: "com.example.beta", Label: `<script>alert("beta")</script>`, VersionName: "9.9", VersionCode: "99"},
				Risk: scan.Risk{Score: 90, Level: "Critical"},
				Permissions: []scan.Permission{
					{Name: "android.permission.READ_SMS", Dangerous: true},
					{Name: "android.permission.CAMERA", Dangerous: true},
					{Name: "android.permission.INTERNET"},
				},
				Trackers: []scan.Tracker{{Name: "Adjust"}, {Name: "AppsFlyer"}},
				Findings: []scan.Finding{
					{Severity: "low", Title: "Low one"},
					{Severity: "high", Title: "High <b>one</b>"},
					{Severity: "medium", Title: "Medium one"},
					{Severity: "high", Title: "High two"},
				},
			}, nil
		}
		return &scan.Report{
			App:  scan.AppInfo{Package: "com.example.alpha", Label: "Alpha", VersionName: "1.0"},
			Risk: scan.Risk{Score: 15, Level: "Low"},
		}, nil
	}

	list := writeList(t, "Beta Loan\nAlpha Loan\nGamma Loan\n")
	outDir := filepath.Join(t.TempDir(), "out")
	var stdout bytes.Buffer
	sum, err := Run(context.Background(), Options{
		TargetsPath: list,
		OutDir:      outDir,
		CacheDir:    filepath.Join(t.TempDir(), "cache"),
		Jobs:        3,
		Timeout:     time.Minute,
		Stdout:      &stdout,
		Fetch:       fetchFn,
		Search:      searchFn,
		Scan:        scanFn,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.Counts.OK != 2 || sum.Counts.NeedsReview != 1 {
		t.Fatalf("counts = %+v", sum.Counts)
	}
	if sum.Rows[0].Package != "com.example.beta" || sum.Rows[0].ResolvedVia != "aptoide" || sum.Rows[0].Name != `<script>alert("beta")</script>` {
		t.Errorf("beta row = %+v", sum.Rows[0])
	}
	if len(sum.Rows[0].TopFindings) != 3 {
		t.Fatalf("top findings = %v, want 3", sum.Rows[0].TopFindings)
	}
	wantTop := []string{"HIGH: High <b>one</b>", "HIGH: High two", "MEDIUM: Medium one"}
	for i, w := range wantTop {
		if sum.Rows[0].TopFindings[i] != w {
			t.Errorf("top finding %d = %q, want %q", i, sum.Rows[0].TopFindings[i], w)
		}
	}
	if sum.Rows[0].Trackers != 2 || sum.Rows[0].DangerousPermissions != 2 {
		t.Errorf("counts trackers=%d dangerous=%d, want 2 and 2", sum.Rows[0].Trackers, sum.Rows[0].DangerousPermissions)
	}
	if sum.Rows[2].Status != StatusNeedsReview {
		t.Errorf("gamma row = %+v, want needs-review", sum.Rows[2])
	}

	ib, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(ib)
	if strings.Contains(html, "<script") || strings.Contains(html, "<b>one</b>") {
		t.Fatal("hostile values were not escaped in index.html")
	}
	for _, want := range []string{`&lt;script&gt;alert(&#34;beta&#34;)&lt;/script&gt;`, "HIGH: High &lt;b&gt;one&lt;/b&gt;"} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing escaped %q", want)
		}
	}
	betaPos := strings.Index(html, `com.example.beta/report.html`)
	alphaPos := strings.Index(html, `com.example.alpha/report.html`)
	gammaPos := strings.Index(html, "com.example.gamma1")
	if betaPos < 0 || alphaPos < 0 || betaPos > alphaPos {
		t.Errorf("index rows not sorted by risk score: beta=%d alpha=%d", betaPos, alphaPos)
	}
	if gammaPos < 0 || gammaPos < alphaPos {
		t.Errorf("needs-review row should sit after scanned rows: gamma=%d alpha=%d", gammaPos, alphaPos)
	}
}

func TestBatchTargetNameMirrorTitleAndBands(t *testing.T) {
	fetchFn := func(ctx context.Context, opt fetch.Options) (*fetch.Result, error) {
		if err := os.WriteFile(opt.Out, []byte("fake apk for "+opt.Package), 0o644); err != nil {
			return nil, err
		}
		title := "Branch - Digital Bank & Loans"
		if opt.Package == "com.example.fair" {
			title = "FairMoney: Get Online Loan"
		}
		return &fetch.Result{Path: opt.Out, Source: fetch.SourceAptoide, Package: opt.Package, Title: title}, nil
	}
	scanFn := func(path string) (*scan.Report, error) {
		if strings.Contains(path, "com.example.branch") {
			return &scan.Report{App: scan.AppInfo{Package: "com.example.branch", Label: "Welcome"}, Risk: scan.Risk{Score: 67, Level: "High"}}, nil
		}
		return &scan.Report{App: scan.AppInfo{Package: "com.example.fair", Label: "FairMoney"}, Risk: scan.Risk{Score: 100, Level: "Critical"}}, nil
	}
	list := writeList(t, "# Branch\ncom.example.branch\n# FairMoney\ncom.example.fair\n")
	outDir := filepath.Join(t.TempDir(), "out")
	sum, err := Run(context.Background(), Options{
		TargetsPath: list,
		OutDir:      outDir,
		CacheDir:    filepath.Join(t.TempDir(), "cache"),
		Jobs:        2,
		Timeout:     time.Minute,
		Fetch:       fetchFn,
		Search:      func(context.Context, string) ([]fetch.App, error) { return nil, errors.New("unexpected search") },
		Scan:        scanFn,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	branch, fair := sum.Rows[0], sum.Rows[1]
	if branch.TargetName != "Branch" || branch.MirrorTitle != "Branch - Digital Bank & Loans" {
		t.Errorf("branch names: %+v", branch)
	}
	if !branch.NameMismatch {
		t.Errorf("branch should be flagged as name mismatch: %+v", branch)
	}
	if fair.TargetName != "FairMoney" || fair.MirrorTitle != "FairMoney: Get Online Loan" || fair.NameMismatch {
		t.Errorf("fair row = %+v", fair)
	}

	sb, err := os.ReadFile(filepath.Join(outDir, "summary.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved Summary
	if err := json.Unmarshal(sb, &saved); err != nil {
		t.Fatalf("summary.json invalid: %v", err)
	}
	if len(saved.Rows) != 2 || saved.Rows[0].MirrorTitle != "Branch - Digital Bank & Loans" || !saved.Rows[0].NameMismatch {
		t.Errorf("summary.json branch row = %+v", saved.Rows)
	}
	for _, want := range []string{`"mirrorTitle": "Branch - Digital Bank`, `"nameMismatch": true`, `"nameMismatch": false`} {
		if !strings.Contains(string(sb), want) {
			t.Errorf("summary.json missing %q", want)
		}
	}

	ib, err := os.ReadFile(filepath.Join(outDir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(ib)
	for _, want := range []string{
		"Target name",
		"Mirror title",
		"Branch - Digital Bank &amp; Loans",
		"name mismatch",
		"90-100",
		"50-69",
		"under 50",
		"Score is out of 100 and capped",
		"A mirror can serve an app under a different title",
		"not proof the app is wrong",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing %q", want)
		}
	}
	if strings.Contains(html, "<script") || strings.Contains(html, "https://") || strings.Contains(html, "http://") {
		t.Fatal("index.html must stay self-contained")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
