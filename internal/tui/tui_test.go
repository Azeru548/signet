package tui

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"signet/internal/batch"
	"signet/internal/fetch"
	"signet/internal/scan"
)

func testReport() *scan.Report {
	return &scan.Report{
		ID:        "5a56e0e39cc4",
		FileName:  "notes.apk",
		SHA256:    "5a56e0e39cc488e1aabbccddeeff00112233445566778899aabbccddeeff0011",
		SizeBytes: 9528948,
		ScannedAt: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		App: scan.AppInfo{
			Package:     "org.example.notes",
			VersionName: "1.7.0",
			VersionCode: "13",
			MinSDK:      "26",
			TargetSDK:   "36",
			AllowBackup: "true",
			Exported:    []string{"org.example.notes.MainActivity"},
		},
		Risk: scan.Risk{Score: 23, Level: "Moderate", Summary: "This app has some risky permissions or code.", Breakdown: []scan.ScorePart{
			{Label: "Accessibility service code", Points: 18},
			{Label: "Allows backups", Points: 3},
			{Label: "Sensitive permissions (1)", Points: 2},
		}},
		Permissions: []scan.Permission{
			{Name: "android.permission.READ_CONTACTS", Label: "Contacts", Why: "Reads your contact list.", Dangerous: true, Weight: 8},
			{Name: "android.permission.INTERNET", Label: "Internet", Why: "Uses the internet."},
		},
		Signer: &scan.Signer{
			Subject:     "CN=Acme Notes, O=Acme Ltd",
			SHA256:      "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
			NotBefore:   "2020-01-01",
			NotAfter:    "2050-01-01",
			Scheme:      "v2",
			OtherCopies: []scan.SignerCopy{{Source: "apkpure", SHA256: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", Same: true}},
			SharedWith:  []string{"com.other.app"},
		},
		Trackers:      []scan.Tracker{{Name: "AppsFlyer", Evidence: "com/appsflyer"}},
		Domains:       []string{"api.example.net", "tracker.example.org"},
		CleartextURLs: []string{"http://api.example.net/collect"},
		Findings: []scan.Finding{
			{Severity: "high", Title: "Accessibility service code", Detail: "Can read the screen and tap for the user.",
				Evidence: []scan.Evidence{{File: "classes.dex", Match: "Landroid/accessibilityservice/AccessibilityService;",
					Snippet: "… service Landroid/accessibilityservice/AccessibilityService; bind …"}}},
			{Severity: "low", Title: "Allows backups", Detail: "Android can copy the app's private data."},
		},
		NativeLibs: []string{"lib/arm64-v8a/libnotes.so"},
		SplitFiles: []string{"config.en.apk"},
		Stats:      scan.Stats{DEXFiles: 2, Entries: 120, URLs: 4, SplitAPKs: 1, NativeFiles: 1, NativeBytes: 4096, ScanMillis: 900},
	}
}

func sized(t *testing.T, m Model) Model {
	t.Helper()
	mm, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 72})
	return mm.(Model)
}

func key(m Model, k string) (Model, tea.Cmd) {
	var msg tea.KeyMsg
	switch k {
	case "tab":
		msg = tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		msg = tea.KeyMsg{Type: tea.KeyShiftTab}
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
	}
	mm, cmd := m.Update(msg)
	return mm.(Model), cmd
}

func TestPickerView(t *testing.T) {
	m := sized(t, NewModel(""))
	if m.state != stateLanding {
		t.Fatalf("expected landing state, got %v", m.state)
	}
	v := m.View()
	for _, want := range []string{"███████╗", "See what an Android app really does", "Scan an APK file", "Fetch an app by name or package", "Apps on a connected phone", "Batch scan a list of apps", "Quit", "enter"} {
		if !strings.Contains(v, want) {
			t.Errorf("landing view missing %q: %s", want, v)
		}
	}
	// The menu moves with arrows and enter opens the file picker.
	m, _ = key(m, "down")
	if m.landingIdx != 1 {
		t.Fatalf("down: idx = %d, want 1", m.landingIdx)
	}
	m, _ = key(m, "up")
	if m.landingIdx != 0 {
		t.Fatalf("up: idx = %d, want 0", m.landingIdx)
	}
	m, _ = key(m, "enter")
	if m.state != statePicker {
		t.Fatalf("enter on first item: state %v, want picker", m.state)
	}
	v = m.View()
	if !strings.Contains(v, "Choose an APK file") || !strings.Contains(v, "esc") {
		t.Errorf("picker view missing expected text: %s", v)
	}
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("esc from picker: state %v, want landing", m.state)
	}
	// Number keys jump to a menu item.
	m, _ = key(m, "2")
	if m.state != stateFetchInput {
		t.Fatalf("key 2: state %v, want fetch input", m.state)
	}
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("esc from fetch input: state %v, want landing", m.state)
	}
	// The quit item and q both close the app.
	m, _ = key(m, "down")
	m, _ = key(m, "3")
	if m.landingIdx != 2 || m.state != stateDeviceScan {
		t.Fatalf("key 3: idx = %d state %v, want phone scan", m.landingIdx, m.state)
	}
	m, _ = key(m, "esc")
	m, _ = key(m, "4")
	if m.landingIdx != 3 || m.state != stateBatchInput {
		t.Fatalf("key 4: idx = %d state %v, want batch input", m.landingIdx, m.state)
	}
	m, _ = key(m, "esc")
	m, _ = key(m, "5")
	if m.landingIdx != 4 {
		t.Fatalf("key 5: idx = %d, want 4", m.landingIdx)
	}
	if _, cmd := key(m, "q"); cmd == nil {
		t.Fatal("q should quit")
	}
}

func TestBatchScanFromMenu(t *testing.T) {
	m := sized(t, NewModel(""))
	v := m.View()
	for _, want := range []string{"Batch scan a list of apps", "1-5", "b batch"} {
		if !strings.Contains(v, want) {
			t.Errorf("landing view missing %q", want)
		}
	}
	m, _ = key(m, "b")
	if m.state != stateBatchInput || m.landingIdx != 3 {
		t.Fatalf("b: state %v idx %d, want batch input", m.state, m.landingIdx)
	}
	if v := m.View(); !strings.Contains(v, "BATCH SCAN") || !strings.Contains(v, "Type the path to a targets list file") {
		t.Errorf("batch input view missing text:\n%s", v)
	}
	// esc goes back to the menu.
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("esc: state %v, want landing", m.state)
	}
	// Enter with no path does nothing.
	m, _ = key(m, "4")
	m, _ = key(m, "enter")
	if m.state != stateBatchInput {
		t.Fatalf("empty enter: state %v, want batch input", m.state)
	}
	// Typing a list path and enter starts the run with the default output folder.
	m, _ = key(m, "samples/nigeria-loan-apps-2026.txt")
	m, cmd := key(m, "enter")
	if m.state != stateBatchRunning || cmd == nil || m.batchPath != "samples/nigeria-loan-apps-2026.txt" || m.batchOutDir != "out" {
		t.Fatalf("start: state %v cmd nil %v path %q out %q", m.state, cmd == nil, m.batchPath, m.batchOutDir)
	}
	lines := m.batchCh
	if m.batchCancel != nil {
		defer m.batchCancel()
	}
	// Status lines from the run show on the progress screen.
	mm, _ := m.Update(batchLineMsg{line: "ok   FairMoney — score 100", ch: lines})
	m = mm.(Model)
	if len(m.batchLines) != 1 || !strings.Contains(m.View(), "Batch scan: nigeria-loan-apps-2026.txt") || !strings.Contains(m.View(), "FairMoney") {
		t.Errorf("running view missing status line:\n%s", m.View())
	}
	// A stale line from another run is ignored.
	mm, _ = m.Update(batchLineMsg{line: "old line", ch: make(chan string)})
	m = mm.(Model)
	if len(m.batchLines) != 1 {
		t.Fatalf("stale line was added: %v", m.batchLines)
	}
	// Done shows the counts and the output files.
	sum := &batch.Summary{SampleSize: 13, Counts: batch.Counts{OK: 9, NeedsReview: 0, Failed: 4}}
	mm, _ = m.Update(batchDoneMsg{sum: sum, ch: lines})
	m = mm.(Model)
	if m.state != stateBatchDone || m.batchSummary != sum {
		t.Fatalf("done: state %v sum %v", m.state, m.batchSummary)
	}
	v = m.View()
	for _, want := range []string{"Batch finished", "13 targets: 9 ok, 0 needs review, 4 failed", "out/index.html", "out/summary.json"} {
		if !strings.Contains(v, want) {
			t.Errorf("done view missing %q:\n%s", want, v)
		}
	}
	mm, _ = m.Update(batchClosedMsg{ch: lines})
	m = mm.(Model)
	// enter returns to the menu.
	m, _ = key(m, "enter")
	if m.state != stateLanding {
		t.Fatalf("enter on done: state %v, want landing", m.state)
	}

	// A broken list path shows a batch error screen.
	m, _ = key(m, "4")
	m, _ = key(m, "missing.txt")
	m, cmd = key(m, "enter")
	if m.state != stateBatchRunning || cmd == nil {
		t.Fatalf("second start: state %v", m.state)
	}
	mm, _ = m.Update(batchDoneMsg{err: errors.New("no targets in missing.txt"), ch: m.batchCh})
	m = mm.(Model)
	if m.state != stateError || m.errTitle != "Batch failed" {
		t.Fatalf("error: state %v title %q", m.state, m.errTitle)
	}
	if v := m.View(); !strings.Contains(v, "Batch failed") || !strings.Contains(v, "no targets in missing.txt") {
		t.Errorf("batch error view missing text:\n%s", v)
	}
	m, _ = key(m, "x")
	if m.state != stateLanding {
		t.Fatalf("after error key: state %v, want landing", m.state)
	}

	// esc asks a running batch to stop; a cancelled run goes back to the menu.
	m, _ = key(m, "4")
	m, _ = key(m, "list.txt")
	m, _ = key(m, "enter")
	if m.state != stateBatchRunning {
		t.Fatalf("third start: state %v", m.state)
	}
	m, _ = key(m, "esc")
	if !m.batchStopping || m.state != stateBatchRunning {
		t.Fatalf("esc: stopping %v state %v", m.batchStopping, m.state)
	}
	if v := m.View(); !strings.Contains(v, "Stopping batch scan") {
		t.Errorf("stopping view missing text:\n%s", v)
	}
	mm, _ = m.Update(batchDoneMsg{err: context.Canceled, ch: m.batchCh})
	m = mm.(Model)
	if m.state != stateLanding || m.status != "Batch cancelled." {
		t.Fatalf("after cancel: state %v status %q", m.state, m.status)
	}
}

func TestReportTabsAndExport(t *testing.T) {
	m := sized(t, NewModel(""))
	mm, _ := m.Update(scanDoneMsg{rep: testReport(), path: "notes.apk"})
	m = mm.(Model)
	if m.state != stateReport {
		t.Fatalf("expected report state, got %v", m.state)
	}

	// Overview
	v := m.View()
	for _, want := range []string{"MODERATE RISK", "23/100", "Findings (2)", "Accessibility service code", "1 native libs, 1 split APKs",
		"Score breakdown", "Accessibility service code", "Sensitive permissions (1)", "Total 23 of 100",
		"↳ classes.dex:", "Landroid/accessibilityservice/AccessibilityService;",
		"Signer", "CN=Acme Notes, O=Acme Ltd", "2050-01-01", "APKPure copy: same signer", "also signs com.other.app"} {
		if !strings.Contains(v, want) {
			t.Errorf("overview missing %q", want)
		}
	}

	// Permissions tab via number key
	m, _ = key(m, "2")
	if m.tab != 1 {
		t.Fatalf("expected tab 1, got %d", m.tab)
	}
	if v := m.View(); !strings.Contains(v, "READ_CONTACTS") || !strings.Contains(v, "Reads your contact list.") {
		t.Errorf("permissions view missing expected text")
	}

	// Trackers tab via tab key
	m, _ = key(m, "tab")
	if m.tab != 2 {
		t.Fatalf("expected tab 2, got %d", m.tab)
	}
	if v := m.View(); !strings.Contains(v, "AppsFlyer") {
		t.Errorf("trackers view missing AppsFlyer")
	}

	// Network tab
	m, _ = key(m, "tab")
	if v := m.View(); !strings.Contains(v, "http://api.example.net/collect") || !strings.Contains(v, "tracker.example.org") {
		t.Errorf("network view missing expected text")
	}

	// Manifest tab
	m, _ = key(m, "tab")
	if v := m.View(); !strings.Contains(v, "org.example.notes.MainActivity") || !strings.Contains(v, "Target SDK") ||
		!strings.Contains(v, "Split APKs") || !strings.Contains(v, "Native libraries") {
		t.Errorf("manifest view missing expected text")
	}
	m.vp.GotoBottom()
	if v := m.View(); !strings.Contains(v, "config.en.apk") || !strings.Contains(v, "lib/arm64-v8a/libnotes.so") {
		t.Errorf("manifest view missing split or native library list")
	}
	m.vp.GotoTop()

	// Raw JSON tab (make the window tall so the whole JSON fits in the viewport)
	mm, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 400})
	m = mm.(Model)
	m, _ = key(m, "tab")
	if v := m.View(); !strings.Contains(v, `"sha256"`) || !strings.Contains(v, `"breakdown"`) || !strings.Contains(v, `"evidence"`) {
		t.Errorf("raw view missing JSON fields")
	}

	// Back to overview with shift+tab wrap
	m, _ = key(m, "tab")
	if m.tab != 0 {
		t.Fatalf("expected wrap to tab 0, got %d", m.tab)
	}

	// Export JSON
	m.exportDir = t.TempDir()
	m, _ = key(m, "e")
	if m.statusErr {
		t.Fatalf("export failed: %s", m.status)
	}
	out := filepath.Join(m.exportDir, "signet-5a56e0e39cc4.json")
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("export file missing: %v", err)
	}
	if !strings.Contains(string(b), `"package": "org.example.notes"`) || !strings.Contains(string(b), `"breakdown"`) || !strings.Contains(string(b), `"evidence"`) {
		t.Errorf("export file missing package, breakdown or evidence")
	}

	// w writes the HTML report next to the JSON file.
	m, _ = key(m, "w")
	if m.statusErr {
		t.Fatalf("HTML export failed: %s", m.status)
	}
	htmlOut := filepath.Join(m.exportDir, "signet-5a56e0e39cc4.html")
	hb, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatalf("HTML export file missing: %v", err)
	}
	if !strings.Contains(string(hb), "org.example.notes") || !strings.Contains(string(hb), "23/100") {
		t.Errorf("HTML export missing package or score")
	}

	// Help overlay opens and closes
	m, _ = key(m, "?")
	if !m.showHelp || !strings.Contains(m.View(), "export the JSON report") || !strings.Contains(m.View(), "HTML report") {
		t.Errorf("help overlay did not open or is missing HTML help")
	}
	m, _ = key(m, "x")
	if m.showHelp {
		t.Errorf("help overlay did not close")
	}

	// Scan another goes back to picker
	m, _ = key(m, "s")
	if m.state != stateLanding {
		t.Errorf("expected picker after s, got %v", m.state)
	}

	// Quit
	_, cmd := key(m, "q")
	if cmd == nil {
		t.Errorf("expected quit command")
	}
}

func TestScanErrorState(t *testing.T) {
	m := sized(t, NewModel(""))
	mm, _ := m.Update(scanDoneMsg{err: os.ErrInvalid, path: "bad.apk"})
	m = mm.(Model)
	if m.state != stateError {
		t.Fatalf("expected error state, got %v", m.state)
	}
	if v := m.View(); !strings.Contains(v, "Scan failed") {
		t.Errorf("error view missing text")
	}
	m, _ = key(m, "x")
	if m.state != stateLanding {
		t.Errorf("expected picker after key, got %v", m.state)
	}
}

func TestFetchNameSearchFlow(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "f")
	m, _ = key(m, "WhatsApp")
	m, cmd := key(m, "enter")
	if m.state != stateSearching || m.searchQuery != "WhatsApp" || cmd == nil {
		t.Fatalf("expected searching state for WhatsApp, got state %v query %q cmd nil %v", m.state, m.searchQuery, cmd == nil)
	}
	if v := m.View(); !strings.Contains(v, "Searching Aptoide for") || !strings.Contains(v, "WhatsApp") {
		t.Errorf("searching view missing query:\n%s", v)
	}

	// A search error goes back to the input with the name kept and the error shown.
	mm, cmd := m.Update(searchDoneMsg{query: "WhatsApp", err: errors.New("Aptoide found no apps for \"WhatsApp\"")})
	m = mm.(Model)
	if m.state != stateFetchInput || !m.statusErr || m.input.Value() != "WhatsApp" || cmd == nil {
		t.Fatalf("after search error: state %v statusErr %v input %q", m.state, m.statusErr, m.input.Value())
	}
	if v := m.View(); !strings.Contains(v, "Aptoide found no apps") {
		t.Errorf("fetch input view missing search error:\n%s", v)
	}

	// Search again: esc cancels, and a late result is ignored.
	m, _ = key(m, "enter")
	if m.state != stateSearching {
		t.Fatalf("expected searching state, got %v", m.state)
	}
	m, _ = key(m, "esc")
	if m.state != stateFetchInput {
		t.Fatalf("esc during search should go back to input, got %v", m.state)
	}
	mm, _ = m.Update(searchDoneMsg{query: "WhatsApp", apps: []fetch.App{{Package: "com.whatsapp", Name: "WhatsApp Messenger"}}})
	m = mm.(Model)
	if m.state != stateFetchInput {
		t.Errorf("late search result changed state to %v", m.state)
	}

	// Search succeeds: matches are listed, arrow keys move, enter fetches the pick.
	m, _ = key(m, "enter")
	matches := []fetch.App{
		{Package: "com.whatsapp", Name: "WhatsApp Messenger", Version: "2.24.1"},
		{Package: "com.whatsapp.w4b", Name: "WhatsApp Business", Version: "2.24.2"},
		{Package: "com.example.wa", Name: "WA Helper", Version: "1.0"},
	}
	mm, _ = m.Update(searchDoneMsg{query: "WhatsApp", apps: matches})
	m = mm.(Model)
	if m.state != stateFetchResults || len(m.results) != 3 || m.resultIdx != 0 {
		t.Fatalf("expected results state with 3 matches, got state %v n=%d idx=%d", m.state, len(m.results), m.resultIdx)
	}
	v := m.View()
	for _, want := range []string{"Aptoide matches for", "WhatsApp Messenger", "com.whatsapp", "WhatsApp Business", "match 1 of 3", "enter", "esc"} {
		if !strings.Contains(v, want) {
			t.Errorf("results view missing %q:\n%s", want, v)
		}
	}

	m, _ = key(m, "down")
	if m.resultIdx != 1 {
		t.Fatalf("down: idx = %d, want 1", m.resultIdx)
	}
	if v := m.View(); !strings.Contains(v, "match 2 of 3") {
		t.Errorf("results view missing updated match number")
	}
	m, _ = key(m, "j")
	if m.resultIdx != 2 {
		t.Fatalf("j: idx = %d, want 2", m.resultIdx)
	}
	m, _ = key(m, "down")
	if m.resultIdx != 2 {
		t.Fatalf("down at end: idx = %d, want 2", m.resultIdx)
	}
	m, _ = key(m, "k")
	if m.resultIdx != 1 {
		t.Fatalf("k: idx = %d, want 1", m.resultIdx)
	}

	// esc goes back to the input with the typed name kept.
	m, _ = key(m, "esc")
	if m.state != stateFetchInput || m.input.Value() != "WhatsApp" {
		t.Fatalf("esc from results: state %v input %q", m.state, m.input.Value())
	}

	// Run the search again and pick the second match.
	m, _ = key(m, "enter")
	mm, _ = m.Update(searchDoneMsg{query: "WhatsApp", apps: matches})
	m = mm.(Model)
	m, _ = key(m, "down")
	m, cmd = key(m, "enter")
	if m.state != stateFetching || m.fetchPkg != "com.whatsapp.w4b" || cmd == nil {
		t.Fatalf("pick match: state %v pkg %q cmd nil %v", m.state, m.fetchPkg, cmd == nil)
	}
	if v := m.View(); !strings.Contains(v, "Fetching com.whatsapp.w4b") {
		t.Errorf("fetching view missing picked package:\n%s", v)
	}

	// Cancel the fetch with esc: go back to the matches with the same pick selected.
	m, _ = key(m, "esc")
	if !m.cancelling || m.state != stateFetching {
		t.Fatalf("esc: cancelling %v state %v", m.cancelling, m.state)
	}
	mm, _ = m.Update(fetchDoneMsg{err: context.Canceled})
	m = mm.(Model)
	if m.state != stateFetchResults || m.resultIdx != 1 || len(m.results) != 3 {
		t.Fatalf("after cancel from pick: state %v idx %d n=%d", m.state, m.resultIdx, len(m.results))
	}
	v = m.View()
	if !strings.Contains(v, "match 2 of 3") || !strings.Contains(v, "Fetch cancelled.") || !strings.Contains(v, "WhatsApp Business") {
		t.Errorf("matches view after cancel missing pick or note:\n%s", v)
	}

	// Pick another app without searching again; the cancel note is cleared.
	m, _ = key(m, "up")
	if m.resultIdx != 0 {
		t.Fatalf("up: idx = %d, want 0", m.resultIdx)
	}
	m, cmd = key(m, "enter")
	if m.state != stateFetching || m.fetchPkg != "com.whatsapp" || cmd == nil {
		t.Fatalf("second pick: state %v pkg %q cmd nil %v", m.state, m.fetchPkg, cmd == nil)
	}
	if m.status != "" {
		t.Errorf("status = %q, want cleared when a new pick starts", m.status)
	}

	// Cancelling a fetch started from a typed package still goes back to the input.
	m = sized(t, NewModel(""))
	m, _ = key(m, "f")
	m, _ = key(m, "org.fossify.notes")
	m, _ = key(m, "enter")
	m, _ = key(m, "esc")
	mm, _ = m.Update(fetchDoneMsg{err: context.Canceled})
	m = mm.(Model)
	if m.state != stateFetchInput {
		t.Fatalf("cancel from typed package: state %v, want fetch input", m.state)
	}
}

func TestFetchInputEscBack(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "f")
	if m.state != stateFetchInput {
		t.Fatalf("expected fetch input state, got %v", m.state)
	}
	m, _ = key(m, "org.fossify.notes")
	if v := m.View(); !strings.Contains(v, "org.fossify.notes") || !strings.Contains(v, "fetch or search") {
		t.Errorf("fetch input view missing typed text or hint:\n%s", v)
	}
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("expected picker after esc, got %v", m.state)
	}
}

func TestFetchProgressAndCancel(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "f")
	m, _ = key(m, "org.fossify.notes")
	m, cmd := key(m, "enter")
	if m.state != stateFetching || cmd == nil {
		t.Fatalf("expected fetching state, got state %v", m.state)
	}

	// Before any download data arrives, the screen shows the empty bar and a hint.
	if v := m.View(); !strings.Contains(v, "Waiting for data") || !strings.Contains(v, "esc") {
		t.Errorf("fetching view missing waiting hint or cancel key:\n%s", v)
	}

	// A progress sample fills the bar and shows the counts.
	mm, _ := m.Update(fetchProgressMsg{done: 512 * 1024, total: 2 * 1024 * 1024})
	m = mm.(Model)
	if v := m.View(); !strings.Contains(v, "25%") || !strings.Contains(v, "0.5 of 2.0 MB") {
		t.Errorf("fetching view missing progress text:\n%s", v)
	}
	if m.fetchDone != 512*1024 || m.fetchTotal != 2*1024*1024 {
		t.Fatalf("progress fields = %d/%d", m.fetchDone, m.fetchTotal)
	}

	// esc asks the fetch to stop and the screen shows cancelling.
	m, _ = key(m, "esc")
	if !m.cancelling {
		t.Fatal("esc did not start cancelling")
	}
	if v := m.View(); !strings.Contains(v, "Cancelling fetch org.fossify.notes") {
		t.Errorf("cancelling view missing text:\n%s", v)
	}
	if m.state != stateFetching {
		t.Fatalf("esc changed state to %v before the fetch stopped", m.state)
	}

	// When the cancelled fetch returns an error, go back to the input, not the error screen.
	mm, cmd = m.Update(fetchDoneMsg{err: context.Canceled})
	m = mm.(Model)
	if m.state != stateFetchInput || m.err != nil || m.cancelling || cmd == nil {
		t.Fatalf("after cancel: state %v err %v cancelling %v cmd nil %v", m.state, m.err, m.cancelling, cmd == nil)
	}
	if m.input.Value() != "org.fossify.notes" {
		t.Errorf("input value = %q, want the package kept for retry", m.input.Value())
	}
	if v := m.View(); !strings.Contains(v, "Fetch cancelled.") {
		t.Errorf("fetch input view missing cancel note:\n%s", v)
	}

	// A stray progress sample outside the fetching state is ignored.
	mm, _ = m.Update(fetchProgressMsg{done: 1, total: 2})
	m = mm.(Model)
	if m.fetchDone != 0 || m.fetchTotal != 0 {
		t.Errorf("progress changed outside fetching state: %d/%d", m.fetchDone, m.fetchTotal)
	}
}

func TestDevicePickerFlow(t *testing.T) {
	m := sized(t, NewModel(""))
	m, cmd := key(m, "d")
	if m.state != stateDeviceScan || cmd == nil {
		t.Fatalf("expected device scan state, got %v", m.state)
	}
	if v := m.View(); !strings.Contains(v, "Looking for phones") || !strings.Contains(v, "adb") || !strings.Contains(v, "esc") {
		t.Errorf("device scan view missing text:\n%s", v)
	}

	// esc during loading goes back to the picker; a late result is ignored.
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("expected picker after esc, got %v", m.state)
	}
	mm, _ := m.Update(devicesMsg{devices: []fetch.Device{{Serial: "R58M123", State: "device"}}})
	m = mm.(Model)
	if m.state != stateLanding || m.deviceSerial != "" {
		t.Fatalf("late device scan changed state %v serial %q", m.state, m.deviceSerial)
	}

	// One ready phone skips the phone picker and lists its apps.
	m, _ = key(m, "d")
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "R58M123", State: "device"}, {Serial: "R9ABC", State: "unauthorized"}}})
	m = mm.(Model)
	if m.state != stateDeviceLoading || m.deviceSerial != "R58M123" {
		t.Fatalf("single phone: state %v serial %q", m.state, m.deviceSerial)
	}
	if v := m.View(); !strings.Contains(v, "Listing apps on R58M123") {
		t.Errorf("device loading view missing serial:\n%s", v)
	}

	// An app list error shows a message with a retry key; r rescans phones.
	mm, _ = m.Update(deviceAppsMsg{err: errors.New("adb failed: no devices/emulators found")})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceErr == nil {
		t.Fatalf("expected device screen with error, got state %v err %v", m.state, m.deviceErr)
	}
	v := m.View()
	for _, want := range []string{"Could not list apps on the phone", "no devices/emulators found", "try again"} {
		if !strings.Contains(v, want) {
			t.Errorf("device error view missing %q:\n%s", want, v)
		}
	}
	m, cmd = key(m, "r")
	if m.state != stateDeviceScan || cmd == nil || m.deviceErr != nil || m.deviceSerial != "" {
		t.Fatalf("r did not restart the phone scan: state %v cmd nil %v err %v serial %q", m.state, cmd == nil, m.deviceErr, m.deviceSerial)
	}
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "R58M123", State: "device"}}})
	m = mm.(Model)
	if m.state != stateDeviceLoading || m.deviceSerial != "R58M123" {
		t.Fatalf("after rescan: state %v serial %q", m.state, m.deviceSerial)
	}

	// The list shows the third-party packages and moves the selection.
	apps := []fetch.DeviceApp{{Package: "com.alpha.app"}, {Package: "com.beta.app"}, {Package: "com.gamma.app"}}
	mm, _ = m.Update(deviceAppsMsg{apps: apps})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceIdx != 0 || len(m.deviceApps) != 3 {
		t.Fatalf("expected device list with 3 apps, got state %v idx %d n=%d", m.state, m.deviceIdx, len(m.deviceApps))
	}
	v = m.View()
	for _, want := range []string{"Apps on the phone (3)", "Phone: R58M123", "com.alpha.app", "com.beta.app", "com.gamma.app", "app 1 of 3", "pull and scan"} {
		if !strings.Contains(v, want) {
			t.Errorf("device list view missing %q:\n%s", want, v)
		}
	}
	m, _ = key(m, "down")
	if m.deviceIdx != 1 {
		t.Fatalf("down: idx = %d, want 1", m.deviceIdx)
	}
	if v := m.View(); !strings.Contains(v, "app 2 of 3") {
		t.Errorf("device list view missing updated position")
	}
	m, _ = key(m, "j")
	m, _ = key(m, "down")
	if m.deviceIdx != 2 {
		t.Fatalf("down at end: idx = %d, want 2", m.deviceIdx)
	}
	m, _ = key(m, "k")
	if m.deviceIdx != 1 {
		t.Fatalf("k: idx = %d, want 1", m.deviceIdx)
	}

	// enter pulls the picked app from the phone and scans it.
	m, cmd = key(m, "enter")
	if m.state != stateFetching || m.fetchPkg != "com.beta.app" || m.fetchSource != fetch.SourceDevice || m.fetchSerial != "R58M123" || cmd == nil {
		t.Fatalf("pick app: state %v pkg %q source %q serial %q cmd nil %v", m.state, m.fetchPkg, m.fetchSource, m.fetchSerial, cmd == nil)
	}
	if v := m.View(); !strings.Contains(v, "Fetching com.beta.app") || !strings.Contains(v, "Pulling the installed copy from the phone") {
		t.Errorf("device fetch view missing text:\n%s", v)
	}

	// Cancelling the pull goes back to the phone apps with the pick kept.
	m, _ = key(m, "esc")
	if !m.cancelling {
		t.Fatal("esc did not start cancelling")
	}
	mm, _ = m.Update(fetchDoneMsg{err: context.Canceled})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceIdx != 1 || len(m.deviceApps) != 3 {
		t.Fatalf("after cancel: state %v idx %d", m.state, m.deviceIdx)
	}
	v = m.View()
	if !strings.Contains(v, "app 2 of 3") || !strings.Contains(v, "Fetch cancelled.") {
		t.Errorf("device list view after cancel missing pick or note:\n%s", v)
	}

	// esc goes back to the picker. With no phones, or only phones that are not
	// ready, the screen explains why instead of failing with a raw adb error.
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("expected picker after esc, got %v", m.state)
	}
	m, _ = key(m, "d")
	mm, _ = m.Update(devicesMsg{devices: nil})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceErr == nil {
		t.Fatalf("no phones: state %v err %v", m.state, m.deviceErr)
	}
	if v := m.View(); !strings.Contains(v, "No phone found") || !strings.Contains(v, "try again") {
		t.Errorf("no phones view missing text:\n%s", v)
	}
	m, _ = key(m, "r")
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "R9ABC", State: "unauthorized"}}})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceErr == nil {
		t.Fatalf("unauthorized phone: state %v err %v", m.state, m.deviceErr)
	}
	if v := m.View(); !strings.Contains(v, "No phone is ready") || !strings.Contains(v, "R9ABC (unauthorized)") {
		t.Errorf("unauthorized view missing text:\n%s", v)
	}

	// An empty phone app list says so and enter does nothing.
	m, _ = key(m, "r")
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "R58M123", State: "device"}}})
	m = mm.(Model)
	mm, _ = m.Update(deviceAppsMsg{apps: nil})
	m = mm.(Model)
	if v := m.View(); !strings.Contains(v, "No third-party apps found") {
		t.Errorf("empty device list view missing note:\n%s", v)
	}
	m, cmd = key(m, "enter")
	if m.state != stateDeviceApps || cmd != nil {
		t.Fatalf("enter on empty list: state %v cmd nil %v", m.state, cmd == nil)
	}
	if _, cmd := key(m, "q"); cmd != nil {
		t.Fatal("q should not quit the phone apps screen")
	}
}

func TestDevicePickerMultiplePhones(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "d")
	mm, _ := m.Update(devicesMsg{devices: []fetch.Device{
		{Serial: "emulator-5554", State: "device"},
		{Serial: "R58M123", State: "device"},
		{Serial: "R9ABC", State: "unauthorized"},
	}})
	m = mm.(Model)
	if m.state != stateDevicePick || len(m.devices) != 2 || m.devicePickIdx != 0 {
		t.Fatalf("expected phone picker with 2 ready phones, got state %v n=%d idx %d", m.state, len(m.devices), m.devicePickIdx)
	}
	v := m.View()
	for _, want := range []string{"Choose a phone (2)", "emulator-5554", "R58M123", "phone 1 of 2", "use this phone", "Not ready: R9ABC (unauthorized)"} {
		if !strings.Contains(v, want) {
			t.Errorf("phone picker view missing %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "› R9ABC") {
		t.Errorf("unauthorized phone should not be selectable:\n%s", v)
	}

	m, _ = key(m, "down")
	if m.devicePickIdx != 1 {
		t.Fatalf("down: idx = %d, want 1", m.devicePickIdx)
	}
	if v := m.View(); !strings.Contains(v, "phone 2 of 2") {
		t.Errorf("phone picker view missing updated position")
	}
	m, _ = key(m, "down")
	if m.devicePickIdx != 1 {
		t.Fatalf("down at end: idx = %d, want 1", m.devicePickIdx)
	}
	m, _ = key(m, "k")
	if m.devicePickIdx != 0 {
		t.Fatalf("k: idx = %d, want 0", m.devicePickIdx)
	}
	m, _ = key(m, "down")

	// enter picks the second phone and lists its apps.
	m, cmd := key(m, "enter")
	if m.state != stateDeviceLoading || m.deviceSerial != "R58M123" || cmd == nil {
		t.Fatalf("enter phone: state %v serial %q cmd nil %v", m.state, m.deviceSerial, cmd == nil)
	}
	if v := m.View(); !strings.Contains(v, "Listing apps on R58M123") {
		t.Errorf("loading view missing chosen serial:\n%s", v)
	}
	mm, _ = m.Update(deviceAppsMsg{apps: []fetch.DeviceApp{{Package: "com.alpha.app"}}})
	m = mm.(Model)
	if m.state != stateDeviceApps {
		t.Fatalf("expected app list, got state %v", m.state)
	}
	if v := m.View(); !strings.Contains(v, "Phone: R58M123") || !strings.Contains(v, "Apps on the phone (1)") {
		t.Errorf("app list view missing phone or count:\n%s", v)
	}

	// The pull is pinned to the chosen phone, not just any connected phone.
	m, cmd = key(m, "enter")
	if m.state != stateFetching || m.fetchPkg != "com.alpha.app" || m.fetchSerial != "R58M123" || cmd == nil {
		t.Fatalf("pull from chosen phone: state %v pkg %q serial %q cmd nil %v", m.state, m.fetchPkg, m.fetchSerial, cmd == nil)
	}
	// Cancelling returns to the app list of the same phone.
	m, _ = key(m, "esc")
	mm, _ = m.Update(fetchDoneMsg{err: context.Canceled})
	m = mm.(Model)
	if m.state != stateDeviceApps || m.deviceSerial != "R58M123" || !strings.Contains(m.View(), "Phone: R58M123") {
		t.Fatalf("after cancel: state %v serial %q", m.state, m.deviceSerial)
	}

	// r on the app list scans phones again; with two ready phones the picker returns.
	m, cmd = key(m, "r")
	if m.state != stateDeviceScan || cmd == nil {
		t.Fatalf("r from app list: state %v cmd nil %v", m.state, cmd == nil)
	}
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "A1", State: "device"}, {Serial: "B2", State: "device"}}})
	m = mm.(Model)
	if m.state != stateDevicePick || len(m.devices) != 2 || m.devicePickIdx != 0 {
		t.Fatalf("rescan: state %v n=%d idx %d", m.state, len(m.devices), m.devicePickIdx)
	}
	m, _ = key(m, "r")
	if m.state != stateDeviceScan {
		t.Fatalf("r on phone picker: state %v, want scan", m.state)
	}
	m, _ = key(m, "esc")
	if m.state != stateLanding {
		t.Fatalf("esc on phone picker: state %v, want file picker", m.state)
	}
	// A late device result after esc is ignored.
	mm, _ = m.Update(devicesMsg{devices: []fetch.Device{{Serial: "A1", State: "device"}}})
	m = mm.(Model)
	if m.state != stateLanding || m.deviceSerial != "" {
		t.Fatalf("late scan changed state %v serial %q", m.state, m.deviceSerial)
	}
}

func TestFetchThenScanFlow(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "f")
	m, _ = key(m, "  org.fossify.notes  ")
	m, cmd := key(m, "enter")
	if m.state != stateFetching || m.fetchPkg != "org.fossify.notes" {
		t.Fatalf("expected fetching state for org.fossify.notes, got state %v pkg %q", m.state, m.fetchPkg)
	}
	if cmd == nil {
		t.Fatal("expected a fetch command")
	}
	if v := m.View(); !strings.Contains(v, "Fetching org.fossify.notes") {
		t.Errorf("fetching view missing package name:\n%s", v)
	}

	// A stray q during a fetch must not quit or leave the screen.
	m, _ = key(m, "q")
	if m.state != stateFetching {
		t.Fatalf("q changed state to %v during fetch", m.state)
	}

	// Failed fetch shows a fetch error, then any key returns to the picker.
	mm, _ := m.Update(fetchDoneMsg{err: errors.New("package org.fossify.notes was not found on APKPure")})
	m = mm.(Model)
	if m.state != stateError {
		t.Fatalf("expected error state, got %v", m.state)
	}
	if v := m.View(); !strings.Contains(v, "Fetch failed") || !strings.Contains(v, "not found on APKPure") {
		t.Errorf("fetch error view missing expected text:\n%s", v)
	}
	m, _ = key(m, "x")
	if m.state != stateLanding || m.err != nil {
		t.Fatalf("expected clean picker after error key, got state %v err %v", m.state, m.err)
	}

	// Good fetch moves to scanning, then the report shows where the APK came from.
	m, _ = key(m, "f")
	m, _ = key(m, "org.fossify.notes")
	m, _ = key(m, "enter")
	mm, cmd = m.Update(fetchDoneMsg{res: &fetch.Result{Path: "org.fossify.notes.apk", Package: "org.fossify.notes", Source: fetch.SourceAPKPure}})
	m = mm.(Model)
	if m.state != stateScanning || m.scanPath != "org.fossify.notes.apk" {
		t.Fatalf("expected scanning state for fetched file, got state %v path %q", m.state, m.scanPath)
	}
	if cmd == nil {
		t.Fatal("expected a scan command after fetch")
	}
	if v := m.View(); !strings.Contains(v, "Scanning org.fossify.notes.apk") {
		t.Errorf("scanning view missing file name:\n%s", v)
	}

	mm, _ = m.Update(scanDoneMsg{rep: testReport(), path: "org.fossify.notes.apk"})
	m = mm.(Model)
	if m.state != stateReport {
		t.Fatalf("expected report state, got %v", m.state)
	}
	if !strings.Contains(m.status, "Fetched org.fossify.notes from APKPure") {
		t.Errorf("status = %q, want fetch note", m.status)
	}
	if v := m.View(); !strings.Contains(v, "Fetched org.fossify.notes from APKPure") || !strings.Contains(v, "MODERATE RISK") {
		t.Errorf("report view missing fetch status or risk badge")
	}

	// A normal scan later must not reuse the old fetch note.
	m, _ = key(m, "s")
	mm, _ = m.Update(scanDoneMsg{rep: testReport(), path: "notes.apk"})
	m = mm.(Model)
	if m.status != "" {
		t.Errorf("stale status after plain scan: %q", m.status)
	}
}

func TestDeviceADBMissingView(t *testing.T) {
	m := sized(t, NewModel(""))
	m, _ = key(m, "d")
	mm, _ := m.Update(devicesMsg{err: errors.New("adb is not installed or not in PATH — install Android platform-tools")})
	m = mm.(Model)
	if m.state != stateDeviceApps || !fetch.IsADBMissing(m.deviceErr) {
		t.Fatalf("expected device screen with missing adb, got state %v err %v", m.state, m.deviceErr)
	}
	v := m.View()
	for _, want := range []string{"adb is missing", "Android platform-tools", "press r", "try again"} {
		if !strings.Contains(v, want) {
			t.Errorf("adb missing view missing %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "Connect a phone") {
		t.Errorf("adb missing view still asks to connect a phone:\n%s", v)
	}
	for _, sz := range [][2]int{{80, 24}, {80, 14}, {60, 20}, {60, 12}} {
		mm, _ = m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		vv := mm.(Model).View()
		lines := strings.Split(vv, "\n")
		if len(lines) > sz[1] {
			t.Errorf("%dx%d: %d lines:\n%s", sz[0], sz[1], len(lines), vv)
		}
		for _, l := range lines {
			if w := lipgloss.Width(l); w > sz[0] {
				t.Errorf("%dx%d: line width %d: %q", sz[0], sz[1], w, l)
			}
		}
	}
}

func TestFetchErrorFriendly(t *testing.T) {
	m := NewModel("")
	mm, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = mm.(Model)
	m.fetchPkg = "candycrush.fullgame.guide"
	m.fetchName = "Candy Crush"
	ferr := &fetch.FetchError{Package: "candycrush.fullgame.guide", Attempts: []fetch.Attempt{
		{Source: fetch.SourceDevice, Err: errors.New("adb is not installed or not in PATH, or use -source apkpure")},
		{Source: fetch.SourceAPKPure, Err: errors.New("package was not found on APKPure (HTTP 404)")},
		{Source: fetch.SourceAptoide, Err: errors.New("the download is not an APK file (the mirror may have returned a web page)")},
	}}
	mm, _ = m.Update(fetchDoneMsg{err: ferr})
	m = mm.(Model)
	if m.state != stateError {
		t.Fatalf("expected error state, got %v", m.state)
	}
	v := m.View()
	for _, want := range []string{
		"Fetch failed",
		"Candy Crush (candycrush.fullgame.guide)",
		"No mirror has a real APK file for this package.",
		"NEXT STEP",
		"Go back, search again, and pick the official app by its",
		"maker.",
		"APKPure: app not found (HTTP 404)",
		"Aptoide: returned a web page, not an APK",
	} {
		if !strings.Contains(v, want) {
			t.Errorf("fetch error view missing %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "could not fetch") {
		t.Errorf("fetch error view still shows the raw error:\n%s", v)
	}
	for _, sz := range [][2]int{{80, 24}, {80, 14}, {60, 20}, {60, 12}} {
		mm, _ = m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		vv := mm.(Model).View()
		lines := strings.Split(vv, "\n")
		if len(lines) > sz[1] {
			t.Errorf("%dx%d: %d lines:\n%s", sz[0], sz[1], len(lines), vv)
		}
		for _, l := range lines {
			if w := lipgloss.Width(l); w > sz[0] {
				t.Errorf("%dx%d: line width %d: %q", sz[0], sz[1], w, l)
			}
		}
	}
}
