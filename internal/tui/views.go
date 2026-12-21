package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"signet/internal/fetch"
	"signet/internal/scan"
)

var styleBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colLine).Padding(1, 2)

// boxFor uses tighter padding in short windows so the box stays on screen.
func (m Model) boxFor() lipgloss.Style {
	if m.height > 0 && m.height < 18 {
		return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colLine).Padding(0, 2)
	}
	return styleBox
}

// hideKicker drops the small screen label in very short windows.
func (m Model) hideKicker() bool { return m.height > 0 && m.height < 16 }

// View draws the current screen.
func (m Model) View() string {
	if !m.ready {
		return "loading…"
	}
	switch m.state {
	case stateLanding:
		return m.viewLanding()
	case statePicker:
		return m.viewPicker()
	case stateFetchInput:
		return m.viewFetchInput()
	case stateSearching:
		return m.viewSearching()
	case stateFetchResults:
		return m.viewFetchResults()
	case stateDeviceScan:
		return m.viewDeviceScan()
	case stateDevicePick:
		return m.viewDevicePick()
	case stateDeviceLoading:
		return m.viewDeviceLoading()
	case stateDeviceApps:
		return m.viewDeviceApps()
	case stateFetching:
		return m.viewFetching()
	case stateScanning:
		return m.viewScanning()
	case stateBatchInput:
		return m.viewBatchInput()
	case stateBatchRunning:
		return m.viewBatchRunning()
	case stateBatchDone:
		return m.viewBatchDone()
	case stateError:
		return m.viewError()
	default:
		return m.viewReport()
	}
}

// ── Shared building blocks ──────────────────────────────────────────

// printWidths are the display widths of the box-drawing chars used below.
func padTop(s string, width, height int) string {
	out := lipgloss.PlaceHorizontal(width, lipgloss.Center, s)
	if height > 0 {
		n := strings.Count(out, "\n") + 1
		if p := (height - n) / 4; p > 0 {
			out = strings.Repeat("\n", p) + out
		}
	}
	return out
}

// panel draws a rounded card with the title set into the top border.
func panel(title, body string, width int) string {
	if width < 28 {
		width = 28
	}
	iw := width - 4
	inner := lipgloss.NewStyle().Width(iw).Render(body)
	lines := strings.Split(strings.TrimRight(inner, "\n"), "\n")
	var b strings.Builder
	if title == "" {
		b.WriteString(styleBorder.Render("╭"+strings.Repeat("─", width-2)+"╮") + "\n")
	} else {
		dash := width - lipgloss.Width(title) - 5
		if dash < 1 {
			dash = 1
		}
		b.WriteString(styleBorder.Render("╭─ ") + styleH2.Render(title) + styleBorder.Render(" "+strings.Repeat("─", dash)+"╮") + "\n")
	}
	for _, l := range lines {
		pad := iw - lipgloss.Width(l)
		if pad < 0 {
			pad = 0
		}
		b.WriteString(styleBorder.Render("│ ") + l + strings.Repeat(" ", pad) + styleBorder.Render(" │") + "\n")
	}
	b.WriteString(styleBorder.Render("╰" + strings.Repeat("─", width-2) + "╯"))
	return b.String()
}

// cardWidth picks the panel width for a viewport of width w.
func cardWidth(w int) int {
	pw := w - 2
	if pw > 100 {
		pw = 100
	}
	if pw < 28 {
		pw = 28
	}
	return pw
}

func screenTop(kicker, title string) string {
	s := " " + styleBrandPill.Render("SIGNET") + styleFaint.Render("  /  ") + styleKicker.Render(kicker)
	if title != "" {
		s += styleFaint.Render("  ·  ") + styleMuted.Render(title)
	}
	return s
}

// ── Landing screen ──────────────────────────────────────────────────

func (m Model) viewLanding() string {
	// Short windows drop the banner rows so the menu always fits on screen.
	compact := m.height > 0 && m.height < 24
	tiny := m.height > 0 && m.height < 18

	textW := 76
	if m.width > 0 && m.width-4 < textW {
		textW = m.width - 4
	}
	if textW < 20 {
		textW = 20
	}

	var logoBlock string
	if tiny {
		logoBlock = lipgloss.NewStyle().Bold(true).Foreground(colAccent).Render("S I G N E T")
	} else {
		var logo strings.Builder
		for i, line := range logoLines {
			if i > 0 {
				logo.WriteString("\n")
			}
			st := lipgloss.NewStyle().Bold(true).Foreground(colAccent)
			if i == len(logoLines)-1 {
				st = lipgloss.NewStyle().Bold(true).Foreground(colLine)
			}
			logo.WriteString(st.Render(line))
		}
		logoBlock = logo.String()
	}
	tag := styleHero.Render(wrap("See what an Android app really does — before you install it.", textW))

	menuW := 68
	if m.width > 0 && m.width-2 < menuW {
		menuW = m.width - 2
	}
	var items strings.Builder
	for i, it := range landingItems {
		num := fmt.Sprintf("%d", i+1)
		if i == m.landingIdx {
			items.WriteString(styleBrand.Render("▌ ") + styleTabActive.Render(num) + " " + styleBrand.Render(it.title) + "\n")
			if !compact {
				items.WriteString("      " + styleMuted.Render(it.desc) + "\n")
			}
		} else {
			items.WriteString("  " + styleFaint.Render(" "+num+" ") + " " + styleKey.Render(it.title) + "\n")
			if !compact {
				items.WriteString("      " + styleFaint.Render(it.desc) + "\n")
			}
		}
		if i < len(landingItems)-1 && !compact {
			items.WriteString("\n")
		}
	}
	menu := panel("", strings.TrimRight(items.String(), "\n"), menuW)

	var foot string
	if compact {
		foot = styleKey.Render("↑/↓") + styleFooter.Render(" move  ") +
			styleKey.Render("enter") + styleFooter.Render(" choose  ") +
			styleKey.Render("1-5") + styleFooter.Render(" jump  ") +
			styleKey.Render("q") + styleFooter.Render(" quit")
	} else {
		foot = styleKey.Render("↑/↓") + styleFooter.Render(" move  ") +
			styleKey.Render("enter") + styleFooter.Render(" choose  ") +
			styleKey.Render("1-5") + styleFooter.Render(" jump  ") +
			styleKey.Render("f") + styleFooter.Render(" fetch  ") +
			styleKey.Render("d") + styleFooter.Render(" phone  ") +
			styleKey.Render("b") + styleFooter.Render(" batch  ") +
			styleKey.Render("q") + styleFooter.Render(" quit")
	}

	if compact {
		joined := lipgloss.JoinVertical(lipgloss.Center, logoBlock, tag, menu, foot)
		return padTop(joined, m.width, m.height)
	}
	var feats []string
	for _, f := range []string{"PERMISSIONS", "TRACKERS", "NETWORK", "SIGNER", "RISK SCORE"} {
		feats = append(feats, styleKicker.Render(f))
	}
	featLine := strings.Join(feats, styleFaint.Render("  ·  "))
	desc := styleMuted.Render(wrap("Signet reads an .apk file and scores its privacy risk.\nStatic only: the app is never installed or run.", textW))
	joined := lipgloss.JoinVertical(lipgloss.Center, logoBlock, tag, featLine, desc, menu, foot)
	return padTop(joined, m.width, m.height)
}

// ── Picker ──────────────────────────────────────────────────────────

func (m Model) viewPicker() string {
	head := screenTop("SCAN AN APK FILE", "")
	cwd := m.picker.CurrentDirectory
	if cwd == "" {
		cwd = "."
	}
	sub := " " + styleMuted.Render("Choose an APK file to scan. Folders are entered with enter; .apk files are scanned.") +
		"\n " + styleFaint.Render("Folder: ") + styleTitle.Render(cwd)
	list := lipgloss.NewStyle().Padding(0, 1).Render(
		panel("", strings.TrimRight(m.picker.View(), "\n"), cardWidth(m.width-6)))
	foot := " " + styleKey.Render("enter") + styleFooter.Render(" open or scan  ") +
		styleKey.Render("↑/↓") + styleFooter.Render(" move  ") +
		styleKey.Render("backspace") + styleFooter.Render(" up a folder  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("f") + styleFooter.Render(" fetch  ") +
		styleKey.Render("d") + styleFooter.Render(" phone  ") +
		styleKey.Render("q") + styleFooter.Render(" quit")
	return head + "\n" + sub + "\n\n" + list + "\n\n" + foot
}

// ── Fetch input / search / results ──────────────────────────────────

func (m Model) viewFetchInput() string {
	head := screenTop("FETCH AN APP", "")
	subW := m.width - 3
	if subW < 20 {
		subW = 20
	}
	sub := indent(wrapTrim("Type an app name to search Aptoide, like moviebox. Or type a full package name to fetch it directly, like com.whatsapp.", subW), " ")
	field := panel("APP NAME OR PACKAGE",
		m.input.View()+"\n\n"+styleFaint.Render("Package: com.whatsapp   ·   App name: whatsapp"), minInt(m.width-2, 72))
	stat := ""
	if m.status != "" {
		st := styleOk
		if m.statusErr {
			st = styleHigh
		}
		stat = "\n" + lipgloss.NewStyle().Padding(0, 1).Render(st.Render(m.status))
	}
	foot := " " + styleKey.Render("enter") + styleFooter.Render(" fetch or search  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
	return head + "\n" + sub + stat + "\n" + " " + lipgloss.NewStyle().Padding(0, 0).Render(field) + "\n\n" + foot
}

func (m Model) viewSearching() string {
	body := m.spinner.View() + " " + styleTitle.Render("Searching Aptoide for \""+m.searchQuery+"\"") + "\n\n" +
		styleMuted.Render("Looking for app names that match. This asks the Aptoide search service.")
	box := m.boxFor().Render(body + "\n\n" + styleKey.Render("esc") + styleFooter.Render(" back"))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewFetchResults() string {
	title := fmt.Sprintf("Aptoide matches for \"%s\"", m.resultQuery)
	var b strings.Builder
	b.WriteString(styleH2.Render(title) + "\n\n")
	window := 8
	if m.height > 0 {
		window = clampInt(m.height-12, 2, 8)
		if m.height < 12 {
			window = 1
		}
	}
	start := 0
	if m.resultIdx >= window {
		start = m.resultIdx - window + 1
	}
	end := start + window
	if end > len(m.results) {
		end = len(m.results)
	}
	for i := start; i < end; i++ {
		app := m.results[i]
		meta := app.Package
		if app.Version != "" {
			meta += "  ·  v" + app.Version
		}
		if i == m.resultIdx {
			b.WriteString(styleBrand.Render("▌ ") + styleBrand.Render(clip(app.Name, 36)) + styleFaint.Render("  "+clip(meta, 46)) + "\n")
		} else {
			b.WriteString("  " + styleMuted.Render(clip(app.Name, 36)) + styleFaint.Render("  "+clip(meta, 46)) + "\n")
		}
	}
	if len(m.results) > window {
		b.WriteString("\n" + styleFaint.Render(fmt.Sprintf("  showing matches %d-%d of %d", start+1, end, len(m.results))))
	}
	foot := fmt.Sprintf("  match %d of %d", m.resultIdx+1, len(m.results))
	stat := ""
	if m.status != "" {
		st := styleOk
		if m.statusErr {
			st = styleHigh
		}
		stat = "\n" + st.Render(m.status)
	}
	head := styleKicker.Render("APTOIDE") + styleFaint.Render("  /  ") + styleMuted.Render("pick the app to scan") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	body := head + b.String() + "\n" + styleMuted.Render(foot) + stat + "\n\n" +
		styleKey.Render("↑/↓") + styleFooter.Render(" select  ") +
		styleKey.Render("enter") + styleFooter.Render(" fetch and scan  ") +
		styleKey.Render("esc") + styleFooter.Render(" back to the name  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
	box := m.boxFor().Render(body)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// ── Phone screens ───────────────────────────────────────────────────

func (m Model) deviceLoadingView(title, hint string) string {
	body := m.spinner.View() + " " + styleTitle.Render(title) + "\n\n" + styleMuted.Render(hint)
	box := m.boxFor().Render(body + "\n\n" + styleKey.Render("esc") + styleFooter.Render(" back"))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewDeviceScan() string {
	return m.deviceLoadingView("Looking for phones", "Asking adb which phones and emulators are connected.")
}

func (m Model) viewDevicePick() string {
	var b strings.Builder
	b.WriteString(styleTitle.Render(fmt.Sprintf("Choose a phone (%d)", len(m.devices))) + "\n\n")
	for i, d := range m.devices {
		if i == m.devicePickIdx {
			b.WriteString(styleBrand.Render("▌ ") + styleBrand.Render(d.Serial) + "\n")
		} else {
			b.WriteString("  " + styleMuted.Render(d.Serial) + "\n")
		}
	}
	if m.deviceNote != "" {
		b.WriteString("\n" + styleMed.Render(m.deviceNote) + "\n")
	}
	b.WriteString("\n" + styleMuted.Render(fmt.Sprintf("phone %d of %d", m.devicePickIdx+1, len(m.devices))))
	keys := styleKey.Render("↑/↓") + styleFooter.Render(" select  ") +
		styleKey.Render("enter") + styleFooter.Render(" use this phone  ") +
		styleKey.Render("r") + styleFooter.Render(" reload  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
	head := styleKicker.Render("PHONE APPS") + styleFaint.Render("  /  ") + styleMuted.Render("choose a device") + "\n\n"
	if m.hideKicker() || m.height > 0 && m.height < 14 {
		head = ""
	}
	box := m.boxFor().Render(head + b.String() + "\n\n" + keys)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewDeviceLoading() string {
	title := "Listing apps on the phone"
	if m.deviceSerial != "" {
		title = "Listing apps on " + m.deviceSerial
	}
	return m.deviceLoadingView(title, "Asking the connected phone (adb) for the apps you installed.\nSystem apps are hidden.")
}

func (m Model) viewDeviceApps() string {
	if fetch.IsADBMissing(m.deviceErr) {
		return m.viewADBMissing()
	}
	if m.deviceErr != nil {
		body := styleHigh.Render("Could not list apps on the phone") + "\n\n" +
			lipgloss.NewStyle().Width(64).Render(m.deviceErr.Error()) + "\n\n" +
			styleMuted.Render("Connect a phone with USB debugging on and accept the prompt on the phone.")
		foot := "\n\n" + styleKey.Render("r") + styleFooter.Render(" try again  ") +
			styleKey.Render("esc") + styleFooter.Render(" menu  ") +
			styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
		head := styleKicker.Render("PHONE APPS") + "\n\n"
		if m.hideKicker() {
			head = ""
		}
		box := m.boxFor().Render(head + body + foot)
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
	}

	var b strings.Builder
	b.WriteString(styleTitle.Render(fmt.Sprintf("Apps on the phone (%d)", len(m.deviceApps))) + "\n")
	if m.deviceSerial != "" && (m.height == 0 || m.height >= 12) {
		b.WriteString(styleFaint.Render("Phone: "+m.deviceSerial) + "\n")
	}
	b.WriteString("\n")
	if len(m.deviceApps) == 0 {
		b.WriteString(styleMuted.Render("No third-party apps found on the connected phone.") + "\n\n" +
			styleFaint.Render("Only apps you installed are listed. System apps are hidden."))
	} else {
		window := 10
		if m.height > 0 {
			window = clampInt(m.height-12, 2, 10)
		}
		start := 0
		if m.deviceIdx >= window {
			start = m.deviceIdx - window + 1
		}
		end := start + window
		if end > len(m.deviceApps) {
			end = len(m.deviceApps)
		}
		for i := start; i < end; i++ {
			pkg := m.deviceApps[i].Package
			if i == m.deviceIdx {
				b.WriteString(styleBrand.Render("▌ ") + styleBrand.Render(pkg) + "\n")
			} else {
				b.WriteString("  " + styleMuted.Render(pkg) + "\n")
			}
		}
		if len(m.deviceApps) > window {
			b.WriteString("\n" + styleFaint.Render(fmt.Sprintf("showing apps %d-%d of %d", start+1, end, len(m.deviceApps))))
		}
		b.WriteString("\n" + styleMuted.Render(fmt.Sprintf("app %d of %d", m.deviceIdx+1, len(m.deviceApps))))
	}
	stat := ""
	if m.status != "" {
		st := styleOk
		if m.statusErr {
			st = styleHigh
		}
		stat = "\n" + st.Render(m.status)
	}
	keys := styleKey.Render("↑/↓") + styleFooter.Render(" select  ") +
		styleKey.Render("enter") + styleFooter.Render(" pull and scan  ") +
		styleKey.Render("r") + styleFooter.Render(" reload  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
	head := styleKicker.Render("PHONE APPS") + styleFaint.Render("  /  ") + styleMuted.Render("pick an app") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	box := m.boxFor().Render(head + b.String() + stat + "\n\n" + keys)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// ── Batch screens ───────────────────────────────────────────────────

func (m Model) viewBatchInput() string {
	head := screenTop("BATCH SCAN", "")
	subW := m.width - 3
	if subW < 20 {
		subW = 20
	}
	sub := indent(wrapTrim("Scan a list of apps in one run. Type the path to a targets list file: one package name or app name per line. Output goes to out/.", subW), " ")
	field := panel("LIST FILE",
		m.batchInput.View()+"\n\n"+styleFaint.Render("Example: samples/nigeria-loan-apps-2026.txt"), minInt(m.width-2, 72))
	stat := ""
	if m.status != "" {
		st := styleOk
		if m.statusErr {
			st = styleHigh
		}
		stat = "\n" + lipgloss.NewStyle().Padding(0, 1).Render(st.Render(m.status))
	}
	foot := " " + styleKey.Render("enter") + styleFooter.Render(" start the batch  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")
	return head + "\n" + sub + stat + "\n" + " " + lipgloss.NewStyle().Padding(0, 0).Render(field) + "\n\n" + foot
}

// batchLinesView shows the last few status lines of the batch run.
func (m Model) batchLinesView(max int) string {
	if max < 1 {
		max = 1
	}
	width := 86
	if m.width > 0 && m.width-12 < width {
		width = maxInt(24, m.width-12)
	}
	lines := m.batchLines
	start := 0
	if len(lines) > max {
		start = len(lines) - max
	}
	var b strings.Builder
	for i := start; i < len(lines); i++ {
		if i > start {
			b.WriteString("\n")
		}
		b.WriteString(clip(lines[i], width))
	}
	if len(lines) > max {
		b.WriteString("\n" + styleFaint.Render(fmt.Sprintf("showing the last %d of %d lines", max, len(lines))))
	}
	return b.String()
}

func (m Model) viewBatchRunning() string {
	title := "Batch scan: " + filepath.Base(m.batchPath)
	hint := "Each app is fetched, scanned and saved in out/. This can take a few minutes."
	if m.batchStopping {
		title = "Stopping batch scan"
		hint = "Stopping the run. Apps that already finished are kept."
	}
	rows := 8
	if m.height > 0 {
		rows = clampInt(m.height-18, 2, 8)
	}
	body := m.spinner.View() + " " + styleHero.Render(title) + "\n" + styleMuted.Render(hint)
	if len(m.batchLines) > 0 {
		body += "\n\n" + m.batchLinesView(rows)
	}
	head := styleKicker.Render("BATCH") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	box := m.boxFor().Render(head + body + "\n\n" + styleKey.Render("esc") + styleFooter.Render(" cancel"))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewBatchDone() string {
	head := screenTop("BATCH SCAN", filepath.Base(m.batchPath))
	var b strings.Builder
	if m.batchSummary != nil {
		c := m.batchSummary.Counts
		b.WriteString(styleTitle.Render("Batch finished") + "\n\n")
		b.WriteString(fmt.Sprintf("%d targets: %d ok, %d needs review, %d failed.\n", m.batchSummary.SampleSize, c.OK, c.NeedsReview, c.Failed))
		outDir := m.batchOutDir
		if outDir == "" {
			outDir = "out"
		}
		b.WriteString(styleFaint.Render("Open "+outDir+"/index.html in a browser to see the table and score bands.") + "\n")
		b.WriteString(styleFaint.Render("Full rows: "+outDir+"/summary.json") + "\n")
	}
	if m.status != "" {
		b.WriteString("\n" + styleMed.Render(m.status) + "\n")
	}
	if len(m.batchLines) > 0 {
		rows := 10
		if m.height > 0 {
			rows = clampInt(m.height-22, 2, 10)
		}
		b.WriteString("\n" + m.batchLinesView(rows) + "\n")
	}
	foot := "\n\n" + styleKey.Render("enter") + styleFooter.Render(" menu  ") +
		styleKey.Render("q") + styleFooter.Render(" quit")
	box := m.boxFor().Render(strings.TrimRight(b.String(), "\n") + foot)
	return head + "\n" + box
}

// ── Working screens ─────────────────────────────────────────────────

func (m Model) viewFetching() string {
	title := "Fetching " + m.fetchPkg
	if m.cancelling {
		title = "Cancelling fetch " + m.fetchPkg
	}
	hint := "Trying a connected phone first (adb), then APKPure and Aptoide.\nThe APK is checked, saved here, and scanned next."
	if m.fetchSource == fetch.SourceDevice {
		hint = "Pulling the installed copy from the phone with adb.\nThe APK is checked, saved here, and scanned next."
	}
	body := m.spinner.View() + " " + styleHero.Render(title) + "\n\n" +
		m.progressView() + "\n\n" +
		styleMuted.Render(hint)
	if m.cancelling {
		body += "\n\n" + styleMuted.Render("Stopping the download and removing the partial file…")
	}
	head := styleKicker.Render("FETCHING") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	box := m.boxFor().Render(head + body + "\n\n" + styleKey.Render("esc") + styleFooter.Render(" cancel"))
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// progressView draws the download progress bar and byte counts.
func (m Model) progressView() string {
	const width = 36
	if m.fetchTotal > 0 {
		done, total := m.fetchDone, m.fetchTotal
		if done < 0 {
			done = 0
		}
		if done > total {
			done = total
		}
		frac := float64(done) / float64(total)
		filled := int(frac * width)
		if filled > width {
			filled = width
		}
		bar := styleBrand.Render(strings.Repeat("█", filled)) + styleFaint.Render(strings.Repeat("░", width-filled))
		return bar + " " + styleTitle.Render(fmt.Sprintf("%3.0f%%", frac*100)) + "\n" +
			styleMuted.Render(fmt.Sprintf("%.1f of %.1f MB", mbytes(done), mbytes(total)))
	}
	bar := styleFaint.Render(strings.Repeat("░", width))
	hint := "Waiting for data…"
	if m.fetchDone > 0 {
		hint = fmt.Sprintf("%.1f MB downloaded", mbytes(m.fetchDone))
	}
	return bar + " " + styleMuted.Render(hint) + "\n" +
		styleMuted.Render("The download size is not known yet. A phone pull shows no progress.")
}

func mbytes(n int64) float64 {
	return float64(n) / (1 << 20)
}

func (m Model) viewScanning() string {
	name := filepath.Base(m.scanPath)
	body := m.spinner.View() + " " + styleHero.Render("Scanning "+name) + "\n\n" +
		styleMuted.Render("Reading the manifest, permissions and DEX strings.\nThe app is not installed or run.")
	head := styleKicker.Render("SCANNING") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	box := m.boxFor().Render(head + body)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewError() string {
	if m.errTitle == "Fetch failed" {
		return m.viewFetchError()
	}
	msg := ""
	if m.err != nil {
		msg = m.err.Error()
	}
	title := m.errTitle
	if title == "" {
		title = "Scan failed"
	}
	inner := 60
	if m.width > 0 && m.width-8 < inner {
		inner = maxInt(24, m.width-8)
	}
	body := styleHigh.Render(title) + "\n\n" +
		lipgloss.NewStyle().Width(inner).Render(msg) + "\n\n" +
		styleMuted.Render("Press any key to go back to the menu, or q to quit.")
	box := m.boxFor().Render(body)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// fetchAttemptText turns one raw fetch error into a short plain line.
func fetchAttemptText(a fetch.Attempt) string {
	label := a.Source
	switch a.Source {
	case fetch.SourceDevice:
		label = "Phone"
	case fetch.SourceAPKPure:
		label = "APKPure"
	case fetch.SourceAptoide:
		label = "Aptoide"
	case "":
		// A single-source error (not from auto fetch): keep its own words.
		return "Download: " + strings.Join(strings.Fields(a.Err.Error()), " ")
	}
	low := strings.ToLower(a.Err.Error())
	detail := ""
	switch {
	case strings.Contains(low, "adb is not installed"):
		detail = "skipped, adb is not installed"
	case strings.Contains(low, "not installed on the device"):
		detail = "app is not installed on this phone"
	case strings.Contains(low, "http 404") || strings.Contains(low, "was not found on apkpure"):
		detail = "app not found (HTTP 404)"
	case strings.Contains(low, "was not found on aptoide"):
		detail = "app not found on Aptoide"
	case strings.Contains(low, "not an apk file"):
		detail = "returned a web page, not an APK"
	case strings.Contains(low, "web page"):
		detail = "returned a web page, not an APK"
	case strings.Contains(low, "zip file with no apk") || strings.Contains(low, "not a valid apk") || strings.Contains(low, "no androidmanifest"):
		detail = "download was not a valid APK"
	case strings.Contains(low, "is for package"):
		detail = "sent an APK for a different app"
	case strings.Contains(low, "download failed") || strings.Contains(low, "search failed") || strings.Contains(low, "timeout") || strings.Contains(low, "deadline") || strings.Contains(low, "connection") || strings.Contains(low, "no such host"):
		detail = "could not connect"
	default:
		return label + ": " + strings.Join(strings.Fields(a.Err.Error()), " ")
	}
	return label + ": " + detail
}

// fetchFailSummary says in plain words why a fetch failed and one next step.
func fetchFailSummary(attempts []fetch.Attempt) (reason, next string) {
	var notAPK, wrongFile, notFound, network, other, phoneOnly bool
	for _, a := range attempts {
		low := strings.ToLower(a.Err.Error())
		switch {
		case strings.Contains(low, "adb is not installed"):
			// The phone was not tried at all, so it says nothing about the app.
		case strings.Contains(low, "not installed on the device"):
			phoneOnly = true
		case strings.Contains(low, "not an apk file") || strings.Contains(low, "web page") ||
			strings.Contains(low, "zip file with no apk") || strings.Contains(low, "not a valid apk") ||
			strings.Contains(low, "no androidmanifest"):
			notAPK = true
		case strings.Contains(low, "is for package"):
			wrongFile = true
		case strings.Contains(low, "http 404") || strings.Contains(low, "was not found on apkpure") || strings.Contains(low, "was not found on aptoide"):
			notFound = true
		case strings.Contains(low, "download failed") || strings.Contains(low, "search failed") || strings.Contains(low, "timeout") ||
			strings.Contains(low, "deadline") || strings.Contains(low, "connection") || strings.Contains(low, "no such host"):
			network = true
		default:
			other = true
		}
	}
	switch {
	case wrongFile:
		return "A mirror sent an APK for a different app.",
			"Go back, search again, and pick the official app by its maker."
	case notAPK:
		return "No mirror has a real APK file for this package. It may be an unofficial copy or a removed app.",
			"Go back, search again, and pick the official app by its maker."
	case notFound:
		return "This package was not found on the mirrors.",
			"Go back, search again, and pick the official app by its maker."
	case network && !other:
		return "Signet could not reach the mirrors.",
			"Check your internet connection, then try again."
	case phoneOnly && !other && !network:
		return "This app is not installed on the phone.",
			"Install it from the Play Store on the phone, then fetch it again."
	default:
		return "The download did not finish. The details below may help.",
			"Press any key to go back to the menu and try again."
	}
}

// viewFetchError shows which app failed, why, and one simple next step.
func (m Model) viewFetchError() string {
	attempts := []fetch.Attempt{}
	var fe *fetch.FetchError
	if errors.As(m.err, &fe) {
		attempts = fe.Attempts
	} else if m.err != nil {
		attempts = []fetch.Attempt{{Source: "", Err: m.err}}
	}
	inner := 60
	if m.width > 0 && m.width-8 < inner {
		inner = maxInt(24, m.width-8)
	}
	wrapStyle := lipgloss.NewStyle().Width(inner)
	muted := lipgloss.NewStyle().Foreground(colMuted)

	app := m.fetchPkg
	if m.fetchName != "" && !strings.EqualFold(m.fetchName, m.fetchPkg) {
		app = m.fetchName + " (" + m.fetchPkg + ")"
	}
	if app == "" {
		app = "unknown app"
	}
	reason, next := fetchFailSummary(attempts)

	var b strings.Builder
	b.WriteString(styleHigh.Render("Fetch failed") + "\n\n")
	if m.height > 0 && m.height < 24 {
		// Compact layout for short windows: one label per line, no blank gaps.
		boldWrap := lipgloss.NewStyle().Bold(true).Width(inner)
		b.WriteString(boldWrap.Render("App: "+app) + "\n")
		b.WriteString(wrapStyle.Render("Why: "+reason) + "\n")
		b.WriteString(boldWrap.Render("Next step: "+next) + "\n\n")
	} else {
		b.WriteString(styleKicker.Render("APP") + "\n" + wrapStyle.Render(app) + "\n\n")
		b.WriteString(styleKicker.Render("WHY") + "\n" + wrapStyle.Render(reason) + "\n\n")
		nextStyle := lipgloss.NewStyle().Bold(true).Width(inner)
		b.WriteString(styleKicker.Render("NEXT STEP") + "\n" + nextStyle.Render(next) + "\n\n")
		var lines []string
		for _, a := range attempts {
			lines = append(lines, muted.Render(clip(fetchAttemptText(a), inner)))
		}
		if len(lines) > 0 {
			b.WriteString(styleKicker.Render("WHAT SIGNET TRIED") + "\n" + strings.Join(lines, "\n") + "\n\n")
		}
	}
	b.WriteString(styleMuted.Render("Press any key to go back to the menu, or q to quit."))
	box := m.boxFor().Render(b.String())
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// viewADBMissing explains that the phone tool (adb) is not installed and
// how to fix it, instead of asking the user to connect a phone.
func (m Model) viewADBMissing() string {
	inner := 64
	if m.width > 0 && m.width-8 < inner {
		inner = maxInt(24, m.width-8)
	}
	wrapStyle := lipgloss.NewStyle().Width(inner)
	head := styleKicker.Render("PHONE APPS") + "\n\n"
	if m.hideKicker() {
		head = ""
	}
	foot := styleKey.Render("r") + styleFooter.Render(" try again  ") +
		styleKey.Render("esc") + styleFooter.Render(" menu  ") +
		styleKey.Render("ctrl+c") + styleFooter.Render(" quit")

	var body string
	if m.height > 0 && m.height < 18 {
		// Compact layout for short windows.
		body = styleHigh.Render("adb is missing") + "\n" +
			wrapStyle.Render("Signet needs adb (Android platform-tools) to talk to a phone.") + "\n" +
			"To fix it:\n" +
			"1. Install Android platform-tools from Google.\n" +
			"2. Add its folder to your PATH.\n" +
			"3. Open a new cmd window, then press r."
		return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, m.boxFor().Render(head+body+"\n\n"+foot))
	}

	body = styleHigh.Render("adb is missing") + "\n\n" +
		wrapStyle.Render("Signet uses adb to talk to a phone. adb is part of Android platform-tools from Google. It is not installed on this computer.") + "\n\n" +
		styleKicker.Render("HOW TO FIX IT") + "\n" +
		"1. Install Android platform-tools from Google.\n" +
		"2. Add the platform-tools folder to your PATH.\n" +
		"3. Open a new cmd window, then press r to try again.\n\n" +
		styleMuted.Render("No phone needs to be connected to do steps 1 and 2.") + "\n\n" +
		foot
	box := m.boxFor().Render(head + body)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

// ── Report ──────────────────────────────────────────────────────────

func (m Model) viewReport() string {
	r := m.rep
	badge := riskBadge(r.Risk.Level, r.Risk.Score)
	nameW := m.width - 2 - 8 - 1 - lipgloss.Width(badge) - 1
	if nameW < 10 {
		nameW = 10
	}
	left := styleBrandPill.Render("SIGNET") + " " + styleTitle.Render(clip(r.FileName, nameW))
	pad := m.width - lipgloss.Width(left) - lipgloss.Width(badge) - 2
	if pad < 1 {
		pad = 1
	}
	header := lipgloss.NewStyle().Padding(0, 1).Render(left + strings.Repeat(" ", pad) + badge)

	// Tabs shrink on narrow windows: first drop the counts, then use short names.
	buildTabs := func(names []string, counts, pad bool) string {
		var tabs []string
		for i, name := range names {
			label := name
			if counts {
				switch i {
				case 1:
					label = fmt.Sprintf("%s %d", name, len(r.Permissions))
				case 2:
					label = fmt.Sprintf("%s %d", name, len(r.Trackers))
				case 3:
					label = fmt.Sprintf("%s %d", name, len(r.Domains))
				}
			}
			if i == m.tab {
				st := styleTabActive
				if !pad {
					st = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#2743E3"))
				}
				tabs = append(tabs, st.Render(label))
			} else if pad {
				tabs = append(tabs, styleTab.Render(label))
			} else {
				tabs = append(tabs, styleMuted.Render(label))
			}
		}
		return lipgloss.NewStyle().Padding(0, 1).Render(strings.Join(tabs, " "))
	}
	tabBar := buildTabs(tabNames, true, true)
	if lipgloss.Width(tabBar) > m.width-2 {
		tabBar = buildTabs(tabNames, false, false)
	}
	if lipgloss.Width(tabBar) > m.width-2 {
		tabBar = buildTabs([]string{"Overview", "Perms", "Trackers", "Net", "Manifest", "JSON"}, false, false)
	}

	var body string
	if m.showHelp {
		body = lipgloss.NewStyle().Padding(0, 1).Render(helpView())
	} else {
		body = lipgloss.NewStyle().Padding(0, 1).Render(m.vp.View())
	}

	status := " "
	if m.status != "" {
		st := styleOk
		if m.statusErr {
			st = styleHigh
		}
		status = lipgloss.NewStyle().Padding(0, 1).Width(m.width - 2).Render(st.Render(m.status))
	}
	scroll := ""
	if !m.showHelp {
		total := m.vp.TotalLineCount()
		if total > m.vp.Height {
			pct := int(m.vp.ScrollPercent()*100 + 0.5)
			if pct < 0 {
				pct = 0
			}
			if pct > 100 {
				pct = 100
			}
			scroll = styleBrand.Render(fmt.Sprintf("%d%%", pct))
		}
	}
	full := styleKey.Render("1-6") + styleFooter.Render(" tabs  ") +
		styleKey.Render("tab") + styleFooter.Render(" next  ") +
		styleKey.Render("j/k") + styleFooter.Render(" scroll  ") +
		styleKey.Render("e") + styleFooter.Render(" json  ") +
		styleKey.Render("w") + styleFooter.Render(" html  ") +
		styleKey.Render("s") + styleFooter.Render(" menu  ") +
		styleKey.Render("?") + styleFooter.Render(" help  ") +
		styleKey.Render("q") + styleFooter.Render(" quit")
	medium := styleKey.Render("j/k") + styleFooter.Render(" scroll  ") +
		styleKey.Render("s") + styleFooter.Render(" menu  ") +
		styleKey.Render("?") + styleFooter.Render(" help  ") +
		styleKey.Render("q") + styleFooter.Render(" quit")
	short := styleKey.Render("j/k") + styleFooter.Render(" scroll  ") +
		styleKey.Render("q") + styleFooter.Render(" quit")
	hints := full
	for _, cand := range []string{full, medium, short} {
		w := lipgloss.Width(cand) + 2
		if scroll != "" {
			w += lipgloss.Width(scroll) + 2
		}
		if w <= m.width {
			hints = cand
			break
		}
	}
	foot := lipgloss.NewStyle().Padding(0, 1).Render(hints + "  " + scroll)
	return header + "\n" + tabBar + "\n" + body + "\n" + status + "\n" + foot
}

func helpView() string {
	lines := []string{
		styleH2.Render("Keys") + "\n",
		"  " + styleKey.Render("1 – 6") + styleMuted.Render("            jump to a tab"),
		"  " + styleKey.Render("tab / → / l") + styleMuted.Render("      next tab"),
		"  " + styleKey.Render("shift+tab / ← / h") + styleMuted.Render("  previous tab"),
		"  " + styleKey.Render("j / k, ↑ / ↓") + styleMuted.Render("     scroll one line"),
		"  " + styleKey.Render("d / u") + styleMuted.Render("            half page down / up"),
		"  " + styleKey.Render("pgdn / pgup") + styleMuted.Render("      full page down / up"),
		"  " + styleKey.Render("e") + styleMuted.Render("                export the JSON report to the current folder"),
		"  " + styleKey.Render("w") + styleMuted.Render("                write a self-contained HTML report to the current folder"),
		"  " + styleKey.Render("s") + styleMuted.Render("                back to the main menu"),
		"  " + styleKey.Render("?") + styleMuted.Render("                close this help"),
		"  " + styleKey.Render("q") + styleMuted.Render("                quit"),
		"",
		styleFaint.Render("  Static analysis only. The app is read, never installed or run."),
		styleFaint.Render("  A low score is not a guarantee: hidden behaviour needs a sandbox to see."),
	}
	return strings.Join(lines, "\n")
}

// ── Report renderers ────────────────────────────────────────────────

func riskMeter(score int, level string, width int) string {
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	col := colOk
	switch level {
	case "Moderate":
		col = colLow
	case "High":
		col = colMed
	case "Critical":
		col = colHigh
	}
	filled := score * width / 100
	bar := lipgloss.NewStyle().Foreground(col).Render(strings.Repeat("█", filled)) +
		styleFaint.Render(strings.Repeat("░", width-filled))
	label := lipgloss.NewStyle().Bold(true).Foreground(col).Render(strings.ToUpper(level) + " RISK")
	return bar + "  " + label + "  " + styleHero.Render(fmt.Sprintf("%d/100", score))
}

func renderOverview(r *scan.Report, w int) string {
	pw := cardWidth(w)
	iw := pw - 4
	textW := iw - 2
	var b strings.Builder

	// Hero card: what app this is and how risky it looks.
	name := r.App.Label
	if name == "" {
		name = r.App.Package
	}
	meta := r.App.Package
	if r.App.VersionName != "" {
		meta += "  ·  v" + r.App.VersionName
	}
	meta += fmt.Sprintf("  ·  %.1f MB", float64(r.SizeBytes)/(1<<20))
	barW := iw - 34
	if barW > 36 {
		barW = 36
	}
	if barW < 10 {
		barW = 10
	}
	hero := lipgloss.NewStyle().Bold(true).Foreground(colAccent).Render(name) + "\n" +
		styleFaint.Render(clip(meta, textW)) + "\n\n" +
		riskMeter(r.Risk.Score, r.Risk.Level, barW) + "\n\n" +
		wrap(r.Risk.Summary, textW)
	b.WriteString(panel("", hero, pw) + "\n")

	// At a glance: the main numbers side by side.
	danger := 0
	for _, p := range r.Permissions {
		if p.Dangerous {
			danger++
		}
	}
	signerVal := "none"
	if r.Signer != nil {
		signerVal = "present"
	}
	cells := [][2]string{
		{"Sensitive permissions", fmt.Sprintf("%d of %d", danger, len(r.Permissions))},
		{"Trackers", fmt.Sprintf("%d", len(r.Trackers))},
		{"Servers", fmt.Sprintf("%d", len(r.Domains))},
		{"Unencrypted URLs", fmt.Sprintf("%d", len(r.CleartextURLs))},
		{"Exported components", fmt.Sprintf("%d", len(r.App.Exported))},
		{"Signer", signerVal},
	}
	var glance strings.Builder
	if iw < 78 {
		for i, c := range cells {
			if i > 0 {
				glance.WriteString("\n")
			}
			glance.WriteString(factCell(c, iw))
		}
	} else {
		colW := iw / 2
		for i := 0; i < len(cells); i += 2 {
			row := factCell(cells[i], colW)
			if i+1 < len(cells) {
				row += factCell(cells[i+1], iw-colW)
			}
			if i > 0 {
				glance.WriteString("\n")
			}
			glance.WriteString(row)
		}
	}
	b.WriteString(panel("At a glance", strings.TrimRight(glance.String(), "\n"), pw) + "\n\n")

	// Signer card.
	b.WriteString(panel("Signer", renderSignerBody(r, iw), pw) + "\n\n")

	// Findings card.
	var fb strings.Builder
	if len(r.Findings) == 0 {
		fb.WriteString(styleOk.Render("No risky signs found."))
	}
	for i, f := range r.Findings {
		if i > 0 {
			fb.WriteString("\n\n")
		}
		fb.WriteString(sevBadge(f.Severity) + " " + styleTitle.Render(f.Title) + "\n")
		fb.WriteString(indent(wrap(f.Detail, iw-10), "       ") + "\n")
		for _, ev := range f.Evidence {
			line := "↳ " + ev.File + ": " + ev.Snippet
			fb.WriteString(styleFaint.Render(indent(wrap(line, iw-10), "       ")))
		}
	}
	b.WriteString(panel(fmt.Sprintf("Findings (%d)", len(r.Findings)), strings.TrimRight(fb.String(), "\n"), pw) + "\n\n")

	// Score breakdown with bars.
	maxPts := 1
	for _, p := range r.Risk.Breakdown {
		if p.Points > maxPts {
			maxPts = p.Points
		}
	}
	var sb strings.Builder
	if len(r.Risk.Breakdown) == 0 {
		sb.WriteString(styleMuted.Render("No points: no findings and no sensitive permissions."))
	} else {
		total := 0
		for _, p := range r.Risk.Breakdown {
			total += p.Points
			col := colLow
			if p.Points >= 18 {
				col = colHigh
			} else if p.Points >= 8 {
				col = colMed
			}
			bw := 20
			if p.Points*pw/100 > 0 {
				bw = p.Points*20/maxPts + 1
			}
			bar := lipgloss.NewStyle().Foreground(col).Render(strings.Repeat("█", bw))
			sb.WriteString(fmt.Sprintf("%-4s ", fmt.Sprintf("+%d", p.Points)) +
				styleTitle.Render(padRight(bar, 23)) + styleMuted.Render(clip(p.Label, iw-30)) + "\n")
		}
		sum := fmt.Sprintf("Total %d of 100", total)
		if total > r.Risk.Score {
			sum = fmt.Sprintf("Total %d, capped at %d", total, r.Risk.Score)
		}
		sb.WriteString(styleFaint.Render(sum))
	}
	b.WriteString(panel("Score breakdown", strings.TrimRight(sb.String(), "\n"), pw) + "\n\n")

	// Scan facts.
	facts := []string{
		fmt.Sprintf("File      %s (%.1f MB)", r.FileName, float64(r.SizeBytes)/(1<<20)),
		fmt.Sprintf("SHA-256   %s", r.SHA256),
		fmt.Sprintf("Scanned   %s  in %d ms", r.ScannedAt.Local().Format("2006-01-02 15:04"), r.Stats.ScanMillis),
		fmt.Sprintf("Code      %d DEX files, %d native libs, %d split APKs, %d URLs found", r.Stats.DEXFiles, r.Stats.NativeFiles, r.Stats.SplitAPKs, r.Stats.URLs),
	}
	var fb2 strings.Builder
	for i, f := range facts {
		if i == 1 && iw < 76 {
			// The 64-char hash does not fit beside its label at 80 columns.
			fb2.WriteString("\n" + styleMuted.Render(wrap(f, iw-2)))
			continue
		}
		if i > 0 {
			fb2.WriteString("\n")
		}
		fb2.WriteString(styleMuted.Render(wrap(f, iw)))
	}
	b.WriteString(panel("Scan facts", fb2.String(), pw) + "\n")
	return b.String()
}

func factCell(row [2]string, w int) string {
	if w < 12 {
		w = 12
	}
	return styleFaint.Render(padRight(row[0], 23)) + styleTitle.Render(padRight(clip(row[1], w-23), w-23))
}

// renderSignerBody shows who signed the app, the certificate fingerprint and
// expiry, how other copies compare, and which apps share the signer.
func renderSignerBody(r *scan.Report, w int) string {
	var b strings.Builder
	s := r.Signer
	if s == nil {
		return styleMed.Render("No signing certificate found in the APK.")
	}
	key := func(k string) string { return styleFaint.Render(padRight(k, 12)) }
	valW := w - 14
	b.WriteString(labeledFact("Who", s.Subject, styleTitle, w, 12))
	b.WriteString(key("SHA-256") + styleMuted.Render(clip(s.SHA256, maxInt(valW, 10))) + "\n")
	valid := s.NotBefore + " to " + s.NotAfter + "  (" + s.Scheme + " signature)"
	if s.Expired {
		b.WriteString(key("Valid") + styleHigh.Render(valid+"  EXPIRED") + "\n")
	} else {
		b.WriteString(key("Valid") + styleMuted.Render(valid) + "\n")
	}
	for _, c := range s.OtherCopies {
		label := signerSourceLabel(c.Source) + " copy"
		if c.Same {
			b.WriteString(key("Other copy") + styleOk.Render(label+": same signer") + "\n")
		} else {
			b.WriteString(key("Other copy") + styleHigh.Render(label+": different signer ("+shortFP(c.SHA256)+")") + "\n")
		}
	}
	if len(s.SharedWith) > 0 {
		shown := s.SharedWith
		if len(shown) > 6 {
			shown = shown[:6]
		}
		line := "also signs " + strings.Join(shown, ", ")
		if len(s.SharedWith) > len(shown) {
			line += fmt.Sprintf(" and %d more", len(s.SharedWith)-len(shown))
		}
		b.WriteString(labeledFact("Shared", line, styleMed, w, 12))
	}
	b.WriteString(styleFaint.Render("Read from the APK. The signature was not verified."))
	return b.String()
}

// labeledFact draws a label and a value with a fixed label column, wrapping
// long values under themselves.
func labeledFact(label, text string, st lipgloss.Style, width, labelW int) string {
	w := width - labelW
	if w < 10 {
		w = 10
	}
	lines := strings.Split(wrapTrim(text, w), "\n")
	var b strings.Builder
	b.WriteString(styleFaint.Render(padRight(label, labelW)) + st.Render(lines[0]) + "\n")
	for _, l := range lines[1:] {
		b.WriteString(strings.Repeat(" ", labelW) + st.Render(l) + "\n")
	}
	return b.String()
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

func shortFP(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

func renderPermissions(r *scan.Report, w int) string {
	pw := cardWidth(w)
	iw := pw - 4
	var b strings.Builder
	danger := 0
	for _, p := range r.Permissions {
		if p.Dangerous {
			danger++
		}
	}
	if len(r.Permissions) == 0 {
		b.WriteString(panel("Permissions (0)", styleOk.Render("The app asks for no permissions."), pw))
		return b.String()
	}

	// Summary bar: how many of the permissions are sensitive.
	const barW = 28
	filled := danger * barW / len(r.Permissions)
	if danger > 0 && filled == 0 {
		filled = 1
	}
	bar := styleHigh.Render(strings.Repeat("█", filled)) + styleFaint.Render(strings.Repeat("░", barW-filled))
	summary := bar + "  " + styleHigh.Render(fmt.Sprintf("%d sensitive", danger)) + styleMuted.Render(fmt.Sprintf(" of %d", len(r.Permissions))) + "\n" +
		styleFaint.Render("Sensitive permissions can reach private data: contacts, location, camera, files.")
	b.WriteString(panel(fmt.Sprintf("Permissions (%d) — %d sensitive", len(r.Permissions), danger), summary, pw) + "\n\n")

	var sens, other []scan.Permission
	for _, p := range r.Permissions {
		if p.Dangerous {
			sens = append(sens, p)
		} else {
			other = append(other, p)
		}
	}
	renderPermList := func(title string, list []scan.Permission, dot string) {
		var pb strings.Builder
		for i, p := range list {
			if i > 0 {
				pb.WriteString("\n")
			}
			pb.WriteString(styleFaint.Render(" "+dot) + " " + styleTitle.Render(p.Label) + styleFaint.Render("  ·  "+p.Name) + "\n")
			pb.WriteString(styleMuted.Render(indent(wrap(p.Why, iw-10), "   ")))
		}
		b.WriteString(panel(title, strings.TrimRight(pb.String(), "\n"), pw) + "\n\n")
	}
	if len(sens) > 0 {
		renderPermList(fmt.Sprintf("Sensitive permissions (%d)", len(sens)), sens, "●")
	}
	if len(other) > 0 {
		renderPermList(fmt.Sprintf("Other permissions (%d)", len(other)), other, "○")
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderTrackers(r *scan.Report, w int) string {
	pw := cardWidth(w)
	iw := pw - 4
	var b strings.Builder
	if len(r.Trackers) == 0 {
		b.WriteString(panel(fmt.Sprintf("Tracking and ad libraries (%d)", len(r.Trackers)), styleOk.Render("No known tracking libraries found."), pw))
		return b.String()
	}
	var tb strings.Builder
	for i, t := range r.Trackers {
		if i > 0 {
			tb.WriteString("\n")
		}
		tb.WriteString(styleHigh.Render("•") + " " + styleTitle.Render(t.Name) + "\n" +
			styleFaint.Render(indent(wrap(t.Evidence, iw-10), "   ")))
	}
	b.WriteString(panel(fmt.Sprintf("Tracking and ad libraries (%d)", len(r.Trackers)), tb.String(), pw) + "\n\n")
	b.WriteString(styleFaint.Render("  Matched by package name inside the app's DEX code."))
	return b.String()
}

func renderNetwork(r *scan.Report, w int) string {
	pw := cardWidth(w)
	iw := pw - 4
	var b strings.Builder

	var cb strings.Builder
	if len(r.CleartextURLs) == 0 {
		cb.WriteString(styleOk.Render("None found."))
	} else {
		for i, u := range r.CleartextURLs {
			if i > 0 {
				cb.WriteString("\n")
			}
			cb.WriteString(styleMed.Render("!") + " " + styleMuted.Render(clip(u, iw-2)))
		}
	}
	b.WriteString(panel(fmt.Sprintf("Unencrypted (http://) addresses (%d)", len(r.CleartextURLs)), cb.String(), pw) + "\n\n")

	var db strings.Builder
	if len(r.Domains) == 0 {
		db.WriteString(styleMuted.Render("No server domains found in the code."))
	} else {
		cols := (iw - 2) / 30
		if cols < 1 {
			cols = 1
		}
		colW := (iw - 2) / cols
		if colW < 12 {
			colW = 12
		}
		for i := 0; i < len(r.Domains); i += cols {
			var row strings.Builder
			for j := 0; j < cols && i+j < len(r.Domains); j++ {
				row.WriteString(padRight(clip(r.Domains[i+j], colW-2), colW))
			}
			if i > 0 {
				db.WriteString("\n")
			}
			db.WriteString(styleMuted.Render(strings.TrimRight(row.String(), " ")))
		}
	}
	b.WriteString(panel(fmt.Sprintf("Servers it talks to (%d)", len(r.Domains)), db.String(), pw))
	return b.String()
}

func renderManifest(r *scan.Report, w int) string {
	pw := cardWidth(w)
	iw := pw - 4
	var b strings.Builder

	rows := [][2]string{
		{"Package", r.App.Package},
		{"Version", strings.TrimSpace(r.App.VersionName + " (" + r.App.VersionCode + ")")},
		{"Min SDK", dash(r.App.MinSDK)},
		{"Target SDK", dash(r.App.TargetSDK)},
		{"Debuggable", fmt.Sprintf("%v", r.App.Debuggable)},
		{"Allow backup", dash(r.App.AllowBackup)},
		{"Cleartext traffic", dash(r.App.CleartextTraffic)},
		{"Exported components", fmt.Sprintf("%d", len(r.App.Exported))},
		{"Accessibility services", fmt.Sprintf("%d", len(r.App.Accessibility))},
		{"Device admin receivers", fmt.Sprintf("%d", len(r.App.DeviceAdmin))},
		{"DEX files", fmt.Sprintf("%d", r.Stats.DEXFiles)},
		{"Split APKs", fmt.Sprintf("%d", r.Stats.SplitAPKs)},
		{"Native libraries", fmt.Sprintf("%d", r.Stats.NativeFiles)},
		{"ZIP entries", fmt.Sprintf("%d", r.Stats.Entries)},
		{"URLs found", fmt.Sprintf("%d", r.Stats.URLs)},
		{"Scan time", fmt.Sprintf("%d ms", r.Stats.ScanMillis)},
	}
	var fb strings.Builder
	if iw < 78 {
		for i, row := range rows {
			if i > 0 {
				fb.WriteString("\n")
			}
			fb.WriteString(factCell(row, iw))
		}
	} else {
		colW := iw / 2
		half := (len(rows) + 1) / 2
		for i := 0; i < half; i++ {
			if i > 0 {
				fb.WriteString("\n")
			}
			row := factCell(rows[i], colW)
			if i+half < len(rows) {
				row += factCell(rows[i+half], iw-colW)
			}
			fb.WriteString(row)
		}
	}
	b.WriteString(panel("App facts", fb.String(), pw) + "\n\n")

	list := func(title string, items []string, empty string, style lipgloss.Style) {
		var lb strings.Builder
		if len(items) == 0 {
			lb.WriteString(styleMuted.Render(empty))
		}
		for i, c := range items {
			if i > 0 {
				lb.WriteString("\n")
			}
			lb.WriteString(style.Render("· " + clip(c, iw-3)))
		}
		b.WriteString(panel(fmt.Sprintf("%s (%d)", title, len(items)), lb.String(), pw) + "\n\n")
	}
	list("Exported components", r.App.Exported, "None.", styleMuted)
	list("Accessibility services", r.App.Accessibility, "None.", styleHigh)
	list("Device admin receivers", r.App.DeviceAdmin, "None.", styleHigh)
	list("Split APKs scanned", r.SplitFiles, "None.", styleMuted)
	list("Native libraries", r.NativeLibs, "None.", styleMuted)
	return strings.TrimRight(b.String(), "\n")
}

func renderRaw(r *scan.Report) string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "cannot encode JSON: " + err.Error()
	}
	return string(b)
}

// ── Small helpers ───────────────────────────────────────────────────

func riskBadge(level string, score int) string {
	bg := "#17794A"
	switch level {
	case "Moderate":
		bg = "#2F5F9E"
	case "High":
		bg = "#B45309"
	case "Critical":
		bg = "#C0262D"
	}
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color(bg)).Padding(0, 1).
		Render(fmt.Sprintf("%s RISK  %d/100", strings.ToUpper(level), score))
}

func sevBadge(sev string) string {
	switch sev {
	case "high":
		return styleHigh.Render("[HIGH]")
	case "medium":
		return styleMed.Render("[MED] ")
	default:
		return styleLow.Render("[LOW] ")
	}
}

func wrap(s string, w int) string {
	if w < 10 {
		w = 10
	}
	return lipgloss.NewStyle().Width(w).Render(s)
}

// wrapTrim wraps text to width w and removes the padding lipgloss adds at line ends.
func wrapTrim(s string, w int) string {
	lines := strings.Split(wrap(s, w), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return strings.Join(lines, "\n")
}

func indent(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func padRight(s string, w int) string {
	if d := w - lipgloss.Width(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func clip(s string, w int) string {
	if w <= 1 {
		return ""
	}
	if lipgloss.Width(s) <= w {
		return s
	}
	r := []rune(s)
	if len(r) > w-1 {
		return string(r[:w-1]) + "…"
	}
	return s
}

func dash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
