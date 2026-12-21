// Package tui is the interactive terminal UI for Signet.
// It is built for developers, security researchers and auditors:
// pick an APK, read the report in tabs, scroll, and export JSON.
package tui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/bubbles/filepicker"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"signet/internal/batch"
	"signet/internal/fetch"
	"signet/internal/report"
	"signet/internal/scan"
)

type state int

const (
	stateLanding state = iota
	statePicker
	stateFetchInput
	stateSearching
	stateFetchResults
	stateDeviceScan
	stateDevicePick
	stateDeviceLoading
	stateDeviceApps
	stateFetching
	stateScanning
	stateReport
	stateError
	stateBatchInput
	stateBatchRunning
	stateBatchDone
)

// Where a fetch was started from, so cancel can go back there.
const (
	originInput   = "input"
	originResults = "results"
	originDevice  = "device"
)

var tabNames = []string{"Overview", "Permissions", "Trackers", "Network", "Manifest", "Raw JSON"}

// landingItems is the main menu on the landing screen.
var landingItems = []struct {
	title string
	desc  string
}{
	{"Scan an APK file", "Pick an .apk on this computer and inspect it"},
	{"Fetch an app by name or package", "Search Aptoide or pull it from a phone, then scan"},
	{"Apps on a connected phone", "List the apps you installed on a phone (adb)"},
	{"Batch scan a list of apps", "Scan a whole targets list and write out/index.html"},
	{"Quit", "Close Signet"},
}

var (
	colAccent = lipgloss.AdaptiveColor{Light: "#2743E3", Dark: "#8AA1FF"}
	colInk    = lipgloss.AdaptiveColor{Light: "#16161A", Dark: "#E8E8EE"}
	colMuted  = lipgloss.AdaptiveColor{Light: "#5B5B66", Dark: "#A0A0AE"}
	colFaint  = lipgloss.AdaptiveColor{Light: "#8A8A95", Dark: "#70707E"}
	colLine   = lipgloss.AdaptiveColor{Light: "#D9DBE3", Dark: "#3A3A46"}
	colHigh   = lipgloss.AdaptiveColor{Light: "#C0262D", Dark: "#FF6B72"}
	colMed    = lipgloss.AdaptiveColor{Light: "#A15C07", Dark: "#FFB454"}
	colLow    = lipgloss.AdaptiveColor{Light: "#2F5F9E", Dark: "#7FB2FF"}
	colOk     = lipgloss.AdaptiveColor{Light: "#17794A", Dark: "#4CD98B"}
)

var (
	styleBrand     = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	styleTitle     = lipgloss.NewStyle().Bold(true).Foreground(colInk)
	styleMuted     = lipgloss.NewStyle().Foreground(colMuted)
	styleFaint     = lipgloss.NewStyle().Foreground(colFaint)
	styleOk        = lipgloss.NewStyle().Foreground(colOk)
	styleHigh      = lipgloss.NewStyle().Bold(true).Foreground(colHigh)
	styleMed       = lipgloss.NewStyle().Bold(true).Foreground(colMed)
	styleLow       = lipgloss.NewStyle().Bold(true).Foreground(colLow)
	styleH2        = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	styleTab       = lipgloss.NewStyle().Foreground(colMuted).Padding(0, 1)
	styleTabActive = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#2743E3")).Padding(0, 1)
	styleFooter    = lipgloss.NewStyle().Foreground(colFaint)
	styleKey       = lipgloss.NewStyle().Bold(true).Foreground(colInk)
	styleBorder    = lipgloss.NewStyle().Foreground(colLine)
	styleHero      = lipgloss.NewStyle().Bold(true).Foreground(colInk)
	styleKicker    = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	styleBrandPill = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(lipgloss.Color("#2743E3")).Padding(0, 1)
)

// logoLines is the big SIGNET banner shown on the landing screen.
var logoLines = []string{
	"███████╗██╗ ██████╗ ███╗   ██╗███████╗████████╗",
	"██╔════╝██║██╔════╝ ████╗  ██║██╔════╝╚══██╔══╝",
	"███████╗██║██║  ███╗██╔██╗ ██║█████╗     ██║   ",
	"╚════██║██║██║   ██║██║╚██╗██║██╔══╝     ██║   ",
	"███████║██║╚██████╔╝██║ ╚████║███████╗   ██║   ",
	"╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ",
}

type fetchDoneMsg struct {
	res *fetch.Result
	err error
}

// fetchProgressMsg carries download bytes from the fetch goroutine to the UI.
type fetchProgressMsg struct {
	done  int64
	total int64
}

// progressClosedMsg means the progress channel closed (the fetch ended).
type progressClosedMsg struct{}

// searchDoneMsg carries Aptoide name-search results.
type searchDoneMsg struct {
	query string
	apps  []fetch.App
	err   error
}

// devicesMsg carries the phones and emulators found by adb devices.
type devicesMsg struct {
	devices []fetch.Device
	err     error
}

// deviceAppsMsg carries the third-party apps found on a connected phone.
type deviceAppsMsg struct {
	apps []fetch.DeviceApp
	err  error
}

type scanDoneMsg struct {
	rep  *scan.Report
	err  error
	path string
}

// batchLineMsg is one status line from a batch run.
type batchLineMsg struct {
	line string
	ch   chan string
}

// batchClosedMsg means the batch status channel closed.
type batchClosedMsg struct{ ch chan string }

// batchDoneMsg carries the end of a batch run.
type batchDoneMsg struct {
	sum *batch.Summary
	err error
	ch  chan string
}

// Model is the Bubble Tea model for the whole app.
type Model struct {
	state         state
	landingIdx    int
	width         int
	height        int
	ready         bool
	picker        filepicker.Model
	spinner       spinner.Model
	input         textinput.Model
	vp            viewport.Model
	rep           *scan.Report
	tab           int
	showHelp      bool
	status        string
	statusErr     bool
	err           error
	errTitle      string
	scanPath      string
	fetchPkg      string
	fetchName     string
	pendingStatus string
	exportDir     string
	fetchDone     int64
	fetchTotal    int64
	cancelling    bool
	progressCh    chan fetchProgressMsg
	fetchCancel   context.CancelFunc
	searchCancel  context.CancelFunc
	searchQuery   string
	results       []fetch.App
	resultIdx     int
	resultQuery   string
	fetchOrigin   string
	fetchSource   string
	fetchSerial   string
	devices       []fetch.Device
	devicePickIdx int
	deviceNote    string
	deviceSerial  string
	deviceApps    []fetch.DeviceApp
	deviceIdx     int
	deviceErr     error
	deviceCancel  context.CancelFunc
	batchInput    textinput.Model
	batchPath     string
	batchOutDir   string
	batchLines    []string
	batchCh       chan string
	batchCancel   context.CancelFunc
	batchSummary  *batch.Summary
	batchStopping bool
}

// NewModel builds the TUI. If startPath is not empty, it scans that file at once.
func NewModel(startPath string) Model {
	fp := filepicker.New()
	fp.AllowedTypes = []string{".apk"}
	fp.CurrentDirectory = "."
	fp.ShowHidden = false
	fp.DirAllowed = true
	fp.FileAllowed = true
	fp.AutoHeight = false
	fp.Height = 12

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(colAccent)

	m := Model{
		picker:     fp,
		spinner:    sp,
		input:      newFetchInput(),
		batchInput: newBatchInput(),
		vp:         viewport.New(80, 20),
		exportDir:  ".",
	}
	if startPath != "" {
		m.state = stateScanning
		m.scanPath = startPath
	}
	return m
}

func newFetchInput() textinput.Model {
	ti := textinput.New()
	ti.Prompt = "  app › "
	ti.PromptStyle = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	ti.TextStyle = lipgloss.NewStyle().Foreground(colInk)
	ti.Placeholder = "whatsapp or com.whatsapp"
	ti.PlaceholderStyle = lipgloss.NewStyle().Foreground(colFaint)
	ti.CharLimit = 120
	ti.Width = 44
	return ti
}

func newBatchInput() textinput.Model {
	ti := textinput.New()
	ti.Prompt = "  list › "
	ti.PromptStyle = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	ti.TextStyle = lipgloss.NewStyle().Foreground(colInk)
	ti.Placeholder = "samples/nigeria-loan-apps-2026.txt"
	ti.PlaceholderStyle = lipgloss.NewStyle().Foreground(colFaint)
	ti.CharLimit = 260
	ti.Width = 52
	return ti
}

// Init starts the picker or the first scan.
func (m Model) Init() tea.Cmd {
	if m.state == stateScanning && m.scanPath != "" {
		return tea.Batch(m.spinner.Tick, scanCmd(m.scanPath))
	}
	return m.picker.Init()
}

func scanCmd(path string) tea.Cmd {
	return scanCmdFrom(path, "file")
}

// scanCmdFrom scans path and records the copy source (device, apkpure,
// aptoide or file) so copies of the same app can be compared by signer.
func scanCmdFrom(path, source string) tea.Cmd {
	return func() tea.Msg {
		rep, err := scan.ScanFileFrom(path, source)
		return scanDoneMsg{rep: rep, err: err, path: path}
	}
}

func fetchCmd(ctx context.Context, pkg, outDir, source, serial string, ch chan fetchProgressMsg) tea.Cmd {
	return func() tea.Msg {
		if ch != nil {
			defer close(ch)
		}
		opt := fetch.Options{Package: pkg, Out: outDir, Source: source, Serial: serial}
		if ch != nil {
			opt.Progress = func(done, total int64) {
				select {
				case ch <- fetchProgressMsg{done: done, total: total}:
				default: // UI is behind; drop this sample and wait for the next one
				}
			}
		}
		res, err := fetch.Fetch(ctx, opt)
		return fetchDoneMsg{res: res, err: err}
	}
}

func searchCmd(ctx context.Context, query string) tea.Cmd {
	return func() tea.Msg {
		apps, err := fetch.SearchAptoide(ctx, query, nil)
		return searchDoneMsg{query: query, apps: apps, err: err}
	}
}

func listDevicesCmd(ctx context.Context) tea.Cmd {
	return func() tea.Msg {
		devices, err := fetch.ListDevices(ctx, fetch.Options{})
		return devicesMsg{devices: devices, err: err}
	}
}

func deviceAppsCmd(ctx context.Context, serial string) tea.Cmd {
	return func() tea.Msg {
		apps, err := fetch.ListDeviceApps(ctx, fetch.Options{Serial: serial})
		return deviceAppsMsg{apps: apps, err: err}
	}
}

// batchWriter sends each status line from a batch run to the UI.
type batchWriter struct{ ch chan<- string }

func (w batchWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\r\n"), "\n") {
		if line == "" {
			continue
		}
		select {
		case w.ch <- line:
		default:
			// UI is behind; keep the run moving and drop this line.
		}
	}
	return len(p), nil
}

// batchCmd runs a batch scan for a targets list file in the background.
func batchCmd(ctx context.Context, listPath, outDir string, ch chan string) tea.Cmd {
	return func() tea.Msg {
		defer close(ch)
		opt := batch.Options{
			TargetsPath: listPath,
			OutDir:      outDir,
			Jobs:        batch.DefaultJobs,
			Timeout:     batch.DefaultTimeout,
			Stdout:      batchWriter{ch: ch},
		}
		sum, err := batch.Run(ctx, opt)
		return batchDoneMsg{sum: sum, err: err, ch: ch}
	}
}

// waitBatchLineCmd waits for the next status line from the batch goroutine.
func waitBatchLineCmd(ch chan string) tea.Cmd {
	return func() tea.Msg {
		line, ok := <-ch
		if !ok {
			return batchClosedMsg{ch: ch}
		}
		return batchLineMsg{line: line, ch: ch}
	}
}

// waitProgressCmd waits for the next progress sample from the fetch goroutine.
func waitProgressCmd(ch <-chan fetchProgressMsg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return progressClosedMsg{}
		}
		return msg
	}
}

func sourceLabel(src string) string {
	switch src {
	case fetch.SourceDevice:
		return "device (adb)"
	case fetch.SourceAPKPure:
		return "APKPure"
	case fetch.SourceAptoide:
		return "Aptoide"
	}
	return src
}

// Update handles keys, window size and async scan results.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.ready = true
		m.vp.Width = maxInt(40, msg.Width-4)
		m.vp.Height = maxInt(5, msg.Height-6)
		m.picker.Height = clampInt(msg.Height-12, 5, 18)
		if m.rep != nil {
			m.refreshContent()
		}
		return m, nil

	case fetchProgressMsg:
		if m.state != stateFetching || m.progressCh == nil {
			return m, nil
		}
		m.fetchDone = msg.done
		m.fetchTotal = msg.total
		return m, waitProgressCmd(m.progressCh)

	case progressClosedMsg:
		m.progressCh = nil
		return m, nil

	case fetchDoneMsg:
		if m.fetchCancel != nil {
			m.fetchCancel()
			m.fetchCancel = nil
		}
		m.progressCh = nil
		wasCancelling := m.cancelling
		m.cancelling = false
		m.fetchDone, m.fetchTotal = 0, 0
		if msg.err != nil {
			if wasCancelling {
				m.err = nil
				m.errTitle = ""
				m.pendingStatus = ""
				m.status = "Fetch cancelled."
				m.statusErr = false
				switch m.fetchOrigin {
				case originResults:
					if len(m.results) > 0 {
						m.state = stateFetchResults
						return m, nil
					}
				case originDevice:
					m.state = stateDeviceApps
					return m, nil
				}
				m.state = stateFetchInput
				return m, m.input.Focus()
			}
			m.err = msg.err
			m.errTitle = "Fetch failed"
			m.state = stateError
			m.pendingStatus = ""
			return m, nil
		}
		m.scanPath = msg.res.Path
		m.pendingStatus = "Fetched " + msg.res.Package + " from " + sourceLabel(msg.res.Source) + " → " + msg.res.Path
		m.state = stateScanning
		return m, tea.Batch(m.spinner.Tick, scanCmdFrom(msg.res.Path, msg.res.Source))

	case devicesMsg:
		if m.state != stateDeviceScan {
			return m, nil
		}
		m.stopDevice()
		if msg.err != nil {
			m.deviceErr = msg.err
			m.state = stateDeviceApps
			return m, nil
		}
		ready := make([]fetch.Device, 0, len(msg.devices))
		var others []string
		for _, d := range msg.devices {
			if d.State == "device" {
				ready = append(ready, d)
			} else {
				others = append(others, d.Serial+" ("+d.State+")")
			}
		}
		if len(others) > 0 {
			m.deviceNote = "Not ready: " + strings.Join(others, ", ")
		}
		switch len(ready) {
		case 0:
			if len(msg.devices) == 0 {
				m.deviceErr = errors.New("No phone found. Connect a phone with USB debugging on and accept the prompt on the phone.")
			} else {
				m.deviceErr = errors.New("No phone is ready: " + strings.Join(others, ", ") + ". Accept the USB debugging prompt on the phone or reconnect it.")
			}
			m.state = stateDeviceApps
			return m, nil
		case 1:
			return m.startDeviceApps(ready[0].Serial)
		default:
			m.devices = ready
			m.devicePickIdx = 0
			m.state = stateDevicePick
			return m, nil
		}

	case deviceAppsMsg:
		if m.state != stateDeviceLoading {
			return m, nil
		}
		m.stopDevice()
		if msg.err != nil {
			m.deviceErr = msg.err
			m.state = stateDeviceApps
			return m, nil
		}
		m.deviceApps = msg.apps
		m.deviceIdx = 0
		m.deviceErr = nil
		m.state = stateDeviceApps
		return m, nil

	case searchDoneMsg:
		if m.state != stateSearching {
			return m, nil
		}
		if m.searchCancel != nil {
			m.searchCancel()
			m.searchCancel = nil
		}
		if msg.err != nil {
			m.status = msg.err.Error()
			m.statusErr = true
			m.state = stateFetchInput
			return m, m.input.Focus()
		}
		m.results = msg.apps
		m.resultQuery = msg.query
		m.resultIdx = 0
		m.state = stateFetchResults
		return m, nil

	case batchLineMsg:
		if msg.ch != m.batchCh {
			return m, nil
		}
		if m.state == stateBatchRunning || m.state == stateBatchDone {
			m.batchLines = append(m.batchLines, msg.line)
			if len(m.batchLines) > 200 {
				m.batchLines = m.batchLines[len(m.batchLines)-200:]
			}
		}
		return m, waitBatchLineCmd(m.batchCh)

	case batchClosedMsg:
		if msg.ch == m.batchCh {
			m.batchCh = nil
		}
		return m, nil

	case batchDoneMsg:
		if msg.ch != m.batchCh && m.batchCh != nil {
			return m, nil
		}
		if m.batchCancel != nil {
			m.batchCancel()
			m.batchCancel = nil
		}
		wasStopping := m.batchStopping
		m.batchStopping = false
		if msg.err != nil {
			if wasStopping {
				m.state = stateLanding
				m.batchCh = nil
				m.status = "Batch cancelled."
				m.statusErr = false
				return m, nil
			}
			m.err = msg.err
			m.errTitle = "Batch failed"
			m.batchCh = nil
			m.state = stateError
			return m, nil
		}
		m.batchSummary = msg.sum
		m.state = stateBatchDone
		if wasStopping {
			m.status = "Batch cancelled. Targets that finished are listed below."
		} else {
			m.status = ""
		}
		m.statusErr = false
		return m, nil

	case scanDoneMsg:
		if msg.err != nil {
			m.err = msg.err
			m.errTitle = "Scan failed"
			m.state = stateError
			m.pendingStatus = ""
			return m, nil
		}
		m.rep = msg.rep
		m.tab = 0
		m.state = stateReport
		if m.pendingStatus != "" {
			m.status = m.pendingStatus
			m.pendingStatus = ""
		} else {
			m.status = ""
		}
		m.statusErr = false
		m.showHelp = false
		m.refreshContent()
		m.vp.GotoTop()
		return m, nil
	}

	switch m.state {
	case stateLanding:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			case "up", "k", "shift+tab":
				m.landingIdx = (m.landingIdx + len(landingItems) - 1) % len(landingItems)
				return m, nil
			case "down", "j", "tab":
				m.landingIdx = (m.landingIdx + 1) % len(landingItems)
				return m, nil
			case "enter", " ":
				return m.chooseLanding()
			case "1", "2", "3", "4", "5":
				m.landingIdx = int(key.String()[0] - '1')
				return m.chooseLanding()
			case "s":
				m.landingIdx = 0
				return m.chooseLanding()
			case "f":
				m.landingIdx = 1
				return m.chooseLanding()
			case "d":
				m.landingIdx = 2
				return m.chooseLanding()
			case "b":
				m.landingIdx = 3
				return m.chooseLanding()
			}
		}
		return m, nil

	case statePicker:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			case "esc":
				m.state = stateLanding
				m.status = ""
				return m, nil
			case "f":
				m.state = stateFetchInput
				m.input.SetValue("")
				m.status = ""
				m.statusErr = false
				m.results = nil
				return m, m.input.Focus()
			case "d":
				return m.startDeviceScan()
			}
		}
		var cmd tea.Cmd
		m.picker, cmd = m.picker.Update(msg)
		if ok, path := m.picker.DidSelectFile(msg); ok {
			m.scanPath = path
			m.state = stateScanning
			m.status = ""
			return m, tea.Batch(cmd, m.spinner.Tick, scanCmd(path))
		}
		return m, cmd

	case stateFetchInput:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.input.Blur()
				m.state = stateLanding
				return m, nil
			case "enter":
				q := strings.TrimSpace(m.input.Value())
				if q == "" {
					return m, nil
				}
				if fetch.IsPackageName(q) {
					return m.startFetch(q, "", originInput)
				}
				return m.startSearch(q)
			}
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd

	case stateSearching:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				if m.searchCancel != nil {
					m.searchCancel()
				}
				return m, tea.Quit
			case "esc":
				if m.searchCancel != nil {
					m.searchCancel()
					m.searchCancel = nil
				}
				m.state = stateFetchInput
				return m, m.input.Focus()
			}
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case stateFetchResults:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.state = stateFetchInput
				return m, m.input.Focus()
			case "up", "k":
				if m.resultIdx > 0 {
					m.resultIdx--
				}
				return m, nil
			case "down", "j":
				if m.resultIdx < len(m.results)-1 {
					m.resultIdx++
				}
				return m, nil
			case "enter":
				if len(m.results) == 0 {
					return m, nil
				}
				return m.startFetch(m.results[m.resultIdx].Package, "", originResults)
			}
		}
		return m, nil

	case stateDeviceScan, stateDeviceLoading:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				m.stopDevice()
				return m, tea.Quit
			case "esc":
				m.stopDevice()
				m.state = stateLanding
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case stateDevicePick:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.state = stateLanding
				return m, nil
			case "r":
				return m.startDeviceScan()
			case "up", "k":
				if m.devicePickIdx > 0 {
					m.devicePickIdx--
				}
				return m, nil
			case "down", "j":
				if m.devicePickIdx < len(m.devices)-1 {
					m.devicePickIdx++
				}
				return m, nil
			case "enter":
				if len(m.devices) == 0 {
					return m, nil
				}
				return m.startDeviceApps(m.devices[m.devicePickIdx].Serial)
			}
		}
		return m, nil

	case stateDeviceApps:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.state = stateLanding
				m.deviceErr = nil
				m.status = ""
				return m, nil
			case "r":
				return m.startDeviceScan()
			case "up", "k":
				if m.deviceIdx > 0 {
					m.deviceIdx--
				}
				return m, nil
			case "down", "j":
				if m.deviceIdx < len(m.deviceApps)-1 {
					m.deviceIdx++
				}
				return m, nil
			case "enter":
				if len(m.deviceApps) == 0 {
					return m, nil
				}
				return m.startFetch(m.deviceApps[m.deviceIdx].Package, fetch.SourceDevice, originDevice)
			}
		}
		return m, nil

	case stateFetching:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				if m.fetchCancel != nil {
					m.fetchCancel()
				}
				return m, tea.Quit
			case "esc":
				if !m.cancelling && m.fetchCancel != nil {
					m.cancelling = true
					m.fetchCancel()
				}
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case stateScanning:
		if key, ok := msg.(tea.KeyMsg); ok && key.String() == "ctrl+c" {
			return m, tea.Quit
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case stateBatchInput:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.batchInput.Blur()
				m.state = stateLanding
				return m, nil
			case "enter":
				path := strings.TrimSpace(m.batchInput.Value())
				if path == "" {
					return m, nil
				}
				return m.startBatch(path)
			}
		}
		var cmd tea.Cmd
		m.batchInput, cmd = m.batchInput.Update(msg)
		return m, cmd

	case stateBatchRunning:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c":
				if m.batchCancel != nil {
					m.batchCancel()
				}
				return m, tea.Quit
			case "esc":
				if !m.batchStopping && m.batchCancel != nil {
					m.batchStopping = true
					m.batchCancel()
				}
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd

	case stateBatchDone:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			case "enter", "esc":
				m.state = stateLanding
				m.status = ""
				m.batchLines = nil
				m.batchSummary = nil
				return m, nil
			}
		}
		return m, nil

	case stateError:
		if key, ok := msg.(tea.KeyMsg); ok {
			switch key.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			default:
				m.state = stateLanding
				m.err = nil
				m.errTitle = ""
				m.input.SetValue("")
				return m, nil
			}
		}
		return m, nil

	case stateReport:
		if key, ok := msg.(tea.KeyMsg); ok {
			if m.showHelp {
				m.showHelp = false
				return m, nil
			}
			switch key.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			case "?":
				m.showHelp = true
				return m, nil
			case "1", "2", "3", "4", "5", "6":
				m.tab = int(key.String()[0] - '1')
				m.vp.GotoTop()
				m.refreshContent()
				return m, nil
			case "tab", "right", "l":
				m.tab = (m.tab + 1) % len(tabNames)
				m.vp.GotoTop()
				m.refreshContent()
				return m, nil
			case "shift+tab", "left", "h":
				m.tab = (m.tab + len(tabNames) - 1) % len(tabNames)
				m.vp.GotoTop()
				m.refreshContent()
				return m, nil
			case "e":
				m.exportJSON()
				return m, nil
			case "w":
				m.exportHTML()
				return m, nil
			case "s":
				m.state = stateLanding
				m.rep = nil
				m.status = ""
				m.showHelp = false
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.vp, cmd = m.vp.Update(msg)
		return m, cmd
	}
	return m, nil
}

// chooseLanding runs the landing menu item under the cursor.
func (m Model) chooseLanding() (tea.Model, tea.Cmd) {
	switch m.landingIdx {
	case 0:
		m.state = statePicker
		m.status = ""
		m.statusErr = false
		return m, nil
	case 1:
		m.state = stateFetchInput
		m.input.SetValue("")
		m.status = ""
		m.statusErr = false
		m.results = nil
		return m, m.input.Focus()
	case 2:
		return m.startDeviceScan()
	case 3:
		m.state = stateBatchInput
		m.status = ""
		m.statusErr = false
		m.batchLines = nil
		return m, m.batchInput.Focus()
	}
	return m, tea.Quit
}

// startBatch runs a batch scan for a targets list file. Output goes to out/.
func (m Model) startBatch(listPath string) (tea.Model, tea.Cmd) {
	if m.batchCancel != nil {
		m.batchCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan string, 512)
	m.batchPath = listPath
	m.batchOutDir = "out"
	m.batchLines = nil
	m.batchSummary = nil
	m.batchCh = ch
	m.batchCancel = cancel
	m.batchStopping = false
	m.batchInput.Blur()
	m.state = stateBatchRunning
	m.status = ""
	m.statusErr = false
	m.err = nil
	return m, tea.Batch(m.spinner.Tick, batchCmd(ctx, listPath, m.batchOutDir, ch), waitBatchLineCmd(ch))
}

// startFetch starts an APK fetch for an exact package name. source is a
// fetch source name; empty means auto (phone, then mirrors). origin says where
// the fetch started so a cancel can return there.
func (m Model) startFetch(pkg, source, origin string) (tea.Model, tea.Cmd) {
	if m.fetchCancel != nil {
		m.fetchCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan fetchProgressMsg, 4)
	serial := ""
	if origin == originDevice {
		serial = m.deviceSerial
	}
	m.fetchPkg = pkg
	m.fetchName = ""
	if origin == originResults && m.resultIdx >= 0 && m.resultIdx < len(m.results) {
		m.fetchName = m.results[m.resultIdx].Name
	}
	m.fetchOrigin = origin
	m.fetchSource = source
	m.fetchSerial = serial
	m.input.Blur()
	m.state = stateFetching
	m.status = ""
	m.err = nil
	m.fetchDone, m.fetchTotal = 0, 0
	m.cancelling = false
	m.progressCh = ch
	m.fetchCancel = cancel
	return m, tea.Batch(m.spinner.Tick, fetchCmd(ctx, pkg, m.exportDir, source, serial, ch), waitProgressCmd(ch))
}

// stopDevice cancels any running phone scan or app list request.
func (m *Model) stopDevice() {
	if m.deviceCancel != nil {
		m.deviceCancel()
		m.deviceCancel = nil
	}
}

// startDeviceScan asks adb which phones are connected. With one ready phone it
// goes on to list its apps; with more than one it shows a phone picker.
func (m Model) startDeviceScan() (tea.Model, tea.Cmd) {
	m.stopDevice()
	ctx, cancel := context.WithCancel(context.Background())
	m.deviceCancel = cancel
	m.deviceErr = nil
	m.deviceApps = nil
	m.deviceIdx = 0
	m.devices = nil
	m.devicePickIdx = 0
	m.deviceNote = ""
	m.deviceSerial = ""
	m.state = stateDeviceScan
	m.status = ""
	m.statusErr = false
	return m, tea.Batch(m.spinner.Tick, listDevicesCmd(ctx))
}

// startDeviceApps asks adb for the third-party apps installed on the phone with
// this serial.
func (m Model) startDeviceApps(serial string) (tea.Model, tea.Cmd) {
	m.stopDevice()
	ctx, cancel := context.WithCancel(context.Background())
	m.deviceCancel = cancel
	m.deviceSerial = serial
	m.deviceErr = nil
	m.deviceApps = nil
	m.deviceIdx = 0
	m.state = stateDeviceLoading
	m.status = ""
	m.statusErr = false
	return m, tea.Batch(m.spinner.Tick, deviceAppsCmd(ctx, serial))
}

// startSearch asks Aptoide for apps that match a full or partial app name.
func (m Model) startSearch(query string) (tea.Model, tea.Cmd) {
	if m.searchCancel != nil {
		m.searchCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.searchQuery = query
	m.input.Blur()
	m.state = stateSearching
	m.fetchOrigin = originInput
	m.status = ""
	m.statusErr = false
	m.err = nil
	m.searchCancel = cancel
	return m, tea.Batch(m.spinner.Tick, searchCmd(ctx, query))
}

func (m *Model) refreshContent() {
	if m.rep == nil {
		return
	}
	w := m.vp.Width
	var content string
	switch m.tab {
	case 0:
		content = renderOverview(m.rep, w)
	case 1:
		content = renderPermissions(m.rep, w)
	case 2:
		content = renderTrackers(m.rep, w)
	case 3:
		content = renderNetwork(m.rep, w)
	case 4:
		content = renderManifest(m.rep, w)
	case 5:
		content = renderRaw(m.rep)
	}
	m.vp.SetContent(content)
}

func (m *Model) exportJSON() {
	if m.rep == nil {
		return
	}
	b, err := json.MarshalIndent(m.rep, "", "  ")
	if err != nil {
		m.status = "Export failed: " + err.Error()
		m.statusErr = true
		return
	}
	dir := m.exportDir
	if dir == "" {
		dir = "."
	}
	path := filepath.Join(dir, "signet-"+m.rep.ID+".json")
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		m.status = "Export failed: " + err.Error()
		m.statusErr = true
		return
	}
	m.status = "Saved JSON report to " + path
	m.statusErr = false
}

// exportHTML writes a self-contained HTML report next to the JSON file.
func (m *Model) exportHTML() {
	if m.rep == nil {
		return
	}
	dir := m.exportDir
	if dir == "" {
		dir = "."
	}
	path := filepath.Join(dir, report.DefaultFilename(m.rep))
	if err := report.WriteFile(path, m.rep); err != nil {
		m.status = "Export failed: " + err.Error()
		m.statusErr = true
		return
	}
	m.status = "Saved HTML report to " + path
	m.statusErr = false
}
