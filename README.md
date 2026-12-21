<div align="center">

# Signet

### See what an Android app really does — before you install it.

A terminal tool (TUI + CLI) for developers, security researchers and auditors.
It reads an APK file and builds a plain-language privacy report.

[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](LICENSE)
[![Releases](https://img.shields.io/github/v/release/Azeru548/signet?label=release)](https://github.com/Azeru548/signet/releases/latest)

<img src="docs/screens/landing.png" alt="Signet TUI landing screen" width="100%">

</div>

> **Static analysis only.** The app is read, never installed or run.

---

## Install

Download a build for your system from [Releases](https://github.com/Azeru548/signet/releases/latest). There are builds for Linux, macOS and Windows, on amd64 and arm64.

On Linux or macOS, run:

```bash
curl -fsSL https://raw.githubusercontent.com/Azeru548/signet/main/install.sh | sh
```

The script picks your OS and CPU, downloads the archive, checks its SHA-256 against `checksums.txt`, and installs `signet`. It uses `/usr/local/bin` when that folder is writable, otherwise `~/.local/bin`. Pick another folder with `--dir`:

```bash
curl -fsSL https://raw.githubusercontent.com/Azeru548/signet/main/install.sh | sh -s -- --dir ~/bin
```

On Windows, download `signet_<version>_windows_amd64.zip` (or `arm64`), unzip it, and run `signet.exe`. Every release also has `checksums.txt`.

### Build from source

**Requirements:** Go 1.22 or newer. No Android SDK needed. To list or pull an installed app from a phone, you also need `adb` (Android platform-tools) and a phone with USB debugging on.

```bash
go build -o signet .
```

```bash
signet                     # opens the landing menu
signet tui                 # same as above
signet tui app.apk         # scans that file right away
```

On Windows the build makes `signet.exe`; run it the same way.

## What Signet tells you

- **Risk score (0–100)** with a score breakdown (each finding and the points it adds, plus sensitive permissions), and a list of findings, from low to high.
- **Signer**: who signed the APK, the certificate SHA-256 fingerprint, the validity dates, and the signature scheme (v1, v2 or v3). Signet also remembers the signer of each app it scans on this computer. It uses that history to compare copies of the same app from a phone and from a mirror, and to flag apps that share a signer.
- **Permissions**, with dangerous ones explained in simple words.
- **Tracking and ad libraries** found in the app code (DEX files and native `.so` libraries).
- **Servers it talks to** (domains in the code) and any unencrypted `http://` addresses.
- **Risky code signs**: accessibility services, device admin, dynamic code loading, SMS code, device ID reads, overlay windows, and more. Each code finding shows its evidence: the file (for example `classes.dex` or a `.so` library), the pattern that matched, and a short text snippet around the match. Up to 3 matches are listed per finding. That lets you check if a finding is real or a false alarm.
- **Manifest facts**: package, app label (read from `resources.arsc`), version, SDK levels, debuggable flag, backup flag, exported components.
- **Split APKs and native libraries**: split APKs in the `<name>-splits/` folder next to the APK are scanned too, and `.so` libraries are listed and checked for the same signs.

## Fetch and scan from the TUI

Screenshots on this page show Signet scanning `com.chess.apk`.

### 1. Search for an app

Type part of an app name to search Aptoide, or type a full package name to fetch the app directly.

![Fetch input screen](docs/screens/search.png)

- A package name has dots (`com.whatsapp`), so Signet can tell the two apart.
- **Aptoide matches** — when you search by name, Signet lists the Aptoide matches with app name, package and version.

### 2. Pick the right app

Move with `↑`/`↓` (or `j`/`k`), press enter to fetch and scan the match, or `esc` to go back and edit the name. A search with no matches shows the error on the input screen.

![Aptoide matches screen](docs/screens/matches.png)

### 3. Download the APK

Signet fetches the picked package (phone first with `adb`, then APKPure, then Aptoide), saves it as `<package>.apk`, and scans it right away. A spinner and a download progress bar show percent and MB counts.

![Download progress screen](docs/screens/download.png)

- For a phone pick it pulls only from the phone.
- Press `esc` to cancel: the download stops, the partial file is removed, and you go back to where you started: the Aptoide matches or the phone apps list with your pick still selected, or the fetch input when you typed a package name.

### 4. Scan the file

While the APK is read, a spinner says what Signet is doing. The app is not installed or run.

![Scanning screen](docs/screens/scanning.png)

## Read the report

The report has six tabs: **Overview**, **Permissions**, **Trackers**, **Network**, **Manifest** and **Raw JSON**.

### Overview

The app, its risk score, a score breakdown, the signer, and the findings with evidence.

![Report overview](docs/screens/report-overview.png)

### Permissions

Every permission the app asks for. Dangerous permissions come first, each with a short explanation in simple words.

![Permissions tab](docs/screens/report-permissions.png)

### Trackers

Known analytics and advertising libraries found in DEX files and native libraries, with the package that matched.

![Trackers tab](docs/screens/report-trackers.png)

### Network

Domains found in the app code, plus any unencrypted `http://` addresses.

### Manifest

Package, app label, version, SDK levels, flags, exported components and scan counters.

![Manifest tab](docs/screens/report-manifest.png)

### Raw JSON

The full report as JSON. Press `e` on any tab to export it to the current folder as `signet-<id>.json`. Press `w` to write the HTML report as `signet-<id>.html` in the same folder.

## HTML report

`signet report` writes one self-contained HTML file. It has inline CSS only: no network, no external fonts, images or JavaScript. It opens offline, and the print stylesheet makes a browser print-to-PDF readable (A4, about 2-3 pages for a typical app).

```bash
signet report app.apk                        # scan an APK, write signet-<id>.html
signet report report.json --out report.html  # build the HTML from a saved JSON report
signet scan app.apk --html report.html       # text report, and write the HTML file too
```

`--out` defaults to `signet-<id>.html` in the current folder. In the TUI, press `w` on any report tab.

The HTML report has:

- App label, package, version, scan date, report id, file name, size and SHA-256.
- Risk score (0–100) with the score breakdown: each part and the points it adds.
- Every finding, from high to low, with its severity, its plain-word explanation, and up to 3 evidence items (file, matched pattern, snippet).
- The signer: subject, certificate SHA-256, validity dates, signature scheme (v1, v2 or v3), other copies of the app with whether the signer is the same or different, and a warning when a phone copy and a mirror copy differ.
- Every permission, dangerous ones first, with its explanation.
- Trackers, domains, unencrypted `http://` addresses, and manifest and file facts.
- A **Method and limits** footer: static analysis only, the app is never installed or run, a clean report is not a guarantee, and the signer certificate is shown but not verified.

Every value goes through Go's `html/template`, so a hostile app label such as `<script>alert(1)</script>` is shown as text and stays inert.

The JSON report format is unchanged. No JSON fields were added; the HTML report uses only the fields that are already in `signet-<id>.json`.

---

## TUI screens and keys

Screens:

1. **Landing screen** — big SIGNET banner, a one-line explanation and a menu: Scan an APK file, Fetch an app by name or package, Apps on a connected phone, Batch scan a list of apps, Quit. Move with `↑`/`↓` (or `j`/`k`) and press enter, or press `1`–`5`. The shortcuts `s`, `f`, `d` and `b` also work, and `esc` from any screen returns here.
2. **File picker** — walk folders, pick an APK with enter. Press `f` to fetch a Play Store app instead, or `d` to list the apps on a connected phone.
3. **Fetch input** — type a package name (for example `com.whatsapp`) and press enter to fetch it, or type part of an app name (for example `whatsapp`) and press enter to search Aptoide.
4. **Aptoide matches** — lists the Aptoide matches with app name, package and version. Move with `↑`/`↓` (or `j`/`k`), press enter to pick one, or `esc` to go back to the input.
5. **Phone apps** — press `d` on the menu or the picker to list the third-party apps installed on a connected phone (over `adb`; system apps are hidden). If more than one phone is ready, a **choose a phone** screen lists their serials first. Phones that are unauthorized or offline are shown as a note and cannot be picked. With one ready phone this step is skipped. Press enter on an app to pull it from that phone and scan it. `r` scans for phones and reloads the apps. If `adb` is missing, no phone is found, or no phone is ready, the screen shows why.
6. **Fetching** — spinner and a download progress bar with percent and MB counts, then **Scanning** while the APK is read.
7. **Batch scan** — pick **Batch scan a list of apps** on the menu (or press `b`). Type the path to a targets list file (for example `samples/nigeria-loan-apps-2026.txt`) and press enter. The run uses the default options: output folder `out/`, 4 apps at once, 5 minutes per app, and the APK cache. One status line per app shows as it finishes. Press `esc` to stop the run; apps that already finished are kept. When it ends, the screen shows the counts (ok, needs review, failed) and the paths of `out/index.html` and `out/summary.json`. Open `out/index.html` in a browser to read the table. Press enter to go back to the menu.
8. **Report** — six tabs: Overview, Permissions, Trackers, Network, Manifest, Raw JSON.

Keys:

| Key | Action |
| --- | --- |
| `↑` / `↓`, `j` / `k`, `enter`, `1`–`5` | on the landing screen: move the menu, run the item, or jump with a number |
| `f` | on the landing screen or the picker: type a package name or app name, get the APK and scan it |
| `d` | on the landing screen or the picker: list the third-party apps installed on a connected phone |
| `b` | on the landing screen: batch scan a targets list file |
| `enter` / `esc` | on the batch screens: start the batch from the typed list path / go back to the menu. While it runs, `esc` stops the run |
| `↑` / `↓`, `j` / `k` | in the phone picker, phone apps and Aptoide matches: move the selection |
| `enter` / `esc` | in the phone picker: use the selected phone / go back to the picker. In the phone apps: pull the selected app from that phone and scan it / go back to the picker |
| `r` | in the phone picker and phone apps: scan for phones again and reload the list |
| `enter` / `esc` | in the fetch input: fetch a package name, or search Aptoide for an app name / go back |
| `enter` / `esc` | in the Aptoide matches: fetch and scan the selected app / go back to the name input to search again |
| `esc` | while listing phone apps, searching or fetching: cancel and go back |
| `1`–`6` | jump to a tab |
| `tab` / `→` / `l` | next tab |
| `shift+tab` / `←` / `h` | previous tab |
| `j` / `k`, `↓` / `↑` | scroll one line |
| `d` / `u` | half page down / up |
| `pgdn` / `pgup` | full page down / up |
| `e` | export the JSON report to the current folder (`signet-<id>.json`) |
| `w` | write the HTML report to the current folder (`signet-<id>.html`) |
| `s` | scan another APK |
| `?` | help overlay |
| `q` | quit |

## CLI (for scripts and pipelines)

```bash
signet scan path/to/app.apk              # print a text report
signet scan path/to/app.apk -json        # print the full JSON report
signet scan path/to/app.apk --html r.html  # text report + HTML report
signet report path/to/app.apk            # HTML report from an APK -> signet-<id>.html
signet report report.json --out r.html   # HTML report from a saved JSON report
```

| Command | Option | Meaning |
| --- | --- | --- |
| `scan` | `-json`, `--json` | print the full report as JSON |
| `scan` | `--html <file.html>` | also write the self-contained HTML report to this file (a folder gets `signet-<id>.html`) |
| `report` | `--out <file.html>` | where to write the HTML report (default `signet-<id>.html`; a folder gets `signet-<id>.html`) |

## Fetch an APK (Play Store package)

```bash
signet fetch com.whatsapp                       # auto: device pull, then mirrors
signet fetch com.whatsapp -source device        # pull the installed copy with adb
signet fetch com.whatsapp -source apkpure       # download from APKPure
signet fetch com.whatsapp -source aptoide       # download from Aptoide
signet fetch com.whatsapp -o samples/wa.apk     # choose the output file
signet fetch com.whatsapp -source device -serial emulator-5554
```

`auto` tries a local device first (when `adb` is in PATH and the app is installed), then APKPure, then Aptoide.

| Option | Meaning |
| --- | --- |
| `-source auto\|device\|apkpure\|aptoide` | where to get the APK (default `auto`). The CLI `fetch` command takes an exact package name only; app name search is in the TUI |
| `-o <file or folder>` | output path (default `<package>.apk`) |
| `-serial <id>` | adb device serial, when more than one device is connected |

`fetch` also writes a small sidecar file next to the APK (`<file>.apk.source`) with the source name (`device`, `apkpure` or `aptoide`). A later `signet scan` reads it, so a fetched copy still counts as a phone or mirror copy when signers are compared.

The saved file is checked: it must be a valid APK for the package you asked for. If the mirror sends an app bundle (XAPK/APKS), `base.apk` is saved as the APK and the split APKs go into `<name>-splits/`. A device pull gets the installed copy and its splits.

> Mirrors are third-party sites. A file from a mirror is not proof that it is the same build that Play Store serves; check the SHA-256 and signature when that matters. Only fetch and scan apps you are allowed to test.

## Batch scan

`signet batch` scans a whole list of apps, one per run. You can also run it from the TUI menu item **Batch scan a list of apps** (key `b`), which uses the default options. From the terminal:

```bash
signet batch targets.txt -o out/ -j 4
```

The list file has one target per line. A line with dots is an exact package name (`com.loan.cash.credit.okash.nigeria`). Any other line is an app name. Blank lines and lines starting with `#` are skipped. A plain `# Label` comment directly above a package line gives the target name (for example `# Branch`). Comment headers can say where the list came from:

```
# source: FCCPC register of approved digital lenders + Play top loan apps
# fetched: 2026-12-21
ng.com.fairmoney.fairmoney
FairMoney
```

For each target Signet resolves the package (an app name is searched on Aptoide and accepted only on a clear match; otherwise the line is kept as `needs-review`), gets the APK, scans it, and writes `out/<package>/report.json` and `out/<package>/report.html`. APKs are kept in a cache keyed by package and SHA-256, so a second run reuses them and does not download again. A failed download is tried once more. One failure never stops the run.

It prints one status line per target and a final summary, and writes:

- `out/index.html` — one offline page (inline CSS, no scripts, no network) with the run date, sample size, mirror sources used, a short method and limits block, and a table sorted by risk score: app name, target name, mirror title (with a `name mismatch` flag), package, version, score with its score band (90-100, 70-89, 50-69, under 50), tracker count, dangerous permission count, top 3 findings and a link to each app's `report.html`.
- `out/summary.json` — every row, including `needs-review` and failed lines with the reason. A scanned row also has `targetName`, `mirrorTitle` and `nameMismatch` (true when the target name is not found in the mirror title or in the app's own name).

| Option | Meaning |
| --- | --- |
| `-o <folder>` | output folder (default `out`) |
| `-j <n>` | targets to run at the same time (default 4) |
| `-timeout <duration>` | timeout per target (default `5m`) |
| `-cache <folder>` | APK cache folder (default the user cache folder under `signet/batch`) |

## Layout

```
main.go                         CLI entry point (tui, scan, report, fetch, batch)
internal/batch/batch.go         batch runner: list parsing, name resolution, APK cache, summary.json
internal/batch/index.html       batch index.html template (inline CSS, no network)
internal/arsc/arsc.go           Android resource table (resources.arsc) parser, resolves the app label
internal/axml/axml.go           Android binary XML (AndroidManifest.xml) parser
internal/fetch/fetch.go         APK fetch from a device (adb) or a mirror (APKPure, Aptoide)
internal/report/report.go       HTML report writer (html/template, no network)
internal/report/report.html     HTML report template with inline CSS and print stylesheet
internal/scan/rules.go          permission explanations, tracker signatures, code patterns
internal/scan/scan.go           APK reader (base, splits, DEX, native libraries), findings, scoring, report model
internal/tui/tui.go             terminal UI (Bubble Tea)
internal/testapk/               builds a small APK in memory for the tests
docs/screens/                   README screenshots
.github/workflows/ci.yml        go vet and go test ./... on Go 1.22 (push and pull request)
.github/workflows/release.yml   release on v* tags with GoReleaser
.goreleaser.yaml                builds linux, darwin and windows (amd64, arm64) + checksums.txt
install.sh                      Linux/macOS installer (curl | sh)
```

Tests build their own small APK, so `go test ./...` works on a fresh clone without any APK files. The report tests use a fixed report and check the HTML content and escaping.

## Releases

Push a tag that starts with `v` (for example `v1.0.0`). The release workflow runs GoReleaser and publishes:

- `signet_<version>_<os>_<arch>.tar.gz` for Linux and macOS (`amd64`, `arm64`), and `.zip` for Windows.
- `checksums.txt` with the SHA-256 of each archive.

`install.sh` reads the latest release from GitHub, checks the archive against `checksums.txt`, and installs the binary.

## Notes

- The report id is the first 12 hex characters of the base APK SHA-256.
- The signer check reads the certificate from the APK Signing Block (v2/v3) or the v1 JAR signature. It shows the certificate but does not verify the signature. A different signer between a phone copy and a mirror copy is reported as a high finding. An expired certificate and a signer shared with other scanned apps are low findings. The signer history is kept in the Signet config folder (`signers.json`); set `SIGNET_HISTORY` to use another file. If the Signet history file does not exist yet, Signet reads and updates the old `apkscan/signers.json` file in the config folder instead, so scans from before the rename still count.
- JSON fields for auditors: each finding has `evidence` (file, match, snippet), and `risk.breakdown` lists the score parts. When the parts add up to more than 100, the score is capped at 100. The JSON schema is unchanged; the HTML report adds no fields.
- The HTML report is safe to open offline: inline CSS only, no scripts, no external files, and every value is escaped with `html/template`. In the TUI, `e` still writes JSON and `w` writes HTML.
- In the score and the sensitive permission count, a normal permission with weight 0 (internet, network state, vibration) is not counted as sensitive. It is still listed with its explanation.
- Split APKs are found in the sibling `<name>-splits/` folder that `fetch` creates. A split that cannot be read is reported as a low finding.
- Limits: DEX and `.so` files read up to 80 MB each; manifest up to 8 MB; `resources.arsc` up to 64 MB.
- Permissions and code signs are static hints, not proof of behaviour. A clean report is not a guarantee.
