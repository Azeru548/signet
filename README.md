# Signet

See what an Android app really does before you install it.

`signet` (Signet) is a terminal tool (TUI + CLI) for developers, security researchers and auditors.
It reads an APK file and builds a plain-language privacy report:

- **Risk score (0–100)** with a score breakdown (each finding and the points it adds, plus sensitive permissions), and a list of findings, from low to high.
- **Signer**: who signed the APK, the certificate SHA-256 fingerprint, the validity dates, and the signature scheme (v1, v2 or v3). Signet also remembers the signer of each app it scans on this computer. It uses that history to compare copies of the same app from a phone and from a mirror, and to flag apps that share a signer.
- **Permissions**, with dangerous ones explained in simple words.
- **Tracking and ad libraries** found in the app code (DEX files and native `.so` libraries).
- **Servers it talks to** (domains in the code) and any unencrypted `http://` addresses.
- **Risky code signs**: accessibility services, device admin, dynamic code loading, SMS code, device ID reads, overlay windows, and more. Each code finding shows its evidence: the file (for example `classes.dex` or a `.so` library), the pattern that matched, and a short text snippet around the match. Up to 3 matches are listed per finding. That lets you check if a finding is real or a false alarm.
- **Manifest facts**: package, app label (read from `resources.arsc`), version, SDK levels, debuggable flag, backup flag, exported components.
- **Split APKs and native libraries**: split APKs in the `<name>-splits/` folder next to the APK are scanned too, and `.so` libraries are listed and checked for the same signs.

Static analysis only. The app is read, never installed or run.

## Requirements

Go 1.22 or newer. No Android SDK needed. To list or pull an installed app from a phone, you also need `adb` (Android platform-tools) and a phone with USB debugging on.

## Build

```bash
cd signet
go build -o signet .
```

## TUI (interactive terminal UI)

```bash
signet tui                 # opens the landing menu
signet tui app.apk         # scans that file right away
```

Screens:

1. **Landing screen** — big SIGNET banner, a one-line explanation and a menu: Scan an APK file, Fetch an app by name or package, Apps on a connected phone, Quit. Move with `↑`/`↓` (or `j`/`k`) and press enter, or press `1`–`4`. The shortcuts `s`, `f` and `d` also work, and `esc` from any screen returns here.
2. **File picker** — walk folders, pick an APK with enter. Press `f` to fetch a Play Store app instead, or `d` to list the apps on a connected phone.
3. **Fetch input** — type a package name (for example `com.whatsapp`) and press enter to fetch it, or type part of an app name (for example `whatsapp`) and press enter to search Aptoide. A package name has dots, so Signet can tell the two apart.
4. **Aptoide matches** — when you search by name, Signet lists the Aptoide matches with app name, package and version. Move with `↑`/`↓` (or `j`/`k`), press enter to pick one, or `esc` to go back and edit the name. A search with no matches shows the error on the input screen.
5. **Phone apps** — press `d` on the menu or the picker to list the third-party apps installed on a connected phone (over `adb`; system apps are hidden). If more than one phone is ready, a **choose a phone** screen lists their serials first: move with `↑`/`↓` (or `j`/`k`) and press enter to use one. Phones that are unauthorized or offline are shown as a note and cannot be picked. With one ready phone this step is skipped. Then move through the app list with `↑`/`↓` (or `j`/`k`) and press enter to pull the picked app from that phone and scan it. `r` scans for phones and reloads the apps (for example after you connect a phone or install an app). If `adb` is missing, no phone is found, or no phone is ready, the screen shows why; `r` tries again and `esc` goes back.
6. **Fetching** — spinner and a download progress bar with percent and MB counts. Signet fetches the picked package (phone first with `adb`, then APKPure, then Aptoide), saves it as `<package>.apk`, and scans it right away. For a phone pick it pulls only from the phone. Press `esc` to cancel: the download stops, the partial file is removed, and you go back to where you started: the Aptoide matches or the phone apps list with your pick still selected, or the fetch input when you typed a package name. **Scanning** — spinner while the APK is read.
7. **Report** — six tabs: Overview, Permissions, Trackers, Network, Manifest, Raw JSON.

Keys:

| Key | Action |
| --- | --- |
| `↑` / `↓`, `j` / `k`, `enter`, `1`–`4` | on the landing screen: move the menu, run the item, or jump with a number |
| `f` | on the landing screen or the picker: type a package name or app name, get the APK and scan it |
| `d` | on the landing screen or the picker: list the third-party apps installed on a connected phone |
| `↑` / `↓`, `j` / `k` | in the phone picker and phone apps: move the selection |
| `enter` / `esc` | in the phone picker: use the selected phone / go back to the picker. In the phone apps: pull the selected app from that phone and scan it / go back to the picker |
| `r` | in the phone picker and phone apps: scan for phones again and reload the list |
| `enter` / `esc` | in the fetch input: fetch a package name, or search Aptoide for an app name / go back |
| `enter` / `esc` | in the Aptoide matches: fetch and scan the selected app / go back to the name input to search again |
| `↑` / `↓`, `j` / `k` | in the Aptoide matches: move the selection |
| `esc` | while listing phone apps, searching or fetching: cancel and go back (to the matches list or phone apps list after a pick, or to the input after a typed package) |
| `1`–`6` | jump to a tab |
| `tab` / `→` / `l` | next tab |
| `shift+tab` / `←` / `h` | previous tab |
| `j` / `k`, `↓` / `↑` | scroll one line |
| `d` / `u` | half page down / up |
| `pgdn` / `pgup` | full page down / up |
| `e` | export the JSON report to the current folder (`signet-<id>.json`) |
| `s` | scan another APK |
| `?` | help overlay |
| `q` | quit |

## CLI (for scripts and pipelines)

```bash
signet scan path/to/app.apk          # print a text report
signet scan path/to/app.apk -json    # print the full JSON report
```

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

Mirrors are third-party sites. A file from a mirror is not proof that it is the same build that Play Store serves; check the SHA-256 and signature when that matters. Only fetch and scan apps you are allowed to test.

## Layout

```
main.go                    CLI entry point (tui, scan, fetch)
internal/arsc/arsc.go      Android resource table (resources.arsc) parser, resolves the app label
internal/axml/axml.go      Android binary XML (AndroidManifest.xml) parser
internal/fetch/fetch.go    APK fetch from a device (adb) or a mirror (APKPure, Aptoide)
internal/fetch/fetch_test.go
internal/scan/rules.go     permission explanations, tracker signatures, code patterns
internal/scan/scan.go      APK reader (base, splits, DEX, native libraries), findings, scoring, report model
internal/tui/tui.go        terminal UI (Bubble Tea)
internal/tui/tui_test.go   model and view tests
testdata/                  local test APKs (not committed)
```

## Notes

- The report id is the first 12 hex characters of the base APK SHA-256.
- The signer check reads the certificate from the APK Signing Block (v2/v3) or the v1 JAR signature. It shows the certificate but does not verify the signature. A different signer between a phone copy and a mirror copy is reported as a high finding. An expired certificate and a signer shared with other scanned apps are low findings. The signer history is kept in the Signet config folder (`signers.json`); set `SIGNET_HISTORY` to use another file. If the Signet history file does not exist yet, Signet reads and updates the old `apkscan/signers.json` file in the config folder instead, so scans from before the rename still count.
- JSON fields for auditors: each finding has `evidence` (file, match, snippet), and `risk.breakdown` lists the score parts. When the parts add up to more than 100, the score is capped at 100.
- In the score and the sensitive permission count, a normal permission with weight 0 (internet, network state, vibration) is not counted as sensitive. It is still listed with its explanation.
- Split APKs are found in the sibling `<name>-splits/` folder that `fetch` creates. A split that cannot be read is reported as a low finding.
- Limits: DEX and `.so` files read up to 80 MB each; manifest up to 8 MB; `resources.arsc` up to 64 MB.
- Permissions and code signs are static hints, not proof of behaviour. A clean report is not a guarantee.
