# Android Dynamic Analyzer (dimic)

`android-dynamic-analyzer` runs Frida hooks against Android applications on rooted phones and emulators, checks live vulnerability feeds, and writes offline HTML, SARIF, CSV, and CycloneDX reports.

It compiles to a single Rust executable (`#![forbid(unsafe_code)]`) and downloads the matching `frida-inject` binary for the device ABI on demand instead of embedding `frida-core`. The analyzer has no external Python or SQLite runtime requirement and works from any cloned directory.

## What it does

- Attaches to a running process or spawns an app with `frida-inject` over ADB root (`uid=0`, `su 0`, or `su -c`) on Android 7 through Android 16 (`arm64`, `arm`, `x86_64`, `x86`).
- Shows a 5-tab live terminal monitor (`Overview`, `API Monitor`, `Findings`, `Network & Deps`, `Hooks`) while you drive the app manually, and falls back to plain logs when stdout or stdin is not a terminal or when `--no-tui` is passed.
- Captures Java and native activity across TLS, HTTP/cleartext, DNS lookups, socket `connect`, BoringSSL/OpenSSL `SSL_write`, Cipher/SecretKeySpec/PBEKeySpec/KeyPairGenerator, SharedPreferences, SQLite, files, WebViews, PendingIntents, Broadcasts, ContentResolver, Clipboard, `ProcessBuilder`/`Runtime.exec`, and root/debugger checks.
- Evaluates runtime telemetry against declarative rules in `rules/runtime_rules.yaml` and attributes events to `APP`, `THIRD_PARTY_SDK`, or `ANDROID_FRAMEWORK` using `data/sdk_signatures.yaml` and optional ProGuard/R8 mapping files. Both feeds sync over HTTPS with SHA-256 cache verification and fall back to embedded baselines when `--offline` is set.
- Syncs OWASP MASVS v2 control statements and MITRE CWE weakness descriptions (`data/taxonomy_enrichment.json` baseline plus live upstream fetches) to enrich HTML findings, `report.model.json`, and SARIF 2.1.0 outputs.
- Queries OSV.dev, NIST NVD 2.0, CISA KEV, and FIRST EPSS when libraries expose concrete versions, and marks unversioned libraries as `Not assessable: version unknown` instead of reporting 0 CVEs.
- Inspects `/data/data/<package>` at rest for plaintext secrets, cookie jars, SQLite encryption headers, and file permissions.
- Writes a single canonical report model (`report/report.model.json`) along with an offline HTML report (`report/index.html` and `report.html`), paginated category evidence pages (`report/evidence/*.html`), SARIF 2.1.0 (`findings.sarif`), CSV (`report/findings.csv`), CycloneDX 1.5 VEX (`runtime_sbom.cdx.json`), and a SHA-256 `manifest.json`.

## Prerequisites

- Android SDK `adb` in `PATH` and a rooted device or emulator (`Android 7+`)
- Rust toolchain (`cargo` and `rustc`) to build from source
- Node.js (optional, used by CI to run `node -c observe.js`)
- PowerShell 5.1+ on Windows if using `Android-Frida-Manager.ps1`

## Build and run

Clone the repository anywhere and build:

```powershell
git clone https://github.com/tshivaneshk/dimic.git
cd dimic
cargo build --bin android-dynamic-analyzer --release --locked
```

On Windows, `build.ps1` builds the release binary and copies the minimal runtime bundle into `dist/`:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Configuration Release -Locked -PackagePortable
```

Check device connectivity, root access, Frida release lookup, and OSV.dev/KEV reachability:

```powershell
.\target\release\android-dynamic-analyzer.exe doctor
```

Run an interactive analysis session while clicking through the app on your device (press `q`, `Esc`, or `Ctrl+C` in the terminal when done):

```powershell
.\target\release\android-dynamic-analyzer.exe analyze --package com.example.app
```

Or launch the interactive PowerShell wrapper to pick a device, app, and mode from a menu:

```powershell
powershell -ExecutionPolicy Bypass -File .\Android-Frida-Manager.ps1
```

## Useful CLI commands

```powershell
# Timed headless capture (exits after 30 seconds)
.\target\release\android-dynamic-analyzer.exe analyze --package com.example.app --mode spawn --duration 30 --no-tui

# Update cached rules, SDK signatures, OWASP MASVS controls, and CWE metadata
.\target\release\android-dynamic-analyzer.exe update-rules

# Re-render report with executive, developer, or auditor profile and a baseline diff
.\target\release\android-dynamic-analyzer.exe report --session-dir .\reports\<session> --profile executive --baseline .\reports\<previous-session>

# Re-render report after refreshing online rules and taxonomy feeds (applies new rules retroactively to recorded events)
.\target\release\android-dynamic-analyzer.exe report --session-dir .\reports\<session> --sync-rules

# Verify SHA-256 integrity of session artifacts
.\target\release\android-dynamic-analyzer.exe verify --session-dir .\reports\<session>

# Update local CISA KEV cache
.\target\release\android-dynamic-analyzer.exe vulnintel update
```

## Development checks and contributing

Every pull request into `main` runs GitHub Actions CI (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `node -c observe.js`, `cargo test --all-targets --locked`, and `cargo build --release --locked`).

Direct pushes to `main` are disabled by branch protection. To contribute:

1. Create a branch off `main`.
2. Make your changes and verify all local checks pass.
3. Open a pull request for repository owner review and merge.
