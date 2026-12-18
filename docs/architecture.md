# Architecture — Android Dynamic Security Analysis Framework

## Design Principles & Boundaries (`AGENTS.md`)
- **Single-Binary Rust Engine (`src/*`)**: Self-contained `android-dynamic-analyzer.exe` enforcing `#![forbid(unsafe_code)]` across 100% of Rust code, using `std::thread` and bounded `mpsc::sync_channel(4096)` queues.
- **On-Demand `frida-inject` Streaming (`src/injector.rs`)**: Downloads and caches the exact-ABI `frida-inject` binary locally on demand, pushes it over ADB as root (`su-0` / `su-c`), and streams `@@ADA@@` JSON lines from stdout (`observe.js` + `instrumentation/bridges/java.js` compressed into the binary via `build.rs`).
- **Manual Interactive Capture (`src/lib.rs`, `src/main.rs`)**: Sessions run interactively (`--duration 0` default, stopped via `Ctrl+C`) or for a fixed timeout (`--duration <secs>`) while the tester manually exercises the target application.
- **Zero-False-Positive Verifier (`src/verifier.rs`)**: Only emits runtime-proven findings from active in-process security probes or exact-version live CVE matches. OS/framework noise and speculative signals are discarded.
- **Live Vulnerability Intelligence (`src/vuln_intel.rs`)**: Uses `ureq 3.6.0` (with proxy and custom root CA support) to match concrete extracted dependency versions (`src/version.rs`) against OSV.dev, NIST NVD 2.0, CISA KEV, and FIRST EPSS.
- **Rooted At-Rest Inspection & Self-Contained Reporting (`src/at_rest.rs`, `src/storage.rs`, `src/report.rs`, `src/diff.rs`)**: Inspects `/data/data/<pkg>` for verified secrets/permissions, writes `events.jsonl`, `findings.json`, `findings.sarif` (SARIF 2.1.0), `runtime_sbom.cdx.json` (CycloneDX 1.5 VEX), dark/light `report.html`, and SHA-256 `manifest.json`.
- **PowerShell (`Android-Frida-Manager.ps1`, `setup.ps1`, `build.ps1`)**: Interactive device/APK selection, split APK ABI repair, toolchain checks, and release packaging.
