# AGENTS.md — Android Dynamic Security Analysis Framework

## Architecture & Boundaries
- **Single-Binary Rust Engine (`src/*`)**: Self-contained `android-dynamic-analyzer.exe` enforcing `#![forbid(unsafe_code)]` across 100% of Rust code. Owns on-demand `frida-inject` provisioning/streaming over ADB, `std::thread` + bounded `mpsc::sync_channel` pipeline, dedicated dynamic monitor live TUI (`ratatui`/`crossterm` with `--no-tui`/non-TTY fallback), R8 retracing, secret redaction, runtime-proof verification, live OSV.dev / NVD / CISA KEV / FIRST EPSS matching, rooted at-rest inspection, JSONL/SARIF 2.1.0/CycloneDX 1.5 VEX/HTML reporting, and SHA-256 manifest verification.
- **Frida JavaScript (`observe.js` + `instrumentation/bridges/java.js`)**: Embedded compressed inside the binary via `build.rs`. Runs inside the target Android process only, filtering Android OS/framework noise at hook entry, extracting concrete runtime versions (`META-INF/*.version`, `pom.properties`, reflection, app `.so`), performing active `TrustManager`/`HostnameVerifier` probes, and streaming `@@ADA@@` JSON lines to stdout.
- **Externalized Data Registry (`data/sdk_signatures.yaml`)**: Universal SDK attribution patterns with zero app-specific hardcoding.
- **PowerShell (`Android-Frida-Manager.ps1`, `setup.ps1`, `build.ps1`)**: Interactive device/APK selection, split APK ABI repair helpers, toolchain validation, release packaging, and launching `android-dynamic-analyzer.exe`.

## Verification Rules
Before claiming completion, verify:
- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `node -c observe.js`
- `powershell -ExecutionPolicy Bypass -File .\build.ps1 -Configuration Release -Locked -PackagePortable`
