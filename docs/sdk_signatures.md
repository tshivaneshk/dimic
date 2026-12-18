# Externalized Data Registries (`data/*.yaml`)

Universal classification rules live in versioned YAML under `data/` (embedded at compile time via `include_str!` so portable binaries work from any directory) instead of hardcoding package or SDK names inside Rust or JavaScript.

## 1. `data/sdk_signatures.yaml`
Maps package prefixes, network host suffixes, URL version regexes, and native `.so` names to canonical Maven/Native coordinates (`sdk_id`, `group_artifact`, `display_name`).
Used by:
- `analyzer_core::AttributionEngine`: Distinguishes `THIRD_PARTY_SDK` frames/URLs/hints from first-party `APP` code or `ANDROID_FRAMEWORK`.
- `dependency_detector::DependencyDetector`: Emits `DetectedDependency` items with Package URLs (`purl`) and extracts exact versions from endpoints (e.g., Facebook Graph `sdk_version=`).
- `session_manager::tls_matrix`: Classifies network destinations (`FIRST_PARTY`, `SDK (...)`, `CDN`, `UNKNOWN`).

## 2. `data/benign_commands.yaml`
Lists validated non-malicious subprocess probes (e.g., `which su`, `getprop`, `/system/bin/trigger_perfetto`) with optional SDK attribution filters so `vulnerability-engine` transitions false positives on `RES-001` into `SUPPRESSED` with an auditable `suppression_reason` while still flagging shell command injection (`sh -c`).

## 3. `data/sdk_advisories.yaml`
Tracks SDK minimum safe release guidance (`affected_below`) evaluated offline via Maven/SemVer numeric comparator in `intelligence-engine` alongside NVD, OSV, EPSS, and CISA KEV.
