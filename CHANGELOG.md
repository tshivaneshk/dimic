# Changelog

All notable changes to the Android Dynamic Security Analysis Framework (`dimic`) are documented in this file.

## [Unreleased] - Dynamic Analysis & Reporting Updates
### Added
- **5-State Finding Model & Gating**: `CONFIRMED`, `LIKELY`, `POTENTIAL`, `INFORMATIONAL` (backwards-compatible with `OBSERVED`), and `SUPPRESSED` with explicit `suppression_reason`, `missing_evidence`, and CVSS gating (null CVSS unless `CONFIRMED` or `LIKELY`).
- **R8 Retracing & Origin Attribution**: Added `Retracer` (`--mapping` ProGuard/R8 `mapping.txt`) and `AttributionEngine` driven by `data/sdk_signatures.yaml` + structural/path/category heuristics (`APP`, `THIRD_PARTY_SDK`, `ANDROID_FRAMEWORK`, `UNKNOWN`).
- **Context-Aware Evaluation**: Added bitwise `PendingIntent` flag decoder (`PendingIntent.FLAG_*`) and benign command classification via `data/benign_commands.yaml`.
- **Upgraded Frida Instrumentation (`observe.js`)**: Complete `EVENT_TO_HOOK` mapping (recording `EXECUTED` status & counts), bounded security stacks, `SecretKeySpec` low-entropy checks, `ENVIRONMENT_PROBE`, `META-INF/*.version` version extraction, `BaseDexClassLoader`, `ObjectInputStream`, `Window.setFlags`, and emulator-guarded `--lab-unpin`.
- **Intelligence Engine & CycloneDX 1.5 VEX**: Maven/SemVer numeric+qualifier comparison (`version.rs`), batched OSV `/v1/querybatch`, FIRST EPSS enrichment, conditional ETag on CISA KEV, optional `NVD_API_KEY`, `data/sdk_advisories.yaml`, Priority scoring, VEX states (`exploitable`/`in_triage`/`not_affected`), and PURL + confidence on dependencies. Unknown versions are withheld from wildcard CVE matching.
- **Dynamic Operations & Diagnostics**: Added `driver.rs` (`drive` + `--drive-policy`), `at_rest.rs` (`--at-rest`), `tls_matrix.rs` (`network_destinations.json` + `--lab-unpin` emulator guard), `diff.rs` (`diff`), `replay`, `doctor`, and `vulnintel {update|scan}`.
- **10-Section HTML Report & Accounting Reconciliation**: Added hard accounting self-check (`received == persisted + suppressed + sampled_out + dropped + malformed` and SQLite row parity), dark/light toggle, Suppressed/Informational audit section, Destination Map, Priority/VEX table, and optional `--pdf` export.
- **Schema Validation**: Added SARIF 2.1.0 and CycloneDX 1.5 VEX structure integration tests.

### Fixed
- Eliminated `DEDUP:SUMMARY` persistence into the `events` table; throttled events are folded strictly into `total_events_suppressed`.
- Fixed redaction structural-key false positives (e.g., `className`, `authority`, `hookName`).
- Tightened causal correlation in `correlation-engine` to require matching `(pid, tid)` + call-prefix overlap or shared token/fingerprint.
