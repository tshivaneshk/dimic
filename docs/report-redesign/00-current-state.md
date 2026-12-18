# Current State Defect Audit (Baseline Before Redesign)

This document records the defects identified in the prior report renderer and verified against `src/report.rs`, `src/storage.rs`, and real dynamic sessions:

1. **A1 (Dishonest MASVS status)**: Prior `compute_masvs_posture` marked domains with 0 executed hooks as `OBSERVED`. Fixed via 5-state `MasvsState` (`FAIL`, `PASS (verified)`, `NO ISSUE OBSERVED (exercised)`, `NOT EXERCISED`, `INCONCLUSIVE`).
2. **A2 (Network pass with skipped pinning & custom TrustManager)**: Prior code marked Network `PASS` when `cleartextPermitted=false`, ignoring skipped OkHttp hooks and unverified custom TrustManagers (`ADA-TLS-003`).
3. **A3 (`Live CVEs (0)` on unversioned dependencies)**: Unversioned components now show `Not assessable: version unknown`.
4. **A4 (Incomplete SBOM)**: Enriched SBOM merges APK metadata, runtime reflection, SDK stack signatures, and network hosts with confidence levels.
5. **A5 (Counter mismatches)**: Single canonical `build_report_model` pass computes `unknown_origin_count`, `unknown_origin_pct`, hook totals, and finding counts from `events.jsonl` and session artifacts.
6. **A6 (`Hooks active 10/19` vs 22)**: Replaced with explicit `planned / executed / idle / failed` breakdown.
7. **A7 (Hidden throttling)**: Added per-category throttling breakdown and security-category impact flag alongside the inline SVG completeness gauge.
8. **A8 (`COMMAND_EXEC [object Object]`)**: Collector serializer fixed; rule `ADA-EXEC-001` classifies framework telemetry calls as `INFORMATIONAL` and flags any legacy unserialized arguments.
9. **A9 (Flat SDK triage)**: Added `owner`, `known_behavior_of_sdk`, `fixable_by_app_team`, `suggested_action`, `severity_rationale`, salted `value_fingerprint`, and reproduction/verification steps.
10. **A10 (Sensitive identifiers in telemetry previews)**: Added `redact_report_text` across `report.model.json`, HTML, SARIF, CSV, and evidence viewers (with `--unsafe-include-secrets` isolated to `unsafe_unredacted_evidence.json`).
