# Rule Authoring Guide (`rules/runtime_rules.yaml`)

Declarative behavioral rules, catalogue metadata, and positive controls live in `rules/runtime_rules.yaml`. At startup or via `update-rules`, `android-dynamic-analyzer` overlays disk and SHA-256-verified cached remote feeds onto the embedded baseline and validates CVSS v3.1 vectors and regular expressions before evaluation. Rules cannot execute shell commands or arbitrary code.

## Supported Match Fields & Condition Operators
Each entry under `runtime_rules` matches `match_category`, `match_events`, optional `origins` / `exclude_origins`, optional `skip_when_ignore_debuggable`, and `conditions[]` (`eq`, `ne`, `in`, `contains`, `not_contains`, `starts_with`, `not_starts_with`, `regex`, `bitmask_any`, `gt`, `lt`, `exists`). String templates (`dedupe_key_template`, `proof_template`, `evidence_summary_template`) interpolate `{field|fallback}` and `{$target_package}`.

## Online Feed Sync & Offline Fallback
Run to refresh `rules/runtime_rules.yaml`, `data/sdk_signatures.yaml`, OWASP MASVS v2 controls, and MITRE CWE definitions into `databases/`:
```powershell
android-dynamic-analyzer.exe update-rules --cache-dir databases
```
Pass `--offline` to `analyze` or omit `--sync-rules` on `report` for deterministic offline execution.
