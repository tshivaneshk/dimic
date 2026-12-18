# Report Pipeline Architecture

The reporting stage is compiled into the single Rust binary (`#![forbid(unsafe_code)]`) with zero external runtime or network dependencies:

```
session folder
  -> 1. ingest_session_dir (src/report_model.rs)  : validate JSONs + stream events.jsonl + verify manifest SHA-256
  -> 2. build_report_model (src/report_rules.rs)  : single canonical normalization, A1-A10 & B1-B10 analyzers, triage, redaction
  -> 3. render_session_deliverables (src/report.rs)
       ├── report/index.html        (offline single-file deliverable + sidebar TOC + print CSS)
       ├── report.html              (identical copy at session root for existing launchers)
       ├── report/evidence/*.html   (grouped, searchable category evidence viewers)
       ├── report/report.model.json (canonical machine-readable model)
       ├── report/findings.sarif    (SARIF 2.1.0 with full RULE_CATALOGUE, taxa, regions, invocations)
       └── report/findings.csv      (CSV export for issue trackers)
```
