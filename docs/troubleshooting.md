# Troubleshooting Guide

## 1. Environment Check (`doctor`)
Run diagnostics first to inspect ADB, device root status, Frida version parity, Node.js (`observe.js` syntax), Python + Jinja2, YAML rules, and free disk space:
```powershell
android-dynamic-analyzer.exe doctor
```

## 2. Accounting Reconciliation Error in HTML Report
`reporting/report_generator.py` verifies `total_events_received == persisted + suppressed + sampled_out + dropped + malformed` and checks row counts against `evidence.sqlite`.
If you hit an accounting error on an older session captured before v4 schema upgrades, upgrade and normalize the session safely with `replay`:
```powershell
android-dynamic-analyzer.exe replay --source-session-dir reports\<old-session> --output-dir reports --offline
```

## 3. `--lab-unpin` Refused on Device
`--lab-unpin` installs active TrustManager/HostnameVerifier bypass probes only for controlled testing. It is intentionally blocked on physical non-debuggable devices (`ro.kernel.qemu != 1` and `ro.debuggable != 1`). Use an emulator (`emulator-*`) or debuggable/rooted lab image.

## 4. `UNKNOWN` Origin Events Exceeding Expected Rate
Pass the app's ProGuard/R8 `mapping.txt` to retrace obfuscated stack frames before attribution:
```powershell
android-dynamic-analyzer.exe analyze --package com.example.app --mapping .\mapping.txt
```

## 5. Offline Vulnerability Intelligence & False-Positive CVEs
- Unknown runtime dependency versions (`version: null`) are intentionally withheld from wildcard CVE matching so historical vulnerabilities are never falsely attributed.
- Refresh CISA KEV offline cache when network is available:
```powershell
android-dynamic-analyzer.exe vulnintel update
```
- Optional higher-rate NVD 2.0 enrichment is automatically enabled if `NVD_API_KEY` is set in the environment.
