# Measured Benchmarks & Known Limitations

## Synthetic Stream Benchmark (Windows x86_64 MSVC Release Build)

Command executed:
```powershell
.\target\release\android-dynamic-analyzer.exe benchmark --events 10000
```

Measured output (with `channel_capacity = 4096`, `db_batch_size = 128`, `db_flush_interval_ms = 250`, SQLite WAL mode):
- **Events received**: `10,000`
- **Events persisted to SQLite WAL**: `5,163`
- **Backpressure drops (bounded channel saturation)**: `6,263` (note: includes duplicate finding/dependency persistence operations dropped while the 4,096-slot bounded persistence channel was saturated; final rule findings are always flushed reliably at Step 5 of finalization)
- **Elapsed wall time**: `0.290 s`
- **Measured ingestion/evaluation throughput**: `34,461.1 events/sec`
- **Detected findings**: `1` (`CRYPTO-003` MD5 usage)

## End-to-End Mock Session Verification

Command executed:
```powershell
.\target\release\android-dynamic-analyzer.exe analyze --mock --package com.example.demo --no-tui --offline
```

Observed results:
- **Events**: `13` received, `12` persisted, `0` dropped, `1` malformed safely rejected
- **Findings**: `6`
- **Positive Controls**: `2`
- **Dependencies / Advisories**: `1` detected (`okhttp`), `1` offline advisory match
- **Report**: `report.html` (`30,659` bytes, standalone offline HTML with embedded CSS/JS)
- **Manifest verification**: `9` artifacts verified via SHA-256

## Limitations
- Real Android device / emulator instrumentation requires a connected ADB target (`adb devices`) with `frida-server` running (provisioned automatically by `Android-Frida-Manager.ps1`). No Android emulator was attached during host verification, so live Android hooking was not executed in this session; native Frida Core FFI initialization and local Windows process enumeration (`android-dynamic-analyzer.exe processes --serial local`) were verified against `frida-core.lib` `17.27.4`.
- Under extreme synthetic bursts (>30,000 events/sec), bounded Tokio channels drop excess `PersistOp` messages rather than growing memory unboundedly; increasing `session.channel_capacity` and `session.db_batch_size` in `config/*.toml` trades memory for higher burst absorption.
- `cargo-audit` is not installed on the build host, so automated crate advisory scanning was not executed.
