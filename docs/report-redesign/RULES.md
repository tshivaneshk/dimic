# Generic Rule Catalogue (`src/report_rules.rs`)

All rules live in `RULE_CATALOGUE` with no hardcoded app names or hostnames. Both fired and non-firing rules are emitted into `report.model.json`, `findings.sarif` (`tool.driver.rules`), and the HTML Rule Catalogue appendix.

Categories covered:
- **TLS / Network**: `ADA-TLS-001`, `ADA-TLS-002`, `ADA-TLS-003`, `ADA-NET-001`, `ADA-NET-002`, `ADA-NET-003`
- **Cryptography**: `ADA-CRYPTO-001` .. `ADA-CRYPTO-006`
- **Storage & Privacy**: `ADA-STOR-001` .. `ADA-STOR-004`, `ADA-STOR-006`, `ADA-PRIV-001`
- **Platform / Components / WebView / IPC**: `ADA-COMP-001`, `ADA-COMP-002`, `ADA-WEB-001`, `ADA-IPC-001`
- **Resilience / Process / Libload**: `ADA-RES-001` .. `ADA-RES-003`, `ADA-EXEC-001`
