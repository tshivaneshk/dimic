# Report Specification (`report/index.html`)

- **Size & Performance**: Main `index.html` stays well under 400 KB; raw grouped telemetry lives in `report/evidence/<category>.html`.
- **Accessibility & Print**: WCAG 2.2 AA contrast, sticky sidebar TOC, `prefers-color-scheme` + manual dark/light toggle, `prefers-reduced-motion`, printable `@media print` stylesheet, non-color status icons paired with text labels.
- **5-State MASVS Verdicts**: `FAIL`, `PASS (verified)`, `NO ISSUE OBSERVED (exercised)`, `NOT EXERCISED`, `INCONCLUSIVE (instrumentation gap)`.
