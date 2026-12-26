use crate::at_rest::AtRestFindingSummary;
use crate::report_model::{
    format_human_rel_time, ingest_session_dir, redact_report_text, MasvsState, ReportConfig,
    ReportModel, ReportProfile,
};
use crate::report_rules::{build_enhanced_sarif_210, build_report_model};
use crate::storage::EvidenceManifest;
use crate::types::{
    atomic_write_str, AdvisoryMatch, ApiMonitorEntry, AppProfile, DestinationSummary,
    DetectedDependency, Finding, HookCoverage, PositiveControl, Result, SandboxDump,
    SessionSummary, Severity, TelemetrySummaryRow,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

pub struct ReportOptions {
    pub profile: ReportProfile,
    pub baseline: Option<std::path::PathBuf>,
    pub config_path: Option<std::path::PathBuf>,
    pub include_secrets: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            profile: ReportProfile::Developer,
            baseline: None,
            config_path: None,
            include_secrets: false,
        }
    }
}

pub fn render_session_deliverables(
    session_dir: &Path,
    opts: &ReportOptions,
) -> Result<ReportModel> {
    let cfg = ReportConfig::load_optional(opts.config_path.as_deref());
    let model = build_report_model(
        session_dir,
        opts.profile,
        opts.baseline.as_deref(),
        cfg,
        opts.include_secrets,
    )?;

    let report_dir = session_dir.join("report");
    let evidence_dir = report_dir.join("evidence");
    fs::create_dir_all(&evidence_dir)?;

    let sarif = build_enhanced_sarif_210(&model, opts.include_secrets);
    let sarif_json = serde_json::to_string_pretty(&sarif)?;
    if !session_dir.join("manifest.json").exists() {
        atomic_write_str(&session_dir.join("findings.sarif"), &sarif_json)?;
    }
    atomic_write_str(&report_dir.join("findings.sarif"), &sarif_json)?;

    let model_json = serde_json::to_string_pretty(&model)?;
    atomic_write_str(&report_dir.join("report.model.json"), &model_json)?;

    let csv_str = build_findings_csv(&model, opts.include_secrets);
    atomic_write_str(&report_dir.join("findings.csv"), &csv_str)?;

    if opts.include_secrets {
        let ingested = ingest_session_dir(session_dir)?;
        let raw_bundle = serde_json::json!({
            "warning": "UNREDACTED SENSITIVE ARTIFACTS - DO NOT DISTRIBUTE EXTERNALLY",
            "session_id": ingested.summary.session_id,
            "raw_findings": ingested.raw_findings,
        });
        atomic_write_str(
            &report_dir.join("unsafe_unredacted_evidence.json"),
            &serde_json::to_string_pretty(&raw_bundle)?,
        )?;
    }

    render_evidence_pages(&evidence_dir, session_dir, &model, opts.include_secrets)?;

    let html = render_main_html(&model);
    atomic_write_str(&report_dir.join("index.html"), &html)?;
    atomic_write_str(&session_dir.join("report.html"), &html)?;

    Ok(model)
}

pub fn render_report_from_session_dir(session_dir: &Path) -> Result<()> {
    let _ = render_session_deliverables(session_dir, &ReportOptions::default())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn render_html_report(
    session_dir: &Path,
    _summary: &SessionSummary,
    _findings: &[Finding],
    _controls: &[PositiveControl],
    _coverage: &[HookCoverage],
    _deps: &[DetectedDependency],
    _advisories: &[AdvisoryMatch],
    _destinations: &[DestinationSummary],
    _at_rest: &[AtRestFindingSummary],
    _manifest: Option<&EvidenceManifest>,
) -> Result<()> {
    render_report_from_session_dir(session_dir)
}

#[allow(clippy::too_many_arguments)]
pub fn render_html_report_to(
    out_path: &Path,
    _summary: &SessionSummary,
    _app_profile: Option<&AppProfile>,
    _findings: &[Finding],
    _controls: &[PositiveControl],
    _coverage: &[HookCoverage],
    _deps: &[DetectedDependency],
    _advisories: &[AdvisoryMatch],
    _destinations: &[DestinationSummary],
    _at_rest: &[AtRestFindingSummary],
    _sandbox_dump: &SandboxDump,
    _api_monitor: &[ApiMonitorEntry],
    _telemetry: &[TelemetrySummaryRow],
    _manifest: Option<&EvidenceManifest>,
) -> Result<()> {
    let Some(session_dir) = out_path.parent() else {
        return Ok(());
    };
    let model = render_session_deliverables(session_dir, &ReportOptions::default())?;
    if out_path != session_dir.join("report.html") {
        let html = render_main_html(&model);
        atomic_write_str(out_path, &html)?;
    }
    Ok(())
}

fn build_findings_csv(model: &ReportModel, include_secrets: bool) -> String {
    let salt = format!("{}-report-salt", model.session_id);
    let mut csv = String::from(
        "finding_id,rule_id,lifecycle,severity,owner,fixable_by_app_team,confidence,title,masvs,cwe,occurrences,first_seen,last_seen,evidence\n",
    );
    for f in &model.findings {
        let ev = redact_report_text(&f.evidence_summary, &salt, include_secrets);
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_cell(&f.finding_id),
            csv_cell(&f.rule_id),
            csv_cell(f.lifecycle.as_str()),
            csv_cell(f.severity.as_str()),
            csv_cell(f.owner.as_str()),
            f.fixable_by_app_team,
            csv_cell(&f.confidence),
            csv_cell(&f.title),
            csv_cell(&f.masvs_ids.join(";")),
            csv_cell(&f.cwe_ids.join(";")),
            f.occurrence_count,
            csv_cell(&f.first_seen_rel),
            csv_cell(&f.last_seen_rel),
            csv_cell(&ev),
        );
    }
    csv
}

fn csv_cell(s: &str) -> String {
    let formula_risk = matches!(
        s.as_bytes().first(),
        Some(b'=') | Some(b'+') | Some(b'-') | Some(b'@') | Some(b'\t') | Some(b'\r')
    );
    let neutralized = if formula_risk {
        format!("'{s}")
    } else {
        s.to_string()
    };
    let needs = neutralized.contains(',')
        || neutralized.contains('"')
        || neutralized.contains('\n')
        || neutralized.contains('\r');
    let escaped = neutralized.replace('"', "\"\"");
    if needs {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

fn render_evidence_pages(
    evidence_dir: &Path,
    session_dir: &Path,
    model: &ReportModel,
    include_secrets: bool,
) -> Result<()> {
    let ingested = ingest_session_dir(session_dir)?;
    let salt = format!("{}-report-salt", model.session_id);
    let started = model.target_summary.started_at;

    struct EvGroup {
        first_seq: u64,
        time: String,
        event: String,
        origin: String,
        count: u64,
        payload: String,
        stack: Vec<String>,
    }

    let mut by_cat: BTreeMap<String, BTreeMap<String, EvGroup>> = BTreeMap::new();
    for ev in &ingested.events {
        if ev.category == "HOOK" || (ev.category == "SESSION" && ev.event == "FLUSH_SUMMARY") {
            continue;
        }
        let cat = ev.category.to_ascii_lowercase();
        let raw_payload = ev
            .fields
            .iter()
            .take(5)
            .filter_map(|(k, v)| match v {
                serde_json::Value::Null => None,
                serde_json::Value::String(s) => Some(format!("{k}={s}")),
                other => Some(format!("{k}={other}")),
            })
            .collect::<Vec<_>>()
            .join(" | ");
        let clean_payload = redact_report_text(&raw_payload, &salt, include_secrets);
        // Group noise like repetitive temp file writes by event + normalized prefix
        let norm_key = format!(
            "{}:{}:{}",
            ev.event,
            ev.origin.as_str(),
            clean_payload
                .split('=')
                .take(2)
                .collect::<Vec<_>>()
                .join("=")
                .chars()
                .take(70)
                .collect::<String>()
        );
        let cat_map = by_cat.entry(cat).or_default();
        let grp = cat_map.entry(norm_key).or_insert_with(|| EvGroup {
            first_seq: ev.seq,
            time: format_human_rel_time(ev.timestamp, started),
            event: ev.event.clone(),
            origin: ev.origin.as_str().to_string(),
            count: 0,
            payload: clean_payload.clone(),
            stack: ev
                .stack
                .as_deref()
                .map(|s| {
                    s.split('|')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .take(8)
                        .map(|f| redact_report_text(f, &salt, include_secrets))
                        .collect()
                })
                .unwrap_or_default(),
        });
        grp.count += 1;
    }

    for (cat, groups) in by_cat {
        let ev_script = "var q=document.getElementById('evq');if(q){q.addEventListener('input',function(){var v=q.value.toLowerCase();document.querySelectorAll('#evt tbody tr').forEach(function(r){r.style.display=!v||r.textContent.toLowerCase().indexOf(v)!==-1?'':'none';});});}";
        let ev_csp_hash = script_csp_sha256(ev_script);
        let mut h = String::with_capacity(16 * 1024);
        h.push_str(&html_head_with_script_hash(&ev_csp_hash));
        let _ = write!(
            h,
            "<title>Evidence: {} — {}</title></head><body><div class=\"ev-wrap\">",
            esc(&cat.to_ascii_uppercase()),
            esc(&model.package_name)
        );
        let _ = write!(
            h,
            "<p><a href=\"../index.html\">&larr; Back to Main Report</a></p><h1>Evidence Viewer: {} ({} grouped records)</h1>",
            esc(&cat.to_ascii_uppercase()),
            groups.len()
        );
        h.push_str("<input id=\"evq\" type=\"search\" placeholder=\"Filter evidence...\" style=\"width:100%;max-width:420px;padding:7px;margin:10px 0;border:1px solid var(--border);border-radius:6px\">");
        h.push_str("<table id=\"evt\"><thead><tr><th>Seq</th><th>Time</th><th>API Event</th><th>Origin</th><th>Hits</th><th>Redacted Arguments &amp; Stack</th></tr></thead><tbody>");
        for g in groups.values().take(400) {
            let stk = if g.stack.is_empty() {
                String::new()
            } else {
                format!(
                    "<details><summary>Stack ({})</summary><pre class=\"code\">{}</pre></details>",
                    g.stack.len(),
                    esc(&g.stack.join("\n"))
                )
            };
            let _ = write!(
                h,
                "<tr id=\"seq-{}\"><td><code>seq-{}</code></td><td>{}</td><td><code>{}</code></td><td><span class=\"pill\">{}</span></td><td>{}</td><td><code>{}</code>{stk}</td></tr>",
                g.first_seq,
                g.first_seq,
                esc(&g.time),
                esc(&g.event),
                esc(&g.origin),
                g.count,
                esc(&g.payload),
            );
        }
        let _ = write!(
            h,
            "</tbody></table><script>{ev_script}</script></div></body></html>"
        );
        atomic_write_str(&evidence_dir.join(format!("{cat}.html")), &h)?;
    }
    Ok(())
}

pub fn render_main_html(model: &ReportModel) -> String {
    let mut html = String::with_capacity(64 * 1024);
    html.push_str(&render_main_head());
    let _ = write!(
        html,
        "<title>Dynamic Security Report — {} ({})</title></head><body>",
        esc(&model.package_name),
        esc(&model.app_version)
    );

    if model.manifest_verification.present && !model.manifest_verification.verified {
        let _ = write!(
            html,
            r##"<div class="tamper-banner" role="alert">INTEGRITY ALERT: SHA-256 manifest verification failed ({} modified/missing file(s)). Treat evidence with caution.</div>"##,
            model.manifest_verification.failed_count
        );
    }

    // Top mobile bar + Sticky Desktop Sidebar TOC
    html.push_str(
        r##"<div class="layout">
<aside class="sidebar" aria-label="Report navigation">
  <div class="sb-brand">
    <div><strong>Android Dynamic Analyzer</strong></div>
    <div class="muted" style="font-size:.75rem">v"##,
    );
    html.push_str(env!("CARGO_PKG_VERSION"));
    let _ = write!(
        html,
        r##" &bull; {}</div>
  </div>
  <nav class="toc">
    <a href="#verdict">1. Cover &amp; Verdict</a>
    <a href="#exec">2. Executive Summary</a>
    <a href="#scope">3. Scope &amp; Limitations</a>
    <a href="#findings">4. Findings ({})</a>
    <a href="#masvs">5. MASVS v2 Matrix</a>
    <a href="#surface">6. Attack Surface</a>
    <a href="#network">7. Network &amp; Privacy</a>
    <a href="#storage">8. Data at Rest</a>
    <a href="#sbom">9. Supply Chain SBOM</a>
    <a href="#coverage">10. Evidence Quality</a>
    <a href="#appendix">11. Appendices</a>
  </nav>
  <div style="margin-top:auto;padding-top:12px">
    <button type="button" id="theme-btn" class="btn">Toggle Theme</button>
    <button type="button" id="print-btn" class="btn" style="margin-top:6px">Print / PDF</button>
  </div>
</aside>
<main class="main">"##,
        esc(&format!("{:?}", model.profile)),
        model.findings.len(),
    );

    // 1. Cover & Verdict Band
    let start_h = format_human_rel_time(
        model.target_summary.started_at,
        model.target_summary.started_at,
    );
    let end_h = format_human_rel_time(
        model.target_summary.ended_at,
        model.target_summary.started_at,
    );
    let dur_s = (model.target_summary.ended_at - model.target_summary.started_at)
        .num_seconds()
        .max(0);
    let gauge_pct = model.completeness.completeness_pct.clamp(0.0, 100.0);
    let gauge_dash = (gauge_pct * 1.13).round();

    let _ = write!(
        html,
        r##"<section id="verdict" class="panel hero">
  <div class="row-between">
    <div>
      <div class="eyebrow">DYNAMIC SECURITY ASSESSMENT</div>
      <h1><code>{pkg}</code> <span class="pill">v{ver}</span></h1>
      <p class="muted">Session <code>{sid}</code> &bull; Device {model_dev} (Android {arel} API {sdk}, {abi}) &bull; Window {start_h} to {end_h} ({dur_m}m {dur_rem}s)</p>
    </div>
    <div class="gauge-box" title="Percentage of runtime events persisted vs total emitted">
      <svg width="88" height="52" viewBox="0 0 88 52" aria-label="Evidence completeness {gauge_pct:.1}%">
        <path d="M 8 44 A 36 36 0 0 1 80 44" fill="none" stroke="var(--border)" stroke-width="8" stroke-linecap="round"/>
        <path d="M 8 44 A 36 36 0 0 1 80 44" fill="none" stroke="var(--accent)" stroke-width="8" stroke-linecap="round" stroke-dasharray="{gauge_dash} 114"/>
        <text x="44" y="42" text-anchor="middle" font-size="13" font-weight="700" fill="currentColor">{gauge_pct:.0}%</text>
      </svg>
      <div class="muted" style="font-size:.7rem;text-align:center">Evidence kept</div>
    </div>
  </div>
  <div class="verdict-bar">
    <span class="sev-badge sev-{risk}">{risk}</span>
    <span>{verdict}</span>
  </div>
</section>"##,
        pkg = esc(&model.package_name),
        ver = esc(&model.app_version),
        sid = esc(&model.session_id),
        model_dev = esc(&model.target_summary.device.model),
        arel = esc(&model.target_summary.device.android_release),
        sdk = model.target_summary.device.sdk_int,
        abi = esc(&model.target_summary.device.abi),
        dur_m = dur_s / 60,
        dur_rem = dur_s % 60,
        risk = model.overall_risk.as_str(),
        verdict = esc(&model.overall_verdict),
    );

    // 2. Executive Summary
    html.push_str(r##"<section id="exec" class="panel"><h2>2. Executive Summary</h2>"##);
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for f in &model.findings {
        if f.lifecycle == crate::report_model::FindingLifecycle::Suppressed {
            continue;
        }
        match f.severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low | Severity::Info => low += 1,
        }
    }
    let _ = write!(
        html,
        r##"<div class="kpi-grid">
  <div class="kpi"><div class="kl">Critical</div><div class="kv crit">{crit}</div></div>
  <div class="kpi"><div class="kl">High</div><div class="kv high">{high}</div></div>
  <div class="kpi"><div class="kl">Medium</div><div class="kv med">{med}</div></div>
  <div class="kpi"><div class="kl">Low / Info</div><div class="kv low">{low}</div></div>
  <div class="kpi"><div class="kl">Hooks Run</div><div class="kv">{hex}/{hplan}</div></div>
  <div class="kpi"><div class="kl">SBOM / CVEs</div><div class="kv">{sbom}/{adv}</div></div>
  <div class="kpi"><div class="kl">Endpoints</div><div class="kv">{ep}</div></div>
  <div class="kpi"><div class="kl">Unknown Origin</div><div class="kv">{unk} ({unk_pct:.1}%)</div></div>
</div>"##,
        hex = model.hook_breakdown.executed,
        hplan = model.hook_breakdown.planned,
        sbom = model.sbom.len(),
        adv = model.advisories.len(),
        ep = model.network_endpoints.len(),
        unk = model.unknown_origin_count,
        unk_pct = model.unknown_origin_pct,
    );

    if !model.not_tested_items.is_empty() {
        html.push_str(
            "<div class=\"callout\"><strong>What was not exercised / inconclusive:</strong><ul>",
        );
        for nt in &model.not_tested_items {
            let _ = write!(html, "<li>{}</li>", esc(nt));
        }
        html.push_str("</ul></div>");
    }

    html.push_str("<h3>Top Prioritized Findings</h3>");
    if model.findings.is_empty() {
        html.push_str("<p class=\"muted\">No findings triggered during exercised flows.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Severity</th><th>Rule</th><th>Owner</th><th>App Fixable</th><th>Title</th></tr></thead><tbody>");
        for f in model.findings.iter().take(5) {
            let _ = write!(
                html,
                "<tr><td><span class=\"sev-badge sev-{}\">{}{}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td><td><a href=\"#f-{}\">{}</a></td></tr>",
                f.severity.as_str(),
                sev_icon(f.severity),
                f.severity.as_str(),
                esc(&f.rule_id),
                esc(f.owner.as_str()),
                if f.fixable_by_app_team { "Yes" } else { "No (SDK/Platform)" },
                esc(&f.finding_id),
                esc(&f.title),
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</section>");

    // 3. Scope, Method & Timeline
    let _ = write!(
        html,
        r##"<section id="scope" class="panel"><h2>3. Scope, Methodology &amp; Limitations</h2>
<div class="kv-grid">
  <div><strong>Tool &amp; Schema:</strong> android-dynamic-analyzer v{tver} (model {sver})</div>
  <div><strong>Attach Mode &amp; Root:</strong> {mode} / {root} (PID {pid})</div>
  <div><strong>Environment:</strong> {em} | serial <code>{serial}</code> | proc {parch}</div>
  <div><strong>Termination:</strong> {term} (process exit status not separately captured as crash/ANR unless tombstone logged)</div>
  <div><strong>Hooks Summary:</strong> {hplan} planned / {hex} executed / {hidle} idle / {hfail} failed</div>
  <div><strong>Run Date:</strong> {gen}</div>
</div>"##,
        tver = env!("CARGO_PKG_VERSION"),
        sver = esc(&model.schema_version),
        mode = esc(model.target_summary.attach_mode.as_str()),
        root = esc(&model.target_summary.device.root_mode),
        pid = model.target_summary.pid,
        em = if model.target_summary.device.is_emulator {
            "Android Emulator"
        } else {
            "Physical Device"
        },
        serial = esc(&model.target_summary.device.serial),
        parch = esc(&model.target_summary.device.process_arch),
        term = esc(&model.target_summary.termination_reason),
        hplan = model.hook_breakdown.planned,
        hex = model.hook_breakdown.executed,
        hidle = model.hook_breakdown.idle,
        hfail = model.hook_breakdown.failed,
        gen = esc(&model.generated_at),
    );
    if !model.timeline.is_empty() {
        html.push_str("<details><summary>Execution Timeline (key milestones)</summary><table><thead><tr><th>Time</th><th>Event</th><th>Detail</th></tr></thead><tbody>");
        for tl in &model.timeline {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                esc(&tl.rel_time),
                esc(&tl.kind),
                esc(&tl.detail),
            );
        }
        html.push_str("</tbody></table></details>");
    }
    html.push_str("</section>");

    // 4. Filterable Findings Register
    let _ = write!(
        html,
        r##"<section id="findings" class="panel"><h2>4. Findings Register ({})</h2>
<div class="toolbar">
  <select id="f-sev" aria-label="Filter by severity"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>
  <select id="f-own" aria-label="Filter by owner"><option value="">All owners</option><option>FIRST_PARTY</option><option>THIRD_PARTY_SDK</option><option>PLATFORM</option></select>
  <input id="f-q" type="search" placeholder="Search findings, rules, evidence..." aria-label="Search findings">
</div>"##,
        model.findings.len()
    );
    if model.findings.is_empty() {
        html.push_str("<p class=\"muted\">No findings triggered during this session.</p>");
    } else {
        for f in &model.findings {
            let ev_link_html = if f.evidence_links.is_empty() {
                String::new()
            } else if is_safe_href(&f.evidence_links[0]) {
                format!(
                    " &bull; <a href=\"{}\">Open Evidence ({})</a>",
                    esc(&f.evidence_links[0]),
                    f.events_jsonl_line
                        .map_or_else(|| "events".into(), |l| format!("events.jsonl:{l}"))
                )
            } else {
                String::new()
            };
            let _ = write!(
                html,
                r##"<article id="f-{fid}" class="finding-card" data-sev="{sev}" data-own="{own}">
  <div class="row-between">
    <div><span class="sev-badge sev-{sev}">{icon}{sev}</span> <strong>{title}</strong> <code>{rid}</code></div>
    <div class="muted" style="font-size:.82rem">{life} &bull; {own} &bull; fixable={fix} &bull; hits={hits}</div>
  </div>
  <p style="margin:8px 0 4px">{desc}</p>
  <div class="meta-line"><strong>Proof:</strong> <code>{proof}</code> &bull; <strong>Evidence:</strong> <code>{evsum}</code>{evlink}</div>
  <div class="meta-line"><strong>Classification:</strong> {masvs} | {mastg} | {cwe} | Confidence {conf} | Window {t1} to {t2}</div>
  <details><summary>Triage rationale, remediation &amp; verification</summary>
    <p><strong>Severity rationale:</strong> {rat}</p>
    <p><strong>Suggested action:</strong> {act}</p>
    <p><strong>Remediation:</strong> {rem}</p>
    <p><strong>Verification:</strong> {ver}</p>
    <p><strong>False-positive notes:</strong> {fpn}</p>
    {tax}
    {stk}
  </details>
</article>"##,
                fid = esc(&f.finding_id),
                sev = f.severity.as_str(),
                own = f.owner.as_str(),
                icon = sev_icon(f.severity),
                title = esc(&f.title),
                rid = esc(&f.rule_id),
                life = esc(f.lifecycle.as_str()),
                fix = f.fixable_by_app_team,
                hits = f.occurrence_count,
                desc = esc(&f.description),
                proof = esc(&f.proof),
                evsum = esc(&f.evidence_summary),
                evlink = ev_link_html,
                masvs = esc(&f.masvs_ids.join(", ")),
                mastg = esc(&f.mastg_ids.join(", ")),
                cwe = esc(&f.cwe_ids.join(", ")),
                conf = esc(&f.confidence),
                t1 = esc(&f.first_seen_rel),
                t2 = esc(&f.last_seen_rel),
                rat = esc(&f.severity_rationale),
                act = esc(&f.suggested_action),
                rem = esc(&f.remediation),
                ver = esc(&f.verification_steps),
                fpn = esc(&f.false_positive_notes),
                tax = if f.taxonomy_references.is_empty() {
                    String::new()
                } else {
                    let items: Vec<String> = f
                        .taxonomy_references
                        .iter()
                        .map(|t| {
                            if is_safe_href(&t.url) {
                                format!(
                                    "<a href=\"{}\" target=\"_blank\" rel=\"noopener\"><code>{}</code></a> ({})",
                                    esc(&t.url),
                                    esc(&t.id),
                                    esc(&t.title),
                                )
                            } else {
                                format!("<code>{}</code> ({})", esc(&t.id), esc(&t.title))
                            }
                        })
                        .collect();
                    format!(
                        "<p><strong>Standards &amp; Guidance:</strong> {}</p>",
                        items.join(" &bull; ")
                    )
                },
                stk = if f.stack_frames.is_empty() {
                    String::new()
                } else {
                    format!(
                        "<pre class=\"code\">{}</pre>",
                        esc(&f.stack_frames.join("\n"))
                    )
                },
            );
        }
    }
    html.push_str("</section>");

    // 5. 5-State OWASP MASVS v2 / MASTG Matrix
    html.push_str(r##"<section id="masvs" class="panel"><h2>5. OWASP MASVS v2 / MASTG Coverage Matrix</h2>
<table><thead><tr><th>Domain</th><th>Verdict</th><th>Hooks (Exec/Plan)</th><th>Linked Rules</th><th>Rationale</th></tr></thead><tbody>"##);
    for m in &model.masvs_matrix {
        let cls = match m.state {
            MasvsState::Fail => "crit",
            MasvsState::PassVerified => "ok",
            MasvsState::Inconclusive => "med",
            MasvsState::NoIssueObserved | MasvsState::NotExercised => "muted",
        };
        let _ = write!(
            html,
            "<tr><td><strong>{}</strong><br><span class=\"muted\">{}</span></td><td class=\"{cls}\"><strong>{} {}</strong></td><td>{}/{}</td><td><code>{}</code></td><td>{}</td></tr>",
            esc(&m.domain),
            esc(&m.control_id),
            esc(m.state.icon()),
            esc(m.state.label()),
            m.hooks_executed,
            m.hooks_planned,
            esc(&m.linked_findings.join(", ")),
            esc(&m.rationale),
        );
    }
    html.push_str("</tbody></table></section>");

    // 6. Attack Surface
    html.push_str(r##"<section id="surface" class="panel"><h2>6. Target Identification &amp; Attack Surface</h2>"##);
    if let Some(p) = &model.app_profile {
        let sha_short = p.signing_cert_sha256.as_deref().unwrap_or("Not collected");
        let _ = write!(
            html,
            r##"<div class="kv-grid" style="margin-bottom:12px">
  <div><strong>Package / Version:</strong> <code>{pkg}</code> v{v} (code {vc})</div>
  <div><strong>SDK Range:</strong> min {min} / target {tgt} (UID {uid})</div>
  <div><strong>Flags:</strong> debuggable=<code>{dbg}</code> | allowBackup=<code>{bak}</code> | cleartext=<code>{clr}</code></div>
  <div><strong>Cert SHA-256:</strong> <span class="trunc"><code title="{sha}">{sha}</code> <button type="button" class="copy-btn" data-copy="{sha}">Copy</button></span></div>
  <div><strong>APK Path:</strong> <span class="trunc"><code>{src}</code></span></div>
  <div><strong>Signer Subject:</strong> <code>{subj}</code></div>
</div>"##,
            pkg = esc(&p.package),
            v = esc(p.version_name.as_deref().unwrap_or("unknown")),
            vc = p.version_code.map_or_else(|| "?".into(), |c| c.to_string()),
            min = p
                .min_sdk_version
                .map_or_else(|| "?".into(), |s| s.to_string()),
            tgt = p
                .target_sdk_version
                .map_or_else(|| "?".into(), |s| s.to_string()),
            uid = p.uid.map_or_else(|| "?".into(), |u| u.to_string()),
            dbg = p.debuggable,
            bak = p.allow_backup,
            clr = p
                .cleartext_permitted
                .map_or_else(|| "unknown".into(), |c| c.to_string()),
            sha = esc(sha_short),
            src = esc(p.source_dir.as_deref().unwrap_or("Not collected")),
            subj = esc(p.signing_subject.as_deref().unwrap_or("Not collected")),
        );
    } else {
        html.push_str(
            "<p class=\"muted\">App profile not collected (ENVIRONMENT_PROBE missing).</p>",
        );
    }

    if !model.exported_triage.is_empty() {
        let _ = write!(
            html,
            "<h3>Exported Components Triage ({})</h3><table><thead><tr><th>Type</th><th>Component</th><th>Permission</th><th>Risk Tier</th></tr></thead><tbody>",
            model.exported_triage.len()
        );
        for c in &model.exported_triage {
            let _ = write!(
                html,
                "<tr><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                esc(&c.kind),
                esc(&c.name),
                esc(c.permission.as_deref().unwrap_or("NONE")),
                esc(&c.risk_tier),
            );
        }
        html.push_str("</tbody></table>");
    }

    if !model.permissions_posture.is_empty() {
        let _ = write!(
            html,
            "<details><summary>Permissions Posture ({} declared)</summary><table><thead><tr><th>Permission</th><th>Risk</th><th>Granted</th><th>Exercised</th></tr></thead><tbody>",
            model.permissions_posture.len()
        );
        for pr in &model.permissions_posture {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&pr.name),
                esc(&pr.risk_level),
                pr.granted,
                pr.exercised,
            );
        }
        html.push_str("</tbody></table></details>");
    }
    html.push_str("</section>");

    // 7. Network & Privacy
    let _ = write!(
        html,
        r##"<section id="network" class="panel"><h2>7. Network Communications ({} endpoints) &amp; Trackers ({})</h2>"##,
        model.network_endpoints.len(),
        model.trackers.len()
    );
    if model.network_endpoints.is_empty() {
        html.push_str("<p class=\"muted\">No outbound network endpoints recorded.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Endpoint</th><th>Classification</th><th>Attribution Basis</th><th>TLS</th><th>HTTP</th><th>Total</th></tr></thead><tbody>");
        for e in model.network_endpoints.iter().take(100) {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td class=\"muted\">{}</td><td>{}</td><td class=\"{}\">{}</td><td>{}</td></tr>",
                esc(&e.host),
                esc(&e.classification),
                esc(&e.reason),
                e.tls_count,
                if e.cleartext_count > 0 { "crit" } else { "ok" },
                e.cleartext_count,
                e.total_requests,
            );
        }
        html.push_str("</tbody></table>");
    }
    if !model.trackers.is_empty() {
        html.push_str("<h3>Third-Party Tracker &amp; SDK Data Flows</h3><table><thead><tr><th>SDK</th><th>Purpose</th><th>Identifiers Observed</th><th>Source</th></tr></thead><tbody>");
        for t in &model.trackers {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                esc(&t.display_name),
                esc(&t.purpose),
                esc(&t.identifiers.join(", ")),
                esc(&t.evidence),
            );
        }
        html.push_str("</tbody></table>");
    }
    if !model.logcat_summary.is_empty() {
        html.push_str("<h3>Logcat Leakage Summary (by origin &amp; level)</h3><table><thead><tr><th>Origin / Level</th><th>Calls</th></tr></thead><tbody>");
        for (k, cnt) in &model.logcat_summary {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{cnt}</td></tr>",
                esc(k)
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</section>");

    // 8. Data at Rest
    let _ = write!(
        html,
        r##"<section id="storage" class="panel"><h2>8. Data at Rest Inventory ({} stores)</h2>"##,
        model.storage_assets.len()
    );
    if model.storage_assets.is_empty() {
        html.push_str(
            "<p class=\"muted\">At-rest inspection not collected or no sandbox files found.</p>",
        );
    } else {
        html.push_str("<table><thead><tr><th>Kind</th><th>Path</th><th>Encrypted</th><th>Sensitivity</th><th>Owner</th><th>Detail</th></tr></thead><tbody>");
        for sa in &model.storage_assets {
            let _ = write!(
                html,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><span class=\"pill\">{}</span></td><td>{}</td><td class=\"muted\">{}</td></tr>",
                esc(&sa.kind),
                esc(&sa.path),
                if sa.encrypted { "Yes" } else { "Plaintext" },
                esc(&sa.sensitivity),
                esc(&sa.owner),
                esc(&sa.detail),
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</section>");

    // 9. Supply Chain SBOM
    let _ = write!(
        html,
        r##"<section id="sbom" class="panel"><h2>9. Supply Chain SBOM ({} components) &amp; Vulnerability Status</h2>"##,
        model.sbom.len()
    );
    if model.sbom.is_empty() {
        html.push_str("<p class=\"muted\">No third-party libraries identified.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Component</th><th>Version</th><th>Vulnerability Lookup Status</th><th>Confidence</th><th>Source</th></tr></thead><tbody>");
        for c in &model.sbom {
            let _ = write!(
                html,
                "<tr><td><code>{}</code><br><span class=\"muted\">{}</span></td><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                esc(&c.name),
                esc(&c.purpose),
                esc(c.version.as_deref().unwrap_or("unknown")),
                esc(&c.version_status),
                esc(&c.confidence),
                esc(&c.detection_source),
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</section>");

    // 10. Evidence Quality & Coverage + Delta
    let _ = write!(
        html,
        r##"<section id="coverage" class="panel"><h2>10. Coverage &amp; Evidence Quality</h2>
<p><strong>Event Funnel:</strong> {recv} total emitted = {pers} persisted ({pct:.1}%) + {throt} throttled + {drop} dropped + {mal} malformed.</p>"##,
        recv = model.completeness.total_received,
        pers = model.completeness.persisted,
        pct = model.completeness.completeness_pct,
        throt = model.completeness.throttled,
        drop = model.completeness.dropped,
        mal = model.completeness.malformed,
    );
    if !model.completeness.throttled_by_category.is_empty() {
        html.push_str("<p><strong>Throttled by category:</strong> ");
        for (idx, (cat, n)) in model.completeness.throttled_by_category.iter().enumerate() {
            if idx > 0 {
                html.push_str(", ");
            }
            let _ = write!(html, "<code>{}: {n}</code>", esc(cat));
        }
        let sec_note = if model.completeness.security_categories_throttled.is_empty() {
            "No security-critical TLS/Crypto/WebView categories were throttled."
        } else {
            "Note: repeated calls in security categories hit cooldown throttling."
        };
        let _ = write!(html, " &mdash; {sec_note}</p>");
    }
    if !model.data_quality.is_empty() {
        html.push_str("<div class=\"callout\"><strong>Data Quality Notices:</strong><ul>");
        for dq in &model.data_quality {
            let _ = write!(
                html,
                "<li>[{}] <code>{}</code>: {}</li>",
                esc(&dq.severity),
                esc(&dq.source),
                esc(&dq.message)
            );
        }
        html.push_str("</ul></div>");
    }

    if let Some(d) = &model.delta {
        let _ = write!(
            html,
            "<h3>Session Delta vs Baseline (<code>{}</code>)</h3><p>New findings: {} | Resolved: {} | Unchanged: {} | New hosts: {} | New SDKs: {}</p>",
            esc(&d.baseline_session_id),
            d.new_findings.len(),
            d.resolved_findings.len(),
            d.unchanged_findings.len(),
            d.new_hosts.len(),
            d.new_sdks.len(),
        );
    }

    html.push_str("<p><strong>Evidence Viewer Pages:</strong> ");
    let mut ev_cats: Vec<String> = model
        .telemetry_summary
        .iter()
        .map(|t| t.category.to_ascii_lowercase())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    ev_cats.sort();
    for c in ev_cats {
        let _ = write!(
            html,
            "<a class=\"pill\" href=\"evidence/{c}.html\">{c}</a> ",
            c = esc(&c)
        );
    }
    html.push_str("</p>");

    html.push_str("<details><summary>Hook Coverage Details (22+ probes)</summary><table><thead><tr><th>Subsystem</th><th>Hook</th><th>Status</th><th>Execs</th><th>Note</th></tr></thead><tbody>");
    for h in &model.coverage {
        let _ = write!(
            html,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
            esc(&h.subsystem),
            esc(&h.hook_name),
            esc(&h.status),
            h.execution_count,
            esc(h.reason.as_deref().unwrap_or("")),
        );
    }
    html.push_str("</tbody></table></details></section>");

    // 11. Appendices (Rule Catalogue, Glossary, Manifest Hashes, Repro)
    html.push_str(
        r##"<section id="appendix" class="panel"><h2>11. Appendices &amp; Chain of Custody</h2>"##,
    );
    let _ = write!(
        html,
        "<p><strong>Reproducibility Command:</strong> <code>android-dynamic-analyzer analyze --package {} --mode {}</code></p>",
        esc(&model.package_name),
        esc(model.target_summary.attach_mode.as_str())
    );
    html.push_str("<details><summary>Rule Catalogue (all registered rules)</summary><table><thead><tr><th>Rule ID</th><th>MASVS</th><th>MASTG</th><th>CWE</th><th>Title</th><th>Fired</th></tr></thead><tbody>");
    for r in &model.rule_catalogue {
        let _ = write!(
            html,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&r.rule_id),
            esc(&r.masvs_id),
            esc(&r.mastg_id),
            esc(&r.cwe),
            esc(&r.title),
            r.fired_count,
        );
    }
    html.push_str("</tbody></table></details>");

    if model.manifest_verification.present {
        let _ = write!(
            html,
            "<h3>Evidence Manifest Verification ({} OK, {} Failed)</h3><table><thead><tr><th>Artifact</th><th>Bytes</th><th>Status</th><th>SHA-256</th></tr></thead><tbody>",
            model.manifest_verification.verified_count,
            model.manifest_verification.failed_count
        );
        for e in &model.manifest_verification.entries {
            let _ = write!(
                html,
                "<tr><td><code>{}</code></td><td>{}</td><td><strong>{}</strong></td><td><span class=\"trunc\"><code>{}</code></span></td></tr>",
                esc(&e.relative_path),
                e.size_bytes,
                esc(&e.status),
                esc(&e.expected_sha256),
            );
        }
        html.push_str("</tbody></table>");
    }
    html.push_str("</section></main></div>");
    html.push_str(&render_main_foot());
    html
}

fn sev_icon(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "[!!] ",
        Severity::High => "[!] ",
        Severity::Medium => "[*] ",
        Severity::Low => "[i] ",
        Severity::Info => "[-] ",
    }
}

fn is_safe_href(url: &str) -> bool {
    let t = url.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        return true;
    }
    if lower.starts_with("evidence/") && !lower.contains("..") && !lower.contains(':') {
        return true;
    }
    false
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn script_csp_sha256(script_body: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(script_body.as_bytes());
    format!("'sha256-{}'", base64_encode(&digest))
}

fn html_head_with_script_hash(script_hash: &str) -> String {
    format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src {script_hash}; img-src data:">{HTML_STYLE}"##
    )
}

const HTML_STYLE: &str = r##"
<style>
:root{--bg:#f8fafc;--panel:#ffffff;--alt:#f1f5f9;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--accent:#0f766e;--crit:#b91c1c;--high:#c2410c;--med:#a16207;--low:#1d4ed8;--ok:#15803d}
:root[data-theme=dark]{--bg:#0b1120;--panel:#111827;--alt:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#94a3b8;--accent:#2dd4bf}
@media(prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0b1120;--panel:#111827;--alt:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#94a3b8;--accent:#2dd4bf}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5;font-size:15px}
.tamper-banner{background:#991b1b;color:#fff;padding:12px 16px;font-weight:700;text-align:center}
.layout{display:flex;min-height:100vh}.sidebar{width:230px;flex-shrink:0;position:sticky;top:0;height:100vh;overflow-y:auto;background:var(--panel);border-right:1px solid var(--border);padding:16px;display:flex;flex-direction:column;gap:8px}
.sb-brand{border-bottom:1px solid var(--border);padding-bottom:10px}.toc{display:flex;flex-direction:column;gap:4px}.toc a{color:var(--muted);text-decoration:none;font-size:.86rem;padding:4px 6px;border-radius:5px}.toc a:hover{background:var(--alt);color:var(--text)}
.main{flex:1;min-width:0;max-width:1160px;padding:24px}.panel{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:18px;margin-bottom:16px}
.eyebrow{font-size:.72rem;letter-spacing:.08em;text-transform:uppercase;color:var(--accent);font-weight:700}
h1{font-size:1.45rem;margin:4px 0}h2{font-size:1.15rem;margin:0 0 12px;border-bottom:1px solid var(--border);padding-bottom:6px}h3{font-size:.98rem;margin:14px 0 8px}
.row-between{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.verdict-bar{margin-top:12px;padding:10px 12px;background:var(--alt);border-left:4px solid var(--accent);border-radius:4px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;font-weight:600}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px;margin-bottom:14px}.kpi{background:var(--alt);border:1px solid var(--border);border-radius:6px;padding:8px 10px}
.kl{font-size:.72rem;text-transform:uppercase;color:var(--muted);font-weight:600}.kv{font-size:1.25rem;font-weight:700;font-variant-numeric:tabular-nums}
.kv-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px;font-size:.88rem}
.crit{color:var(--crit)}.high{color:var(--high)}.med{color:var(--med)}.low{color:var(--low)}.ok{color:var(--ok)}.muted{color:var(--muted)}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;background:var(--alt);border:1px solid var(--border);color:var(--text);text-decoration:none}
.sev-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:.74rem;font-weight:700}.sev-CRITICAL{background:#fee2e2;color:#991b1b}.sev-HIGH{background:#ffedd5;color:#9a3412}.sev-MEDIUM{background:#fef9c3;color:#854d0e}.sev-LOW{background:#dbeafe;color:#1e40af}.sev-INFO{background:var(--alt);color:var(--muted)}
.finding-card{border:1px solid var(--border);border-radius:6px;padding:12px;margin-bottom:10px}.meta-line{font-size:.83rem;color:var(--muted);margin-bottom:4px}
.callout{background:var(--alt);border-left:3px solid var(--med);padding:10px 12px;margin:10px 0;border-radius:4px;font-size:.88rem}.callout ul{margin:6px 0 0 18px;padding:0}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}.toolbar select,.toolbar input{padding:6px 8px;border:1px solid var(--border);border-radius:6px;background:var(--bg);color:var(--text)}
.btn{width:100%;background:var(--alt);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;cursor:pointer;font-size:.84rem}
.copy-btn{font-size:.72rem;padding:1px 6px;border:1px solid var(--border);background:var(--alt);color:var(--text);border-radius:4px;cursor:pointer}
.trunc code{display:inline-block;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}
table{width:100%;border-collapse:collapse;font-size:.85rem;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top}th{background:var(--alt)}
code,pre.code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;background:var(--alt);border:1px solid var(--border);border-radius:4px;padding:1px 4px;font-size:.8rem}pre.code{padding:8px;overflow-x:auto}
.ev-wrap{max-width:1280px;margin:0 auto;padding:20px}
@media(max-width:860px){.layout{flex-direction:column}.sidebar{width:100%;height:auto;position:static}.toc{flex-direction:row;flex-wrap:wrap}}
@media print{.sidebar,.toolbar,.btn,.copy-btn{display:none!important}.main{max-width:100%;padding:0}.panel{break-inside:avoid-page;border:none;padding:8px 0}}
</style>"##;

const MAIN_SCRIPT: &str = r##"function cp(t){if(navigator.clipboard)navigator.clipboard.writeText(t);}
function filterFindings(){var sEl=document.getElementById('f-sev'),oEl=document.getElementById('f-own'),qEl=document.getElementById('f-q');var s=sEl?sEl.value:'',o=oEl?oEl.value:'',q=qEl?qEl.value.toLowerCase():'';document.querySelectorAll('.finding-card').forEach(function(c){var okS=!s||c.getAttribute('data-sev')===s;var okO=!o||c.getAttribute('data-own')===o;var okQ=!q||c.textContent.toLowerCase().indexOf(q)!==-1;c.style.display=(okS&&okO&&okQ)?'':'none';});try{location.hash=encodeURIComponent(s+'|'+o+'|'+q);}catch(_){}}
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});
(function(){var sEl=document.getElementById('f-sev'),oEl=document.getElementById('f-own'),qEl=document.getElementById('f-q'),pEl=document.getElementById('print-btn');
if(sEl)sEl.addEventListener('change',filterFindings);
if(oEl)oEl.addEventListener('change',filterFindings);
if(qEl)qEl.addEventListener('input',filterFindings);
if(pEl)pEl.addEventListener('click',function(){window.print();});
document.querySelectorAll('.copy-btn[data-copy]').forEach(function(btn){btn.addEventListener('click',function(){cp(btn.getAttribute('data-copy')||'');});});
var b=document.getElementById('theme-btn');try{var t=localStorage.getItem('ada_theme');if(t)document.documentElement.setAttribute('data-theme',t);}catch(_){}
if(b)b.addEventListener('click',function(){var d=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',d);try{localStorage.setItem('ada_theme',d)}catch(_){}});})();"##;

fn render_main_head() -> String {
    html_head_with_script_hash(&script_csp_sha256(MAIN_SCRIPT))
}

fn render_main_foot() -> String {
    format!("<script>{MAIN_SCRIPT}</script></body></html>")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn href_filter_blocks_javascript_and_data_schemes() {
        assert!(is_safe_href("https://mas.owasp.org/MASVS/"));
        assert!(is_safe_href("http://example.com"));
        assert!(is_safe_href("evidence/network.html#e-1"));
        assert!(!is_safe_href("javascript:alert(1)"));
        assert!(!is_safe_href("data:text/html,<script>alert(1)</script>"));
        assert!(!is_safe_href("evidence/../secret.html"));
    }

    #[test]
    fn csv_cell_neutralizes_formulas() {
        assert_eq!(csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_cell("+1+1"), "'+1+1");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("ok,val"), "\"ok,val\"");
    }
}
