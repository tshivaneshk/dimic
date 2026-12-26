#![forbid(unsafe_code)]

pub mod adb;
pub mod at_rest;
pub mod attribution;
pub mod diff;
pub mod injector;
pub mod report;
pub mod report_model;
pub mod report_rules;
pub mod retrace;
pub mod rules_feed;
pub mod storage;
pub mod tui;
pub mod types;
pub mod verifier;
pub mod version;
pub mod vuln_intel;

use crate::adb::AdbClient;
use crate::attribution::{redact_event_in_place, AttributionEngine};
use crate::injector::{
    build_agent_script, ensure_frida_inject_on_device, resolve_frida_version, ActiveInjection,
    StreamMsg,
};
use crate::report::{render_session_deliverables, ReportOptions};
use crate::report_model::ReportProfile;
use crate::report_rules::{build_enhanced_sarif_210, build_report_model};
use crate::retrace::Retracer;
use crate::rules_feed::RuleFeedManager;
use crate::storage::{export_session_artifacts, generate_manifest, JsonlEventWriter};
use crate::tui::{LiveConsole, LiveConsoleState, LiveSessionMeta};
use crate::types::{
    atomic_write_str, sanitize_filename, AnalyzerError, ApiMonitorEntry, AttachMode, EventOrigin,
    HookCoverage, Result, RuntimeEvent, SessionSummary, TelemetrySummaryRow,
};
use crate::verifier::Verifier;
use crate::vuln_intel::LiveVulnIntel;
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct AnalyzeConfig {
    pub serial: Option<String>,
    pub package: String,
    pub pid: Option<u32>,
    pub mode: AttachMode,
    pub duration_secs: u64,
    pub no_at_rest: bool,
    pub ignore_debuggable: bool,
    pub lab_unpin: bool,
    pub no_stack: bool,
    pub offline: bool,
    pub frida_version: Option<String>,
    pub mapping_path: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub open_report: bool,
    pub no_tui: bool,
    pub hints_path: Option<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpcProbeResult {
    pub component_kind: String,
    pub target: String,
    pub status: String, // "EXPOSED" | "GUARDED_SECURITY_EXCEPTION" | "NOT_FOUND_OR_ERROR"
    pub detail: String,
}

fn is_safe_authority(auth: &str) -> bool {
    !auth.is_empty()
        && auth.len() <= 128
        && auth
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn extract_provider_authorities_from_hints(hints_path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(hints_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(arr) = val.get("exported_providers").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(auth) = item.as_str() {
                if is_safe_authority(auth) && !out.contains(&auth.to_string()) {
                    out.push(auth.to_string());
                }
            }
        }
    }
    if let Some(arr) = val.get("exported_components").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(auths) = item.get("authorities").and_then(|v| v.as_array()) {
                for a in auths {
                    if let Some(auth) = a.as_str() {
                        if is_safe_authority(auth) && !out.contains(&auth.to_string()) {
                            out.push(auth.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Runs unprivileged (`shell`, uid=2000, never `su`) `content query` probes against
/// hinted exported ContentProviders to confirm or refute static findings.
pub fn run_unprivileged_ipc_probes(
    adb: &AdbClient,
    serial: &str,
    hints_path: &Path,
    package_name: &str,
) -> (
    Vec<IpcProbeResult>,
    Vec<crate::types::Finding>,
    Vec<crate::types::PositiveControl>,
) {
    let authorities = extract_provider_authorities_from_hints(hints_path);
    let mut probes = Vec::new();
    let mut findings = Vec::new();
    let mut controls = Vec::new();
    let now = Utc::now();

    for auth in authorities {
        let uri = format!("content://{auth}/");
        let output = match adb.run(Some(serial), &["shell", "content", "query", "--uri", &uri]) {
            Ok(out) => out,
            Err(e) => e.to_string(),
        };
        let lower = output.to_ascii_lowercase();
        if lower.contains("securityexception") || lower.contains("permission denial") {
            probes.push(IpcProbeResult {
                component_kind: "provider".to_string(),
                target: auth.clone(),
                status: "GUARDED_SECURITY_EXCEPTION".to_string(),
                detail: "Unprivileged shell uid=2000 denied access (SecurityException/Permission Denial)".to_string(),
            });
            controls.push(crate::types::PositiveControl {
                rule_id: "DYN-IPC-GUARDED".to_string(),
                title: format!("ContentProvider '{auth}' rejected unprivileged query"),
                category: "IPC".to_string(),
                masvs_ids: vec!["MASVS-PLATFORM-1".to_string()],
                summary: format!(
                    "ADB shell query to {uri} returned SecurityException / Permission Denial."
                ),
                occurrence_count: 1,
            });
        } else if lower.contains("row: 0") && !lower.contains("error while accessing provider") {
            let excerpt: String = output.chars().take(240).collect();
            probes.push(IpcProbeResult {
                component_kind: "provider".to_string(),
                target: auth.clone(),
                status: "EXPOSED".to_string(),
                detail: excerpt.clone(),
            });
            findings.push(crate::types::Finding {
                finding_id: format!("DYN-IPC-{auth}"),
                rule_id: "DYN-IPC-PROVIDER-EXPOSED".to_string(),
                title: format!("Exported ContentProvider '{auth}' returned data to unprivileged caller"),
                category: "IPC".to_string(),
                severity: crate::types::Severity::High,
                status: "CONFIRMED".to_string(),
                origin: EventOrigin::App,
                origin_detail: Some(auth.clone()),
                description: format!("An unprivileged shell query (`content query --uri {uri}`) succeeded and returned rows for {package_name}."),
                proof: excerpt,
                impact: "Any installed app can read data exposed by this ContentProvider without holding a guarding permission.".to_string(),
                remediation: "Set android:exported=\"false\" or protect the provider with signature-level readPermission/writePermission.".to_string(),
                cwe_ids: vec!["CWE-926".to_string()],
                masvs_ids: vec!["MASVS-PLATFORM-1".to_string()],
                cvss_vector: None,
                cvss_score: Some(7.5),
                evidence_event_ids: Vec::new(),
                evidence_summary: format!("Unprivileged content query succeeded on {uri}"),
                stack_frames: Vec::new(),
                dedupe_key: format!("DYN-IPC-PROVIDER-EXPOSED:{auth}"),
                occurrence_count: 1,
                first_seen: now,
                last_seen: now,
            });
        } else {
            let excerpt: String = output.chars().take(200).collect();
            probes.push(IpcProbeResult {
                component_kind: "provider".to_string(),
                target: auth,
                status: "NOT_FOUND_OR_ERROR".to_string(),
                detail: excerpt,
            });
        }
    }
    (probes, findings, controls)
}

pub struct AnalyzeResult {
    pub session_id: String,
    pub session_dir: PathBuf,
    pub summary: SessionSummary,
}

pub fn run_analyze(cfg: AnalyzeConfig) -> Result<AnalyzeResult> {
    crate::adb::validate_package(&cfg.package)?;
    match RuleFeedManager::new(cfg.cache_dir.clone(), cfg.offline).ensure_loaded_and_synced(false) {
        Ok(sync) => {
            for w in sync.warnings {
                eprintln!("[WARN] {w}");
            }
        }
        Err(e) => eprintln!("[WARN] Rules feed initialization fallback to embedded defaults: {e}"),
    }
    let adb = AdbClient::default();

    let serial = match cfg.serial {
        Some(s) => s,
        None => adb
            .list_devices()?
            .into_iter()
            .next()
            .map(|(s, _)| s)
            .ok_or_else(|| {
                AnalyzerError::Adb("no online Android device found via `adb devices`".into())
            })?,
    };
    if !adb.is_online(&serial) {
        return Err(AnalyzerError::Adb(format!(
            "device '{serial}' is not online"
        )));
    }

    let root = adb.negotiate_root(&serial)?;
    let mut pid = match cfg.mode {
        AttachMode::Spawn => {
            let _ = adb.run(Some(&serial), &["shell", "am", "force-stop", &cfg.package]);
            std::thread::sleep(Duration::from_millis(250));
            0
        }
        AttachMode::Attach => {
            if let Some(p) = cfg.pid {
                p
            } else if let Some(p) = adb.pidof(&serial, &cfg.package)? {
                p
            } else {
                adb.launch_app(&serial, &cfg.package)?
            }
        }
    };

    let tmp_abi = adb
        .run(Some(&serial), &["shell", "getprop", "ro.product.cpu.abi"])
        .unwrap_or_default();
    let proc_arch = if pid > 0 {
        adb.detect_process_frida_arch(&serial, root, pid, tmp_abi.trim())
    } else {
        match tmp_abi.trim() {
            a if a.starts_with("arm64") => "arm64",
            a if a.starts_with("x86_64") => "x86_64",
            "x86" => "x86",
            _ => "arm",
        }
    };
    let dev_info = adb.device_info(&serial, root, proc_arch);
    let frida_ver = resolve_frida_version(cfg.frida_version.as_deref());

    eprintln!(
        "[STEP] Target: {} (mode={}, pid={pid}) on {} ({}, proc={proc_arch}, root={}, frida={frida_ver})",
        cfg.package, cfg.mode.as_str(), dev_info.model, serial, dev_info.root_mode
    );

    let remote_inject = ensure_frida_inject_on_device(
        &adb,
        &serial,
        root,
        proc_arch,
        &cfg.cache_dir.join("frida-cache"),
        &frida_ver,
    )?;

    let session_id = format!(
        "sess-{}-{:08x}",
        Utc::now().format("%Y%m%d-%H%M%S"),
        (pid as u64 ^ Utc::now().timestamp() as u64) as u32
    );
    let safe_pkg = sanitize_filename(&cfg.package)?;
    let session_dir = cfg.output_dir.join(format!("{safe_pkg}-{session_id}"));
    fs::create_dir_all(&session_dir)?;

    let agent_script = build_agent_script(&session_id, cfg.lab_unpin, !cfg.no_stack)?;
    let (tx, rx) = mpsc::sync_channel::<StreamMsg>(4096);

    let mut injection = match cfg.mode {
        AttachMode::Spawn => ActiveInjection::start_spawn(
            adb.clone(),
            serial.clone(),
            root,
            remote_inject.clone(),
            &cfg.package,
            &session_id,
            &agent_script,
            tx.clone(),
        )?,
        AttachMode::Attach => ActiveInjection::start(
            adb.clone(),
            serial.clone(),
            root,
            remote_inject.clone(),
            pid,
            &session_id,
            &agent_script,
            tx.clone(),
        )?,
    };
    if pid == 0 {
        for _ in 0..20 {
            if let Ok(Some(p)) = adb.pidof(&serial, &cfg.package) {
                pid = p;
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let ctrlc_flag = Arc::clone(&stop_flag);
    let _ = ctrlc::set_handler(move || {
        ctrlc_flag.store(true, Ordering::Relaxed);
    });

    let retracer = cfg
        .mapping_path
        .as_deref()
        .map(Retracer::from_path)
        .transpose()?;
    let attribution = AttributionEngine::default();
    let salt = format!("{session_id}-salt");
    let mut verifier = Verifier::new(cfg.package.clone(), cfg.ignore_debuggable);
    let mut jsonl = JsonlEventWriter::create(&session_dir.join("events.jsonl"))?;

    let started_at = Utc::now();
    let start_inst = Instant::now();
    let max_duration = (cfg.duration_secs > 0).then(|| Duration::from_secs(cfg.duration_secs));
    let mut tui_state = LiveConsoleState::new(LiveSessionMeta {
        session_id: session_id.clone(),
        package: cfg.package.clone(),
        pid,
        attach_mode: cfg.mode.as_str().to_string(),
        serial: serial.clone(),
        model: dev_info.model.clone(),
        abi: dev_info.abi.clone(),
        android_release: dev_info.android_release.clone(),
        sdk_int: dev_info.sdk_int,
        root_mode: dev_info.root_mode.clone(),
        frida_version: frida_ver.clone(),
        max_duration_secs: cfg.duration_secs,
    });
    let mut tui = if !cfg.no_tui {
        LiveConsole::try_new()
    } else {
        None
    };

    if tui.is_none() {
        if let Some(dur) = max_duration {
            eprintln!(
                "[INFO] Dynamic session active for {}s. Interact manually with '{}' on the device (or press Ctrl+C to finish early).",
                dur.as_secs(),
                cfg.package
            );
        } else {
            eprintln!(
                "[INFO] Dynamic session active (manual interaction). Use '{}' on the device and press Ctrl+C when finished.",
                cfg.package
            );
        }
    }

    let mut total_received: u64 = 0;
    let mut total_persisted: u64 = 0;
    let mut total_throttled: u64 = 0;
    let mut total_malformed: u64 = 0;
    let mut unknown_origin_events: u64 = 0;
    let mut hooks: BTreeMap<String, HookCoverage> = BTreeMap::new();
    let mut telemetry_map: BTreeMap<(String, String, String), TelemetrySummaryRow> =
        BTreeMap::new();
    let mut api_monitor: Vec<ApiMonitorEntry> = Vec::with_capacity(256);
    let mut termination_reason = "COMPLETED".to_string();
    let mut last_draw = Instant::now() - Duration::from_secs(1);
    let mut tui_snapshot_dirty = false;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if let Some(dur) = max_duration {
            if start_inst.elapsed() >= dur {
                termination_reason = "DURATION_ELAPSED".to_string();
                stop_flag.store(true, Ordering::Relaxed);
                break;
            }
        }

        let mut dirty = false;
        if let Some(t) = tui.as_mut() {
            let outcome = t.poll_input(&mut tui_state);
            if outcome.quit {
                stop_flag.store(true, Ordering::Relaxed);
                break;
            }
            dirty |= outcome.dirty;
        }

        let poll_wait = if tui.is_some() {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(250)
        };

        match rx.recv_timeout(poll_wait) {
            Ok(StreamMsg::EventJson(raw)) => {
                total_received += 1;
                dirty = true;
                let now = Instant::now();
                match serde_json::from_str::<RuntimeEvent>(&raw) {
                    Ok(mut ev) => {
                        redact_event_in_place(&mut ev, &salt);
                        if ev.category == "SESSION" && ev.event == "FLUSH_SUMMARY" {
                            if let Some(arr) = ev.fields.get("hooks").and_then(|v| v.as_array()) {
                                for item in arr {
                                    if let Some(name) = item.get("hook").and_then(|v| v.as_str()) {
                                        let sub = item
                                            .get("subsystem")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or_else(|| infer_hook_subsystem(name));
                                        let st = item
                                            .get("status")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("INSTALLED");
                                        let cnt = item
                                            .get("executionCount")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0);
                                        let reason = item
                                            .get("reason")
                                            .and_then(|v| v.as_str())
                                            .map(str::to_string);
                                        hooks
                                            .entry(name.to_string())
                                            .and_modify(|h| {
                                                if hook_status_rank(st)
                                                    >= hook_status_rank(&h.status)
                                                {
                                                    h.status = st.to_string();
                                                }
                                                h.subsystem = sub.to_string();
                                                h.execution_count = h.execution_count.max(cnt);
                                                if reason.is_some() {
                                                    h.reason = reason.clone();
                                                }
                                            })
                                            .or_insert_with(|| HookCoverage {
                                                hook_name: name.to_string(),
                                                subsystem: sub.to_string(),
                                                status: st.to_string(),
                                                execution_count: cnt,
                                                reason,
                                            });
                                    }
                                }
                            }
                            if let Some(val) = ev.fields.get("throttled_counts") {
                                total_throttled = parse_throttled_counts(val);
                            }
                            jsonl.write_event(&ev)?;
                            total_persisted += 1;
                            tui_snapshot_dirty = true;
                            continue;
                        }

                        if ev.category == "HOOK" {
                            if let Some(name) = ev.fields.get("hook").and_then(|v| v.as_str()) {
                                let sub = ev
                                    .fields
                                    .get("subsystem")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_else(|| infer_hook_subsystem(name));
                                let st = ev
                                    .fields
                                    .get("status")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("INSTALLED");
                                let cnt = ev
                                    .fields
                                    .get("executionCount")
                                    .and_then(|v| v.as_u64())
                                    .unwrap_or(0);
                                let reason = ev
                                    .fields
                                    .get("reason")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                hooks
                                    .entry(name.to_string())
                                    .and_modify(|h| {
                                        if hook_status_rank(st) >= hook_status_rank(&h.status) {
                                            h.status = st.to_string();
                                        }
                                        h.subsystem = sub.to_string();
                                        h.execution_count = h.execution_count.max(cnt);
                                        if reason.is_some() {
                                            h.reason = reason.clone();
                                        }
                                    })
                                    .or_insert_with(|| HookCoverage {
                                        hook_name: name.to_string(),
                                        subsystem: sub.to_string(),
                                        status: st.to_string(),
                                        execution_count: cnt,
                                        reason,
                                    });
                            }
                        }

                        let attr =
                            attribution.attribute_event(&ev, &cfg.package, retracer.as_ref());
                        ev.origin = attr.origin;
                        ev.origin_detail = attr.origin_detail;
                        ev.sdk_id = attr.sdk_id;
                        if let Some(mapped) = attr.retraced_stack {
                            ev.stack = Some(mapped);
                        }
                        if ev.origin == EventOrigin::Unknown {
                            unknown_origin_events += 1;
                        }

                        let prev_findings = verifier.findings_map().len();
                        verifier.process_event(&ev);
                        let alert_added = verifier.findings_map().len() > prev_findings;
                        let is_meta_event = ev.category == "HOOK";
                        if !is_meta_event {
                            let key = (
                                ev.category.clone(),
                                ev.event.clone(),
                                ev.origin.as_str().to_string(),
                            );
                            let sample = format_telemetry_sample(&ev);
                            let entry =
                                telemetry_map
                                    .entry(key)
                                    .or_insert_with(|| TelemetrySummaryRow {
                                        category: ev.category.clone(),
                                        event: ev.event.clone(),
                                        origin: ev.origin.as_str().to_string(),
                                        count: 0,
                                        sample: sample.clone(),
                                    });
                            entry.count += 1;
                            if !sample.is_empty() {
                                entry.sample = sample;
                            }
                            if api_monitor.len() < 1000 && ev.category != "DISCOVERY" {
                                api_monitor.push(ApiMonitorEntry {
                                    seq: ev.seq,
                                    time: ev.timestamp.format("%H:%M:%S").to_string(),
                                    category: ev.category.clone(),
                                    event: ev.event.clone(),
                                    origin: ev.origin.as_str().to_string(),
                                    sdk_id: ev.sdk_id.clone(),
                                    details: format_api_details(&ev),
                                    stack: ev
                                        .stack
                                        .as_deref()
                                        .map(|s| {
                                            s.split('|')
                                                .map(str::trim)
                                                .filter(|x| !x.is_empty())
                                                .take(6)
                                                .map(str::to_string)
                                                .collect()
                                        })
                                        .unwrap_or_default(),
                                });
                            }
                        }
                        jsonl.write_event(&ev)?;
                        total_persisted += 1;
                        if tui.is_some() {
                            if !is_meta_event {
                                tui_state.record_event(&ev, now, alert_added);
                            }
                            tui_snapshot_dirty = true;
                        }
                    }
                    Err(_) => {
                        total_malformed += 1;
                    }
                }
            }
            Ok(StreamMsg::LogLine(line)) => {
                if tui.is_none()
                    && (line.contains("Unable to inject") || line.contains("Failed to spawn"))
                {
                    eprintln!("{line}");
                }
            }
            Ok(StreamMsg::ProcessExited { pid: exited_pid }) => {
                let crash_lines = adb.capture_crash_logcat(&serial, &cfg.package);
                if !crash_lines.is_empty() {
                    let _ = atomic_write_str(
                        &session_dir.join("crash_logcat.txt"),
                        &crash_lines.join("\n"),
                    );
                }
                // Attempt respawn re-attach if the package restarted under a new PID and user hasn't stopped.
                let new_pid = if !stop_flag.load(Ordering::Relaxed) {
                    adb.list_package_pids(&serial, &cfg.package)
                        .ok()
                        .and_then(|pids| pids.into_iter().find(|&p| p != exited_pid && p > 0))
                } else {
                    None
                };
                if let Some(np) = new_pid {
                    eprintln!(
                        "[INFO] Process {exited_pid} exited; re-attaching to respawned PID {np}..."
                    );
                    if let Ok(new_inj) = ActiveInjection::start(
                        adb.clone(),
                        serial.clone(),
                        root,
                        remote_inject.clone(),
                        np,
                        &session_id,
                        &agent_script,
                        tx.clone(),
                    ) {
                        let _ = injection.stop_and_cleanup();
                        injection = new_inj;
                        pid = np;
                        continue;
                    }
                }
                termination_reason = "PROCESS_EXITED".to_string();
                stop_flag.store(true, Ordering::Relaxed);
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        if let Some(t) = tui.as_mut() {
            let now = Instant::now();
            if (dirty || tui_snapshot_dirty) && last_draw.elapsed() >= Duration::from_millis(120) {
                tui_state.total_received = total_received + total_throttled;
                tui_state.total_persisted = total_persisted;
                tui_state.total_throttled = total_throttled;
                tui_state.total_malformed = total_malformed;
                tui_state.sync_verifier_snapshots(
                    verifier.findings_map(),
                    verifier.controls_map(),
                    verifier.dependencies_map(),
                    verifier.destinations_map(),
                    &hooks,
                );
                tui_state.refresh_eps(now);
                t.draw(&tui_state, start_inst.elapsed());
                last_draw = now;
                tui_snapshot_dirty = false;
            } else if last_draw.elapsed() >= Duration::from_millis(250) {
                tui_state.refresh_eps(now);
                t.draw(&tui_state, start_inst.elapsed());
                last_draw = now;
            }
        }
    }

    let had_tui = tui.is_some();
    drop(tui);
    if had_tui {
        eprintln!(
            "[STEP] Session capture ended ({}). Running at-rest audit, live CVE intelligence, and report export...",
            termination_reason
        );
    }

    stop_flag.store(true, Ordering::Relaxed);
    drop(tx);
    let total_dropped = injection.stop_and_cleanup();
    // Drain any buffered events (including final FLUSH_SUMMARY) before closing JSONL.
    while let Ok(msg) = rx.try_recv() {
        if let StreamMsg::EventJson(raw) = msg {
            if let Ok(mut ev) = serde_json::from_str::<RuntimeEvent>(&raw) {
                redact_event_in_place(&mut ev, &salt);
                if ev.category == "SESSION" && ev.event == "FLUSH_SUMMARY" {
                    if let Some(val) = ev.fields.get("throttled_counts") {
                        total_throttled = parse_throttled_counts(val);
                    }
                }
                let _ = jsonl.write_event(&ev);
                total_received += 1;
                total_persisted += 1;
            }
        }
    }
    drop(rx);
    jsonl.flush()?;

    // Reconcile throttled JS count inside received total
    let total_events_received_reconciled = total_received + total_throttled;

    if let Some(ref hints_path) = cfg.hints_path {
        let (ipc_probes, ipc_findings, ipc_controls) =
            run_unprivileged_ipc_probes(&adb, &serial, hints_path, &cfg.package);
        if !ipc_probes.is_empty() {
            if let Err(e) = atomic_write_str(
                &session_dir.join("ipc_probes.json"),
                &serde_json::to_string_pretty(&ipc_probes)?,
            ) {
                eprintln!("[WARN] Failed writing ipc_probes.json: {e}");
            }
        }
        for f in ipc_findings {
            verifier.inject_finding(f);
        }
        for c in ipc_controls {
            verifier.inject_positive_control(c);
        }
    }

    if !cfg.no_at_rest {
        let data_dir_hint = verifier.app_profile().and_then(|p| p.data_dir.as_deref());
        match crate::at_rest::inspect_sandbox_at_rest(
            &adb,
            &serial,
            root,
            &cfg.package,
            data_dir_hint,
        ) {
            Ok((ar_findings, at_rest_hits, sandbox_dump)) => {
                for f in ar_findings {
                    verifier.inject_finding(f);
                }
                if !at_rest_hits.is_empty() {
                    if let Err(e) = atomic_write_str(
                        &session_dir.join("at_rest.json"),
                        &serde_json::to_string_pretty(&at_rest_hits)?,
                    ) {
                        eprintln!("[WARN] Failed writing at_rest.json: {e}");
                    }
                }
                if let Err(e) = atomic_write_str(
                    &session_dir.join("sandbox_dump.json"),
                    &serde_json::to_string_pretty(&sandbox_dump)?,
                ) {
                    eprintln!("[WARN] Failed writing sandbox_dump.json: {e}");
                }
            }
            Err(e) => {
                eprintln!("[WARN] At-rest sandbox inspection failed: {e}");
            }
        }
    }

    let app_profile = verifier.app_profile().cloned();
    if let Some(ref prof) = app_profile {
        atomic_write_str(
            &session_dir.join("app_profile.json"),
            &serde_json::to_string_pretty(prof)?,
        )?;
    }
    atomic_write_str(
        &session_dir.join("api_monitor.json"),
        &serde_json::to_string_pretty(&api_monitor)?,
    )?;

    let deps = verifier.dependencies();
    let intel = LiveVulnIntel::new(cfg.cache_dir.join("intel_cache.json"), cfg.offline);
    let (advisories, intel_warnings) = intel.match_dependencies(&deps)?;
    for w in intel_warnings {
        eprintln!("[WARN] {w}");
    }

    let findings = verifier.findings();
    let controls = verifier.positive_controls();
    let coverage: Vec<HookCoverage> = hooks.into_values().collect();
    let destinations = verifier.destinations();
    let unknown_pct = if total_persisted > 0 {
        (unknown_origin_events as f64 / total_persisted as f64) * 100.0
    } else {
        0.0
    };

    let summary = SessionSummary {
        session_id: session_id.clone(),
        package_name: cfg.package.clone(),
        pid,
        attach_mode: cfg.mode,
        device: dev_info,
        started_at,
        ended_at: Utc::now(),
        termination_reason,
        total_events_received: total_events_received_reconciled,
        total_events_persisted: total_persisted,
        total_events_throttled: total_throttled,
        total_events_dropped: total_dropped,
        total_malformed_events: total_malformed,
        proven_findings_count: findings.len(),
        positive_controls_count: controls.len(),
        dependencies_count: deps.len(),
        advisories_count: advisories.len(),
        unknown_origin_pct: (unknown_pct * 100.0).round() / 100.0,
    };

    let mut telemetry_rows: Vec<TelemetrySummaryRow> = telemetry_map.into_values().collect();
    telemetry_rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.event.cmp(&b.event))
    });
    atomic_write_str(
        &session_dir.join("telemetry_summary.json"),
        &serde_json::to_string_pretty(&telemetry_rows)?,
    )?;

    export_session_artifacts(
        &session_dir,
        &summary,
        &findings,
        &controls,
        &coverage,
        &deps,
        &advisories,
        &destinations,
    )?;
    if let Ok(pre_model) = build_report_model(
        &session_dir,
        ReportProfile::Developer,
        None,
        crate::report_model::ReportConfig::default(),
        false,
    ) {
        let sarif = build_enhanced_sarif_210(&pre_model, false);
        let _ = atomic_write_str(
            &session_dir.join("findings.sarif"),
            &serde_json::to_string_pretty(&sarif)?,
        );
    }
    let _ = render_session_deliverables(&session_dir, &ReportOptions::default())?;
    let _manifest = generate_manifest(&session_dir, &session_id)?;

    if cfg.open_report {
        #[cfg(target_os = "windows")]
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", ""])
            .arg(session_dir.join("report/index.html"))
            .stdin(std::process::Stdio::null())
            .spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open")
            .arg(session_dir.join("report/index.html"))
            .stdin(std::process::Stdio::null())
            .spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let _ = std::process::Command::new("xdg-open")
            .arg(session_dir.join("report/index.html"))
            .stdin(std::process::Stdio::null())
            .spawn();
    }

    Ok(AnalyzeResult {
        session_id,
        session_dir,
        summary,
    })
}

fn hook_status_rank(status: &str) -> u8 {
    match status {
        "FAILED" => 5,
        "EXECUTED" => 4,
        "INSTALLED" => 3,
        "UNAVAILABLE" | "SKIPPED" => 2,
        "PENDING" => 1,
        _ => 0,
    }
}

fn format_api_details(ev: &RuntimeEvent) -> String {
    let mut parts = Vec::new();
    for (k, v) in ev.fields.iter().take(5) {
        let s = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => continue,
            other => other.to_string(),
        };
        let truncated: String = s.chars().take(110).collect();
        parts.push(format!("{k}={truncated}"));
    }
    parts.join(" | ")
}

fn format_telemetry_sample(ev: &RuntimeEvent) -> String {
    for k in [
        "url",
        "host",
        "ip",
        "className",
        "name",
        "transformation",
        "algorithm",
        "command",
        "key",
        "sql",
        "path",
        "action",
        "package",
    ] {
        if let Some(v) = ev.fields.get(k).and_then(|v| v.as_str()) {
            return format!("{k}={v}");
        }
    }
    ev.fields
        .iter()
        .take(2)
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_throttled_counts(val: &serde_json::Value) -> u64 {
    if let Some(arr) = val.as_array() {
        arr.iter()
            .filter_map(|item| item.get("count").and_then(|v| v.as_u64()))
            .sum()
    } else if let Some(obj) = val.as_object() {
        obj.values().filter_map(|v| v.as_u64()).sum()
    } else {
        0
    }
}

pub fn infer_hook_subsystem(hook_name: &str) -> &'static str {
    let lower = hook_name.to_ascii_lowercase();
    if lower.starts_with("native:") {
        "native"
    } else if lower.contains("webview") || lower.contains("webkit") {
        "webview"
    } else if lower.contains("sslcontext")
        || lower.contains("hostnameverifier")
        || lower.contains("certificatepinner")
    {
        "tls"
    } else if lower.contains("url")
        || lower.contains("okhttp")
        || lower.contains("httpurlconnection")
        || lower.contains("realcall")
    {
        "network"
    } else if lower.contains("crypto")
        || lower.contains("security.key")
        || lower.contains("messagedigest")
        || lower.contains("keystore")
    {
        "crypto"
    } else if lower.contains("sharedpreferences")
        || lower.contains("sqlite")
        || lower.contains("fileoutputstream")
    {
        "storage"
    } else if lower.contains("pendingintent")
        || lower.contains("contentresolver")
        || lower.contains("broadcast")
        || lower.contains("service")
        || lower.contains("receiver")
        || lower.contains("startactivity")
    {
        "ipc"
    } else if lower.contains("clipboard")
        || lower.contains("location")
        || lower.contains("camera")
        || lower.contains("audio")
        || lower.contains("mediarecorder")
        || lower.contains("mediaprojection")
        || lower.contains("smsmanager")
        || lower.contains("accountmanager")
        || lower.contains("telephony")
        || lower.contains("settings$secure")
        || lower.contains("getinstalled")
    {
        "privacy"
    } else if lower.contains("jobscheduler")
        || lower.contains("alarmmanager")
        || lower.contains("devicepolicy")
        || lower.contains("setcomponentenabled")
    {
        "persistence"
    } else if lower.contains("biometric") {
        "auth"
    } else if lower.contains("processbuilder")
        || lower.contains("classloader")
        || lower.contains("dexfile")
    {
        "execution"
    } else if lower.contains("android.util.log")
        || lower.contains("os.debug")
        || lower.contains("setflags")
    {
        "resilience"
    } else if lower.contains("windowmanager") || lower.contains("onresume") {
        "ui"
    } else if lower.contains("instrumentation") {
        "lifecycle"
    } else {
        "general"
    }
}

pub fn check_session_dir_exists(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Err(AnalyzerError::Config(format!(
            "session directory '{}' does not exist",
            dir.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_throttled_counts_formats() {
        let arr = serde_json::json!([
            {"key": "NETWORK:DNS_LOOKUP:a.com", "count": 4},
            {"key": "NETWORK:TLS_ENDPOINT:b.com", "count": 9}
        ]);
        assert_eq!(parse_throttled_counts(&arr), 13);

        let obj = serde_json::json!({"a": 3, "b": 7});
        assert_eq!(parse_throttled_counts(&obj), 10);
    }

    #[test]
    fn infers_hook_subsystems_accurately() {
        assert_eq!(infer_hook_subsystem("native:SSL_write:libssl.so"), "native");
        assert_eq!(infer_hook_subsystem("javax.net.ssl.SSLContext.init"), "tls");
        assert_eq!(
            infer_hook_subsystem("okhttp3.internal.connection.RealCall.enqueue"),
            "network"
        );
        assert_eq!(
            infer_hook_subsystem("javax.crypto.Cipher.doFinal"),
            "crypto"
        );
        assert_eq!(
            infer_hook_subsystem("android.webkit.WebView.loadUrl"),
            "webview"
        );
        assert_eq!(
            infer_hook_subsystem("android.app.SharedPreferencesImpl$EditorImpl.putString"),
            "storage"
        );
        assert_eq!(
            infer_hook_subsystem("android.app.PendingIntent.getActivity"),
            "ipc"
        );
        assert_eq!(
            infer_hook_subsystem("android.content.ClipboardManager.getPrimaryClip"),
            "privacy"
        );
        assert_eq!(
            infer_hook_subsystem("java.lang.ProcessBuilder.start"),
            "execution"
        );
        assert_eq!(infer_hook_subsystem("android.util.Log.d"), "resilience");
    }
}
