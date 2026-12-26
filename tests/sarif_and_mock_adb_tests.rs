use android_dynamic_analyzer::at_rest::{parse_sqlite3_tables, scan_sqlite_bytes_for_secrets};
use android_dynamic_analyzer::attribution::redact_string_secrets;
use android_dynamic_analyzer::report::render_main_html;
use android_dynamic_analyzer::report_model::{
    verify_manifest_detailed, ReportConfig, ReportProfile,
};
use android_dynamic_analyzer::report_rules::{build_enhanced_sarif_210, build_report_model};
use android_dynamic_analyzer::storage::{
    build_sarif_210, export_session_artifacts, generate_manifest, is_safe_manifest_rel_path,
    verify_manifest,
};
use android_dynamic_analyzer::types::{
    AttachMode, DeviceInfo, EventOrigin, Finding, RuntimeEvent, SessionSummary, Severity,
};
use android_dynamic_analyzer::verifier::Verifier;
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

#[test]
fn sarif_hashes_dedupe_key_and_populates_taxonomies() {
    let now = Utc::now();
    let f = Finding {
        finding_id: "F-1".into(),
        rule_id: "ADA-NET-004".into(),
        title: "Cleartext Token".into(),
        category: "NETWORK".into(),
        severity: Severity::High,
        status: "CONFIRMED".into(),
        origin: EventOrigin::App,
        origin_detail: None,
        description: "desc".into(),
        proof: "proof".into(),
        impact: "impact".into(),
        remediation: "fix".into(),
        cwe_ids: vec!["CWE-319".into()],
        masvs_ids: vec!["MASVS-NETWORK-1".into()],
        cvss_vector: None,
        cvss_score: Some(7.5),
        evidence_event_ids: vec![],
        evidence_summary: "ev".into(),
        stack_frames: vec![],
        dedupe_key: "secret-url-https://api.example.com?token=TOPSECRET".into(),
        occurrence_count: 1,
        first_seen: now,
        last_seen: now,
    };

    let sarif = build_sarif_210(&[f]);
    let fp = sarif["runs"][0]["results"][0]["partialFingerprints"]["dedupeKey/v1"]
        .as_str()
        .unwrap();
    assert_eq!(fp.len(), 64);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!fp.contains("TOPSECRET"));
}

#[test]
fn html_report_uses_strict_csp_without_script_unsafe_inline_or_inline_handlers() {
    let dir = TempDir::new().unwrap();
    let now = Utc::now();
    let summary = SessionSummary {
        session_id: "sess-csp".into(),
        package_name: "com.example.audit".into(),
        pid: 1234,
        attach_mode: AttachMode::Attach,
        device: DeviceInfo {
            serial: "emulator-5554".into(),
            model: "sdk_gphone64_x86_64".into(),
            abi: "x86_64".into(),
            process_arch: "x86_64".into(),
            android_release: "14".into(),
            sdk_int: 34,
            is_emulator: true,
            root_mode: "uid=0(shell)".into(),
        },
        started_at: now,
        ended_at: now,
        termination_reason: "COMPLETED".into(),
        total_events_received: 0,
        total_events_persisted: 0,
        total_events_throttled: 0,
        total_events_dropped: 0,
        total_malformed_events: 0,
        proven_findings_count: 0,
        positive_controls_count: 0,
        dependencies_count: 0,
        advisories_count: 0,
        unknown_origin_pct: 0.0,
    };
    fs::write(dir.path().join("events.jsonl"), "").unwrap();
    export_session_artifacts(dir.path(), &summary, &[], &[], &[], &[], &[], &[]).unwrap();
    let model = build_report_model(
        dir.path(),
        ReportProfile::Developer,
        None,
        ReportConfig::default(),
        false,
    )
    .unwrap();
    let html = render_main_html(&model);
    assert!(html.contains("script-src 'sha256-"));
    assert!(!html.contains("script-src 'unsafe-inline'"));
    assert!(!html.contains("onclick="));
    assert!(!html.contains("onchange="));
    assert!(!html.contains("oninput="));

    let sarif = build_enhanced_sarif_210(&model, false);
    assert!(sarif["runs"][0]["taxonomies"][0]["taxa"].is_array());
    assert!(sarif["runs"][0]["taxonomies"][1]["taxa"].is_array());
}

#[test]
fn manifest_checks_path_traversal_tamper_and_extra_files() {
    assert!(is_safe_manifest_rel_path("events.jsonl"));
    assert!(is_safe_manifest_rel_path("report/index.html"));
    assert!(!is_safe_manifest_rel_path("../escape.txt"));
    assert!(!is_safe_manifest_rel_path("/abs/path.txt"));
    assert!(!is_safe_manifest_rel_path("win\\path.txt"));

    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("events.jsonl"), "{}\n").unwrap();
    let _m = generate_manifest(dir.path(), "sess-test").unwrap();
    assert!(verify_manifest(dir.path()).is_ok());
    let detail = verify_manifest_detailed(dir.path());
    assert!(detail.verified);

    // Extra unlisted file must fail verification
    fs::write(dir.path().join("rogue.txt"), "x").unwrap();
    assert!(verify_manifest(dir.path()).is_err());
    let detail2 = verify_manifest_detailed(dir.path());
    assert!(!detail2.verified);
}

#[test]
fn unified_redaction_masks_pii_and_secrets() {
    let sample =
        "user=alice@example.com phone=+1-555-234-5678 password=SuperSecretValue1 otp=482910";
    let (out, hit) = redact_string_secrets(sample);
    assert!(hit);
    assert!(!out.contains("alice@example.com"));
    assert!(!out.contains("555-234-5678"));
    assert!(!out.contains("SuperSecretValue1"));
    assert!(!out.contains("482910"));
}

#[test]
fn pure_rust_sqlite3_table_and_secret_scan() {
    let mut bytes = b"SQLite format 3\0".to_vec();
    bytes.resize(120, 0);
    bytes.extend_from_slice(b"CREATE TABLE auth_tokens (id INT, token TEXT);");
    bytes.extend_from_slice(b"\0\0\0");
    bytes.extend_from_slice(b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abcdefghijklmno");
    let tables = parse_sqlite3_tables(&bytes);
    assert!(tables.contains(&"auth_tokens".to_string()));
    let hits = scan_sqlite_bytes_for_secrets("databases/app.db", &bytes);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].secret_type, "JWT_TOKEN");
}

#[test]
fn biometric_control_requires_android_keystore_hardware_backing() {
    let mut v = Verifier::new("com.example.app".into(), false);
    let mut fields = BTreeMap::new();
    fields.insert("cryptoBound".into(), serde_json::json!(true));
    let ev_no_hw = RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "s1".into(),
        seq: 1,
        timestamp: Utc::now(),
        pid: Some(100),
        tid: Some(100),
        process_name: Some("com.example.app".into()),
        category: "AUTH".into(),
        event: "BIOMETRIC_PROMPT".into(),
        fields,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::App,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    };
    v.process_event(&ev_no_hw);
    assert!(v.positive_controls().is_empty());

    let mut fields_hw = BTreeMap::new();
    fields_hw.insert("cryptoBound".into(), serde_json::json!(true));
    fields_hw.insert(
        "keystoreProvider".into(),
        serde_json::json!("AndroidKeyStore"),
    );
    fields_hw.insert("isInsideSecureHardware".into(), serde_json::json!(true));
    let mut ev_hw = ev_no_hw;
    ev_hw.seq = 2;
    ev_hw.fields = fields_hw;
    v.process_event(&ev_hw);
    assert_eq!(v.positive_controls().len(), 1);
    assert_eq!(v.positive_controls()[0].rule_id, "CTL-AUTH-BIOMETRIC");
}
