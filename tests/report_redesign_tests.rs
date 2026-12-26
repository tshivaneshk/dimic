use android_dynamic_analyzer::report::{render_session_deliverables, ReportOptions};
use android_dynamic_analyzer::report_model::{MasvsState, ReportProfile, TriageOwner};
use android_dynamic_analyzer::storage::generate_manifest;
use android_dynamic_analyzer::types::{
    AdvisoryMatch, AppProfile, AttachMode, DatabaseFileInfo, DestinationSummary,
    DetectedDependency, DeviceInfo, EventOrigin, ExportedComponentEntry, ExportedComponents,
    Finding, HookCoverage, PermissionEntry, PositiveControl, RuntimeEvent, SandboxDump,
    SessionSummary, Severity, SharedPrefFileInfo,
};
use chrono::Utc;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::sync::Mutex;
use tempfile::TempDir;

static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

fn write_synthetic_session(dir: &std::path::Path, include_extra_host: bool) {
    let now = Utc::now();
    let summary = SessionSummary {
        session_id: "sess-reg-01".into(),
        package_name: "org.sample.demoapp".into(),
        pid: 4200,
        attach_mode: AttachMode::Spawn,
        device: DeviceInfo {
            serial: "emulator-5554".into(),
            model: "Android SDK".into(),
            abi: "x86_64".into(),
            process_arch: "x86_64".into(),
            android_release: "16".into(),
            sdk_int: 36,
            is_emulator: true,
            root_mode: "uid=0(shell)".into(),
        },
        started_at: now,
        ended_at: now + chrono::Duration::seconds(65),
        termination_reason: "COMPLETED".into(),
        total_events_received: 25,
        total_events_persisted: 10,
        total_events_throttled: 15,
        total_events_dropped: 0,
        total_malformed_events: 0,
        proven_findings_count: 1,
        positive_controls_count: 0,
        dependencies_count: 1,
        advisories_count: 0,
        unknown_origin_pct: 99.0, // Deliberately stale to prove A5 recomputes from canonical model
    };
    fs::write(
        dir.join("summary.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .unwrap();

    let app_prof = AppProfile {
        package: "org.sample.demoapp".into(),
        version_name: Some("2.1.0".into()),
        version_code: Some(210),
        min_sdk_version: Some(26),
        target_sdk_version: Some(35),
        uid: Some(10150),
        data_dir: Some("/data/user/0/org.sample.demoapp".into()),
        source_dir: Some("/data/app/demo/base.apk".into()),
        debuggable: false,
        allow_backup: false,
        cleartext_permitted: Some(false),
        signing_cert_sha256: Some("aa".repeat(32)),
        signing_subject: Some("CN=Demo".into()),
        permissions: vec![PermissionEntry {
            name: "android.permission.CAMERA".into(),
            granted: false,
        }],
        exported_components: ExportedComponents {
            activities: vec![ExportedComponentEntry {
                name: "androidx.compose.ui.tooling.PreviewActivity".into(),
                permission: None,
            }],
            services: vec![],
            receivers: vec![],
            providers: vec![ExportedComponentEntry {
                name: "org.sample.demoapp.ShareProvider".into(),
                permission: None,
            }],
        },
    };
    fs::write(
        dir.join("app_profile.json"),
        serde_json::to_string_pretty(&app_prof).unwrap(),
    )
    .unwrap();

    let findings = vec![Finding {
        finding_id: "F-ADA-STOR-002-1".into(),
        rule_id: "ADA-STOR-002".into(),
        title: "Verified Secret Written to Plaintext Prefs".into(),
        category: "STORAGE".into(),
        severity: Severity::Medium,
        status: "CONFIRMED".into(),
        origin: EventOrigin::ThirdPartySdk,
        origin_detail: Some("com.google.android.gms.auth.SignInActivity".into()),
        description:
            "Plaintext token eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxMjN9.sigval written to prefs."
                .into(),
        proof: "Put string user@example.org Bearer secret_token_value_123456".into(),
        impact: "Readable via root".into(),
        remediation: "Encrypt storage".into(),
        cwe_ids: vec!["CWE-312".into()],
        masvs_ids: vec!["MASVS-STORAGE-1".into()],
        cvss_vector: Some("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N".into()),
        cvss_score: Some(4.4),
        evidence_event_ids: vec!["seq-4".into()],
        evidence_summary:
            "key=googleSignInAccount val=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoxMjN9.sigval".into(),
        stack_frames: vec!["com.google.android.gms.auth.SignIn.save()".into()],
        dedupe_key: "ADA-STOR-002:gms".into(),
        occurrence_count: 1,
        first_seen: now,
        last_seen: now,
    }];
    fs::write(
        dir.join("findings.json"),
        serde_json::to_string_pretty(&findings).unwrap(),
    )
    .unwrap();

    let cov = vec![
        HookCoverage {
            hook_name: "SSLContext.init".into(),
            subsystem: "tls".into(),
            status: "EXECUTED".into(),
            execution_count: 1,
            reason: None,
        },
        HookCoverage {
            hook_name: "OkHttp CertificatePinner".into(),
            subsystem: "tls".into(),
            status: "SKIPPED".into(),
            execution_count: 0,
            reason: Some("ClassNotFound".into()),
        },
        HookCoverage {
            hook_name: "SharedPreferences".into(),
            subsystem: "storage".into(),
            status: "EXECUTED".into(),
            execution_count: 3,
            reason: None,
        },
        HookCoverage {
            hook_name: "Cipher.init".into(),
            subsystem: "crypto".into(),
            status: "INSTALLED".into(),
            execution_count: 0,
            reason: None,
        },
    ];
    fs::write(
        dir.join("coverage.json"),
        serde_json::to_string_pretty(&cov).unwrap(),
    )
    .unwrap();

    let deps = vec![DetectedDependency {
        ecosystem: "Maven".into(),
        name: "io.sentry:sentry-android".into(),
        version: None,
        detection_source: "runtime".into(),
        purl: "pkg:maven/io.sentry/sentry-android".into(),
        exercised: true,
    }];
    fs::write(
        dir.join("dependencies.json"),
        serde_json::to_string_pretty(&deps).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("advisories.json"),
        serde_json::to_string_pretty(&Vec::<AdvisoryMatch>::new()).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("positive_controls.json"),
        serde_json::to_string_pretty(&Vec::<PositiveControl>::new()).unwrap(),
    )
    .unwrap();

    let mut dests = vec![DestinationSummary {
        host: "telemetry.vendor.example".into(),
        classification: "SDK (Sentry Android SDK)".into(),
        sdk_id: Some("sentry-android".into()),
        cleartext_count: 0,
        tls_count: 2,
        total_requests: 2,
    }];
    if include_extra_host {
        dests.push(DestinationSummary {
            host: "extra.api.example".into(),
            classification: "UNKNOWN".into(),
            sdk_id: None,
            cleartext_count: 0,
            tls_count: 1,
            total_requests: 1,
        });
    }
    fs::write(
        dir.join("network_destinations.json"),
        serde_json::to_string_pretty(&dests).unwrap(),
    )
    .unwrap();

    let dump = SandboxDump {
        audited: true,
        shared_prefs: vec![SharedPrefFileInfo {
            name: "CookiePersistence.xml".into(),
            size_bytes: 512,
            permissions: "-rw-------".into(),
            encrypted: false,
            key_count: 4,
            sample_keys: vec!["session_cookie".into()],
        }],
        databases: vec![DatabaseFileInfo {
            name: "AppDb".into(),
            size_bytes: 40960,
            encrypted: false,
            tables: vec!["messages".into(), "users".into()],
        }],
        other_files: vec![],
        extracted_urls: vec![],
    };
    fs::write(
        dir.join("sandbox_dump.json"),
        serde_json::to_string_pretty(&dump).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("api_monitor.json"), "[]").unwrap();

    let mut ev_file = fs::File::create(dir.join("events.jsonl")).unwrap();
    let mut events = Vec::new();

    let mut f_ssl = BTreeMap::new();
    f_ssl.insert("customTrustManagerCount".into(), serde_json::json!(1));
    events.push(RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "sess-reg-01".into(),
        seq: 1,
        timestamp: now,
        pid: Some(4200),
        tid: Some(4201),
        process_name: Some("org.sample.demoapp".into()),
        category: "TLS".into(),
        event: "SSL_CONTEXT_INIT".into(),
        fields: f_ssl,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::App,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    });

    let mut f_md = BTreeMap::new();
    f_md.insert("algorithm".into(), serde_json::json!("MD5"));
    events.push(RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "sess-reg-01".into(),
        seq: 2,
        timestamp: now,
        pid: Some(4200),
        tid: Some(4201),
        process_name: Some("org.sample.demoapp".into()),
        category: "CRYPTO".into(),
        event: "MESSAGE_DIGEST".into(),
        fields: f_md,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::AndroidFramework,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    });

    let mut f_exec = BTreeMap::new();
    f_exec.insert("command".into(), serde_json::json!("[object Object]"));
    events.push(RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "sess-reg-01".into(),
        seq: 3,
        timestamp: now,
        pid: Some(4200),
        tid: Some(4201),
        process_name: Some("org.sample.demoapp".into()),
        category: "PROCESS".into(),
        event: "COMMAND_EXEC".into(),
        fields: f_exec,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::Unknown,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    });

    let mut f_flush = BTreeMap::new();
    f_flush.insert(
        "throttled_counts".into(),
        serde_json::json!({ "STORAGE:FILE_WRITE:tmp": 15 }),
    );
    events.push(RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "sess-reg-01".into(),
        seq: 4,
        timestamp: now,
        pid: Some(4200),
        tid: Some(4201),
        process_name: Some("org.sample.demoapp".into()),
        category: "SESSION".into(),
        event: "FLUSH_SUMMARY".into(),
        fields: f_flush,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::AndroidFramework,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    });

    for ev in events {
        serde_json::to_writer(&mut ev_file, &ev).unwrap();
        ev_file.write_all(b"\n").unwrap();
    }
    generate_manifest(dir, "sess-reg-01").unwrap();
}

#[test]
fn verifies_report_criteria_redaction_tamper_and_delta() {
    let _guard = REGISTRY_TEST_LOCK.lock().unwrap();
    let base_dir = TempDir::new().unwrap();
    let cur_dir = TempDir::new().unwrap();
    write_synthetic_session(base_dir.path(), false);
    write_synthetic_session(cur_dir.path(), true);

    let model = render_session_deliverables(
        cur_dir.path(),
        &ReportOptions {
            profile: ReportProfile::Developer,
            baseline: Some(base_dir.path().to_path_buf()),
            config_path: None,
            include_secrets: false,
        },
    )
    .unwrap();

    // A5: canonical unknown origin count (1 unknown of 4 events = 25.0%)
    assert_eq!(model.unknown_origin_count, 1);
    assert_eq!(model.unknown_origin_pct, 25.0);

    // A6 & A7: hook breakdown & category throttling
    assert_eq!(model.hook_breakdown.planned, 4);
    assert_eq!(model.hook_breakdown.executed, 2);
    assert_eq!(model.hook_breakdown.failed, 1);
    assert_eq!(model.hook_breakdown.idle, 1);
    assert_eq!(
        model.completeness.throttled_by_category.get("STORAGE"),
        Some(&15)
    );

    // A1 & A2: MASVS matrix honesty (Crypto has 0 executed hooks -> NotExercised; Network has custom TrustManager + skipped pin -> Inconclusive)
    let crypto_row = model
        .masvs_matrix
        .iter()
        .find(|r| r.control_id == "MASVS-CRYPTO")
        .unwrap();
    assert_eq!(crypto_row.state, MasvsState::NotExercised);
    let net_row = model
        .masvs_matrix
        .iter()
        .find(|r| r.control_id == "MASVS-NETWORK")
        .unwrap();
    assert_eq!(net_row.state, MasvsState::Inconclusive);

    // A3: unversioned SBOM marked Not assessable
    assert!(model
        .sbom
        .iter()
        .any(|s| s.version_status.contains("Not assessable")));

    // A9 & B1-B10 findings generated cleanly
    let sdk_finding = model
        .findings
        .iter()
        .find(|f| f.rule_id == "ADA-STOR-002")
        .unwrap();
    assert_eq!(sdk_finding.owner, TriageOwner::ThirdPartySdk);
    assert!(!sdk_finding.fixable_by_app_team);
    assert!(model.findings.iter().any(|f| f.rule_id == "ADA-COMP-001")); // PreviewActivity
    assert!(model.findings.iter().any(|f| f.rule_id == "ADA-NET-003")); // CookiePersistence
    assert!(model.findings.iter().any(|f| f.rule_id == "ADA-STOR-006")); // AppDb
    assert!(model.findings.iter().any(|f| f.rule_id == "ADA-CRYPTO-006")); // MD5 framework info
    assert!(model.findings.iter().any(|f| f.rule_id == "ADA-EXEC-001")); // [object Object] info

    // Delta check
    assert_eq!(
        model.delta.as_ref().unwrap().new_hosts,
        vec!["extra.api.example".to_string()]
    );

    // A10: verify zero secrets/JWTs/emails in generated outputs
    let html = fs::read_to_string(cur_dir.path().join("report/index.html")).unwrap();
    assert!(html.len() < 400_000);
    assert!(!html.contains("cdn.") && !html.contains("fonts.googleapis.com"));
    for artifact in [
        cur_dir.path().join("report/index.html"),
        cur_dir.path().join("report/report.model.json"),
        cur_dir.path().join("report/findings.sarif"),
        cur_dir.path().join("report/findings.csv"),
    ] {
        let body = fs::read_to_string(artifact).unwrap();
        assert!(!body.contains("sigval"), "JWT value leaked");
        assert!(!body.contains("user@example.org"), "email leaked");
        assert!(
            !body.contains("secret_token_value_123456"),
            "bearer secret leaked"
        );
    }

    // Manifest tamper check: corrupt 1 byte in summary.json and re-render
    fs::write(
        cur_dir.path().join("summary.json"),
        fs::read_to_string(cur_dir.path().join("summary.json"))
            .unwrap()
            .replace("COMPLETED", "TAMPERED1"),
    )
    .unwrap();
    let tampered_model =
        render_session_deliverables(cur_dir.path(), &ReportOptions::default()).unwrap();
    assert!(!tampered_model.manifest_verification.verified);
    let tampered_html = fs::read_to_string(cur_dir.path().join("report/index.html")).unwrap();
    assert!(tampered_html.contains("INTEGRITY ALERT"));
}

#[test]
fn verifies_deterministic_outputs_and_sarif_210_structure() {
    let _guard = REGISTRY_TEST_LOCK.lock().unwrap();
    let sess = TempDir::new().unwrap();
    write_synthetic_session(sess.path(), false);

    let opts = ReportOptions {
        profile: ReportProfile::Auditor,
        baseline: None,
        config_path: None,
        include_secrets: false,
    };

    let model_a = render_session_deliverables(sess.path(), &opts).unwrap();
    let html_a = fs::read_to_string(sess.path().join("report/index.html")).unwrap();
    let csv_a = fs::read_to_string(sess.path().join("report/findings.csv")).unwrap();
    let sarif_a = fs::read_to_string(sess.path().join("report/findings.sarif")).unwrap();

    // Sleep 1100ms so Utc::now() advances by at least 1 second across generated_at fields
    std::thread::sleep(std::time::Duration::from_millis(1100));

    let model_b = render_session_deliverables(sess.path(), &opts).unwrap();
    let html_b = fs::read_to_string(sess.path().join("report/index.html")).unwrap();
    let csv_b = fs::read_to_string(sess.path().join("report/findings.csv")).unwrap();
    let sarif_b = fs::read_to_string(sess.path().join("report/findings.sarif")).unwrap();

    assert_eq!(csv_a, csv_b, "CSV export must be byte-deterministic");
    assert_eq!(
        html_a.replace(&model_a.generated_at, "__TS__"),
        html_b.replace(&model_b.generated_at, "__TS__"),
        "HTML deliverables must be deterministic apart from generated_at timestamp"
    );

    assert_eq!(sarif_a, sarif_b, "SARIF export must be byte-deterministic");
    let sarif_json_a: serde_json::Value = serde_json::from_str(&sarif_a).unwrap();
    assert_eq!(sarif_json_a["version"], "2.1.0");
    assert_eq!(
        sarif_json_a["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let run = &sarif_json_a["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(!rules.is_empty());
    for rule in rules {
        assert!(rule["properties"]["security-severity"].as_str().is_some());
    }
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for res in results {
        assert!(res["partialFingerprints"]["dedupeKey/v1"]
            .as_str()
            .is_some());
        assert!(res["taxa"].is_array());
    }
}

#[test]
fn verifies_online_rule_signature_and_taxonomy_sync_and_retroactive_matching() {
    let _guard = REGISTRY_TEST_LOCK.lock().unwrap();
    use android_dynamic_analyzer::attribution::{set_active_sdk_db, SdkDatabase};
    use android_dynamic_analyzer::rules_feed::{
        active_rule_registry, set_active_rule_registry, ActiveRuleRegistry, FeedEndpoints,
        RuleFeedManager,
    };
    use android_dynamic_analyzer::verifier::Verifier;
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");

    let remote_rules = r#"schema_version: "1.0"
catalogue:
  - id: ADA-CUSTOM-901
    title: Remote Synced Custom Sink Proven
    category: CUSTOM
    masvs_id: MASVS-NETWORK-1
    mastg_id: MASTG-TEST-0216
    cwe: CWE-922
    help_uri: https://example.org/ADA-CUSTOM-901
    description: Dynamically fetched rule caught a custom sink not in embedded rules.
    remediation: Remove custom sink.
    security_severity: "7.8"
runtime_rules:
  - id: ADA-CUSTOM-901
    title: Remote Synced Custom Sink Proven
    category: CUSTOM
    cvss_vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
    cwe_ids: [CWE-922]
    masvs_ids: [MASVS-NETWORK-1]
    match_category: CUSTOM
    match_events: [CUSTOM_LEAK_PROVEN]
    dedupe_key_template: "custom:{channel|none}"
    proof_template: "Remote rule matched channel={channel|none}"
    impact: Data exposed via custom sink.
    remediation: Remove custom sink.
    evidence_summary_template: "channel={channel|none}"
"#;

    let remote_sigs = r#"sdks:
  - sdk_id: remote-custom-sdk
    display_name: Remote Analytics SDK
    ecosystem: Maven
    package_coord: com.example:remote-analytics
    package_prefixes: ["com.example.remoteanalytics."]
    url_host_patterns: ["ingest.remoteanalytics.example"]
"#;

    let remote_masvs = r#"metadata:
  title: OWASP MASVS
  version: v2.1.0-test
groups:
  - id: MASVS-NETWORK
    title: Network Communication
    controls:
      - id: MASVS-NETWORK-1
        statement: Live synced OWASP MASVS-NETWORK-1 statement from upstream YAML.
"#;

    let remote_cwe = r#"{"Weaknesses":[{"ID":"922","Name":"Insecure Storage of Sensitive Information","Description":"Live synced MITRE CWE-922 description."}]}"#;

    let stop_srv = Arc::new(AtomicBool::new(false));
    let stop_srv_bg = Arc::clone(&stop_srv);
    let handle = std::thread::spawn(move || {
        while !stop_srv_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_srv_bg.load(Ordering::Relaxed) {
                break;
            }
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let (ct, body): (&str, &str) = if path.starts_with("/rules") {
                ("text/yaml", remote_rules)
            } else if path.starts_with("/sigs") {
                ("text/yaml", remote_sigs)
            } else if path.starts_with("/masvs") {
                ("text/yaml", remote_masvs)
            } else {
                ("application/json", remote_cwe)
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let cache_dir = TempDir::new().unwrap();
    let mgr = RuleFeedManager::new(cache_dir.path().to_path_buf(), false)
        .with_allow_unverified_feeds(true)
        .with_endpoints(FeedEndpoints {
            rules_url: format!("{base_url}/rules.yaml"),
            signatures_url: format!("{base_url}/sigs.yaml"),
            masvs_url: format!("{base_url}/masvs.yaml"),
            cwe_api_base_url: format!("{base_url}/cwe"),
        });

    let sync = mgr.ensure_loaded_and_synced(true).unwrap();
    assert!(sync.rules_synced_online);
    assert!(sync.signatures_synced_online);
    assert!(sync.masvs_synced_online);
    assert!(sync.cwe_synced_online);
    assert!(cache_dir.path().join("runtime_rules.cached.yaml").is_file());
    assert!(cache_dir
        .path()
        .join("sdk_signatures.cached.yaml")
        .is_file());
    assert!(cache_dir
        .path()
        .join("taxonomy_enrichment.cached.json")
        .is_file());
    assert!(cache_dir.path().join("rules_feed_meta.json").is_file());

    // Live Verifier check: both remote rule and embedded rule exist
    let reg = active_rule_registry();
    assert!(reg
        .taxonomy
        .masvs_controls
        .get("MASVS-NETWORK-1")
        .is_some_and(|m| m.statement.contains("Live synced")));
    assert!(reg.taxonomy.cwe_weaknesses.contains_key("CWE-922"));

    // Create a session with an event matching the newly synced ADA-CUSTOM-901 rule, not yet in findings.json
    let sess_dir = TempDir::new().unwrap();
    write_synthetic_session(sess_dir.path(), false);
    let mut custom_ev_fields = BTreeMap::new();
    custom_ev_fields.insert("channel".into(), serde_json::json!("custom-ipc"));
    let custom_ev = RuntimeEvent {
        schema_version: "1.0".into(),
        session_id: "sess-reg-01".into(),
        seq: 99,
        timestamp: Utc::now(),
        pid: Some(4200),
        tid: Some(4201),
        process_name: Some("org.sample.demoapp".into()),
        category: "CUSTOM".into(),
        event: "CUSTOM_LEAK_PROVEN".into(),
        fields: custom_ev_fields,
        stack: None,
        stack_truncated: false,
        origin: EventOrigin::App,
        origin_detail: None,
        sdk_id: None,
        value_fingerprint: None,
    };
    let mut ev_append = fs::OpenOptions::new()
        .append(true)
        .open(sess_dir.path().join("events.jsonl"))
        .unwrap();
    serde_json::to_writer(&mut ev_append, &custom_ev).unwrap();
    ev_append.write_all(b"\n").unwrap();
    drop(ev_append);

    let mut v = Verifier::new("org.sample.demoapp".into(), false);
    v.process_event(&custom_ev);
    assert!(v.findings().iter().any(|f| f.rule_id == "ADA-CUSTOM-901"));

    // Render report and prove retroactive detection + taxonomy references + SARIF inclusion
    let model = render_session_deliverables(sess_dir.path(), &ReportOptions::default()).unwrap();
    let custom_finding = model
        .findings
        .iter()
        .find(|f| f.rule_id == "ADA-CUSTOM-901")
        .expect("retroactive rule match missing");
    assert!(custom_finding
        .taxonomy_references
        .iter()
        .any(|t| t.id == "CWE-922" && t.summary.contains("Live synced")));
    let sarif: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(sess_dir.path().join("report/findings.sarif")).unwrap(),
    )
    .unwrap();
    assert!(sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "ADA-CUSTOM-901"));

    // Verify offline cached reload after server exits
    drop(mgr);
    stop_srv.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(("127.0.0.1", port));
    let _ = handle.join();
    set_active_rule_registry(ActiveRuleRegistry::load_default());
    let offline_sync = RuleFeedManager::new(cache_dir.path().to_path_buf(), true)
        .ensure_loaded_and_synced(false)
        .unwrap();
    assert!(offline_sync.rules_source.starts_with("cache:"));
    assert!(active_rule_registry()
        .rules
        .catalogue
        .iter()
        .any(|r| r.id == "ADA-CUSTOM-901"));

    // Restore clean default registry and SDK DB for parallel tests
    set_active_rule_registry(ActiveRuleRegistry::load_default());
    set_active_sdk_db(SdkDatabase::load_default());
}
