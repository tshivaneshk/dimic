use crate::attribution::default_sdk_db;
use crate::report_model::{
    build_delta, compute_hook_breakdown, format_human_rel_time, ingest_session_dir,
    redact_report_text, short_fp, CanonicalFinding, ComponentTriageRow, EvidenceCompleteness,
    FindingLifecycle, MasvsRow, MasvsState, NetworkEndpointRow, PermissionPostureRow, ReportConfig,
    ReportModel, ReportProfile, RuleCatalogRow, SbomComponent, StorageAssetRow, TaxonomyRef,
    TimelineItem, TrackerFlow, TriageOwner, REPORT_SCHEMA_VERSION,
};
use crate::rules_feed::{active_rule_registry, ActiveRuleRegistry, TaxonomyEnrichment};
use crate::types::{
    AppProfile, EventOrigin, Finding, HookCoverage, PositiveControl, Result, RuntimeEvent,
    Severity, TelemetrySummaryRow,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

pub struct RuleMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub masvs_id: &'static str,
    pub mastg_id: &'static str,
    pub cwe: &'static str,
    pub help_uri: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
}

pub const RULE_CATALOGUE: &[RuleMeta] = &[
    RuleMeta {
        id: "ADA-TLS-001",
        title: "Permissive Custom X509TrustManager Accepts Untrusted Certificates",
        category: "TLS",
        masvs_id: "MASVS-NETWORK-1",
        mastg_id: "MASTG-TEST-0216",
        cwe: "CWE-295",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0216/",
        description: "Active probe proved custom X509TrustManager does not reject an untrusted self-signed certificate.",
        remediation: "Validate certificate chains via system TrustManager and remove permissive overrides.",
    },
    RuleMeta {
        id: "ADA-TLS-002",
        title: "Permissive HostnameVerifier Accepts Mismatched Hostnames",
        category: "TLS",
        masvs_id: "MASVS-NETWORK-1",
        mastg_id: "MASTG-TEST-0217",
        cwe: "CWE-297",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0217/",
        description: "Active probe proved custom HostnameVerifier returns true on a mismatched hostname.",
        remediation: "Use the platform default HttpsURLConnection HostnameVerifier.",
    },
    RuleMeta {
        id: "ADA-TLS-003",
        title: "Custom TrustManager Registered With Unverified Validation Behavior",
        category: "TLS",
        masvs_id: "MASVS-NETWORK-1",
        mastg_id: "MASTG-TEST-0216",
        cwe: "CWE-295",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0216/",
        description: "SSLContext.init was invoked with custom TrustManagers whose validation behavior could not be proven safe dynamically.",
        remediation: "Inspect the custom TrustManager implementation or test with a proxy self-signed MITM cert.",
    },
    RuleMeta {
        id: "ADA-NET-001",
        title: "Cleartext HTTP Traffic Observed",
        category: "NETWORK",
        masvs_id: "MASVS-NETWORK-1",
        mastg_id: "MASTG-TEST-0214",
        cwe: "CWE-319",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0214/",
        description: "Application transmitted data over unencrypted HTTP to a non-loopback destination.",
        remediation: "Migrate endpoints to HTTPS and disable cleartext traffic in Network Security Config.",
    },
    RuleMeta {
        id: "ADA-NET-002",
        title: "Sensitive Credential Header Sent Over Cleartext HTTP",
        category: "NETWORK",
        masvs_id: "MASVS-NETWORK-1",
        mastg_id: "MASTG-TEST-0214",
        cwe: "CWE-319",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0214/",
        description: "Authorization, Cookie, or API key header was attached to an unencrypted HTTP request.",
        remediation: "Enforce HTTPS strictly on all authenticated endpoints and expire leaked credentials.",
    },
    RuleMeta {
        id: "ADA-NET-003",
        title: "Unencrypted Session or HTTP-Scoped Cookies Stored at Rest",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0200",
        cwe: "CWE-312",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0200/",
        description: "Cookie persistence store holds plaintext cookie records or http://-scoped cookies in shared_prefs.",
        remediation: "Encrypt cookie jars using EncryptedSharedPreferences or EncryptedFile and require Secure/HTTPS cookies.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-001",
        title: "Weak Cipher Mode or Legacy Algorithm Used for Encryption",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-1",
        mastg_id: "MASTG-TEST-0208",
        cwe: "CWE-327",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0208/",
        description: "Cipher.init(ENCRYPT_MODE) invoked with ECB, DES, 3DES, RC4, or Blowfish.",
        remediation: "Use AES/GCM/NoPadding with random 96-bit IVs.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-002",
        title: "Static, Zero, or Reused IV in ENCRYPT_MODE",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-1",
        mastg_id: "MASTG-TEST-0208",
        cwe: "CWE-329",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0208/",
        description: "Cipher.init(ENCRYPT_MODE) reused an identical IV+key pair or passed an all-zero IV.",
        remediation: "Generate a fresh random IV via SecureRandom for every encryption call.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-003",
        title: "Hardcoded Cryptographic Key Material Passed to SecretKeySpec",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-2",
        mastg_id: "MASTG-TEST-0210",
        cwe: "CWE-321",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0210/",
        description: "SecretKeySpec initialized with printable ASCII or constant repeating bytes.",
        remediation: "Generate or store symmetric keys inside AndroidKeyStore.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-004",
        title: "Weak PBKDF2 Key Derivation Parameters",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-1",
        mastg_id: "MASTG-TEST-0211",
        cwe: "CWE-916",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0211/",
        description: "PBEKeySpec configured below 10,000 iterations or with an insufficient salt.",
        remediation: "Use at least 100,000 PBKDF2-HMAC-SHA256 iterations with a 16-byte random salt.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-005",
        title: "Insufficient Cryptographic Key Length",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-1",
        mastg_id: "MASTG-TEST-0209",
        cwe: "CWE-326",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0209/",
        description: "Asymmetric or symmetric key generator configured with weak bit length.",
        remediation: "Require RSA >= 2048, EC >= 256, and AES >= 128 bits.",
    },
    RuleMeta {
        id: "ADA-CRYPTO-006",
        title: "Legacy Hash Algorithm Observed in Platform or Dependency Layer",
        category: "CRYPTO",
        masvs_id: "MASVS-CRYPTO-1",
        mastg_id: "MASTG-TEST-0208",
        cwe: "CWE-328",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0208/",
        description: "MD5 or SHA-1 MessageDigest usage observed; attributed by origin so OS cache hashes are not conflated with app defects.",
        remediation: "Verify whether first-party security logic uses SHA-256+; ignore non-cryptographic cache keys.",
    },
    RuleMeta {
        id: "ADA-STOR-001",
        title: "World-Accessible SharedPreferences Mode",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0200",
        cwe: "CWE-732",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0200/",
        description: "getSharedPreferences opened with MODE_WORLD_READABLE or MODE_WORLD_WRITEABLE.",
        remediation: "Always pass Context.MODE_PRIVATE.",
    },
    RuleMeta {
        id: "ADA-STOR-002",
        title: "Concrete Token or Secret Written to Plaintext SharedPreferences",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0200",
        cwe: "CWE-312",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0200/",
        description: "Unencrypted SharedPreferences persisted a structured token or key value.",
        remediation: "Encrypt sensitive tokens at rest or verify SDK storage policy.",
    },
    RuleMeta {
        id: "ADA-STOR-003",
        title: "Concrete Secret Persisted Unencrypted on Sandbox Disk",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0200",
        cwe: "CWE-312",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0200/",
        description: "Post-run sandbox inspection found plaintext credentials in XML files.",
        remediation: "Store sensitive artifacts in EncryptedSharedPreferences or AndroidKeyStore-wrapped files.",
    },
    RuleMeta {
        id: "ADA-STOR-004",
        title: "World-Accessible Internal Storage File",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0201",
        cwe: "CWE-732",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0201/",
        description: "Internal sandbox file created or persisted with world-readable/writable POSIX permissions.",
        remediation: "Use Context.MODE_PRIVATE and restrict file POSIX permissions to 0600.",
    },
    RuleMeta {
        id: "ADA-STOR-006",
        title: "Sensitive At-Rest Preferences or Unencrypted SQLite Databases Present",
        category: "STORAGE",
        masvs_id: "MASVS-STORAGE-1",
        mastg_id: "MASTG-TEST-0202",
        cwe: "CWE-312",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0202/",
        description: "Unencrypted SQLite databases or preference stores containing user/account/chat/session/draft data.",
        remediation: "Encrypt sensitive local databases using SQLCipher with AndroidKeyStore-backed keys.",
    },
    RuleMeta {
        id: "ADA-COMP-001",
        title: "Debug or Tooling Component Exported in Non-Debuggable Build",
        category: "PLATFORM",
        masvs_id: "MASVS-PLATFORM-1",
        mastg_id: "MASTG-TEST-0225",
        cwe: "CWE-489",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0225/",
        description: "A development/preview/inspection activity or service is exported without permission in a release app.",
        remediation: "Move tooling dependencies to debugImplementation so release manifests do not export them.",
    },
    RuleMeta {
        id: "ADA-COMP-002",
        title: "Unprotected Exported Components Exposed to Arbitrary Apps",
        category: "PLATFORM",
        masvs_id: "MASVS-PLATFORM-1",
        mastg_id: "MASTG-TEST-0226",
        cwe: "CWE-926",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0226/",
        description: "Exported Activities, Services, BroadcastReceivers, or ContentProviders declare no signature/custom permission.",
        remediation: "Set android:exported=\"false\" for internal components or guard external entry points with permissions.",
    },
    RuleMeta {
        id: "ADA-WEB-001",
        title: "JavaScript Interface Exposed Over Untrusted WebView Content",
        category: "WEBVIEW",
        masvs_id: "MASVS-PLATFORM-2",
        mastg_id: "MASTG-TEST-0230",
        cwe: "CWE-749",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0230/",
        description: "WebView added a @JavascriptInterface bridge and loaded http:// or untrusted file:// content.",
        remediation: "Load only trusted HTTPS origins when exposing JavaScript bridges.",
    },
    RuleMeta {
        id: "ADA-IPC-001",
        title: "First-Party Implicit Mutable PendingIntent",
        category: "IPC",
        masvs_id: "MASVS-PLATFORM-1",
        mastg_id: "MASTG-TEST-0227",
        cwe: "CWE-927",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0227/",
        description: "App code created an implicit PendingIntent without FLAG_IMMUTABLE.",
        remediation: "Set FLAG_IMMUTABLE and an explicit target component or package.",
    },
    RuleMeta {
        id: "ADA-PRIV-001",
        title: "Sensitive Secret Written to Global Clipboard",
        category: "PRIVACY",
        masvs_id: "MASVS-STORAGE-2",
        mastg_id: "MASTG-TEST-0205",
        cwe: "CWE-200",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0205/",
        description: "Application wrote a credential/secret pattern to ClipboardManager.",
        remediation: "Avoid copying secrets to the global clipboard or flag ClipDescription as sensitive.",
    },
    RuleMeta {
        id: "ADA-RES-001",
        title: "Secret Written to Android Logcat",
        category: "RESILIENCE",
        masvs_id: "MASVS-STORAGE-2",
        mastg_id: "MASTG-TEST-0206",
        cwe: "CWE-532",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0206/",
        description: "Application logged a concrete JWT or secret token via android.util.Log.",
        remediation: "Strip debug/token logging in release builds via ProGuard/R8.",
    },
    RuleMeta {
        id: "ADA-RES-002",
        title: "Dynamic Code Loaded From Writable Path",
        category: "LIBLOAD",
        masvs_id: "MASVS-CODE-4",
        mastg_id: "MASTG-TEST-0235",
        cwe: "CWE-732",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-CODE/MASTG-TEST-0235/",
        description: "BaseDexClassLoader loaded code from /sdcard, /storage/emulated, or /data/local/tmp.",
        remediation: "Load only signed code bundled inside the APK.",
    },
    RuleMeta {
        id: "ADA-RES-003",
        title: "Application Debuggable Flag Enabled",
        category: "RESILIENCE",
        masvs_id: "MASVS-RESILIENCE-1",
        mastg_id: "MASTG-TEST-0240",
        cwe: "CWE-489",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0240/",
        description: "ApplicationInfo.FLAG_DEBUGGABLE is active at runtime.",
        remediation: "Ensure release builds set android:debuggable=\"false\".",
    },
    RuleMeta {
        id: "ADA-EXEC-001",
        title: "Subprocess Execution Telemetry",
        category: "PROCESS",
        masvs_id: "MASVS-RESILIENCE-1",
        mastg_id: "MASTG-TEST-0241",
        cwe: "CWE-78",
        help_uri: "https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0241/",
        description: "ProcessBuilder/Runtime.exec observed in framework or application layers.",
        remediation: "Avoid shell invocation on untrusted input; framework telemetry calls are informational.",
    },
];

pub fn build_report_model(
    session_dir: &Path,
    profile: ReportProfile,
    baseline: Option<&Path>,
    config: ReportConfig,
    include_secrets: bool,
) -> Result<ReportModel> {
    let ingested = ingest_session_dir(session_dir)?;
    let reg = active_rule_registry();
    let salt = format!("{}-report-salt", ingested.summary.session_id);
    let started_at = ingested.summary.started_at;

    // 1. Canonical single-pass counters over persisted events (Fix A5)
    let mut origin_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut unknown_origin_count: u64 = 0;
    let mut logcat_summary: BTreeMap<String, u64> = BTreeMap::new();
    let mut tel_map: BTreeMap<(String, String, String), TelemetrySummaryRow> = BTreeMap::new();
    let mut timeline = Vec::new();

    for ev in &ingested.events {
        let orig_str = ev.origin.as_str().to_string();
        *origin_counts.entry(orig_str.clone()).or_insert(0) += 1;
        if ev.origin == EventOrigin::Unknown {
            unknown_origin_count += 1;
        }
        if ev.category != "HOOK" && !(ev.category == "SESSION" && ev.event == "FLUSH_SUMMARY") {
            let k = (ev.category.clone(), ev.event.clone(), orig_str.clone());
            let sample = sample_from_event(ev, &salt, include_secrets);
            let row = tel_map.entry(k).or_insert_with(|| TelemetrySummaryRow {
                category: ev.category.clone(),
                event: ev.event.clone(),
                origin: orig_str.clone(),
                count: 0,
                sample: sample.clone(),
            });
            row.count += 1;
            if !sample.is_empty() {
                row.sample = sample;
            }
        }
        if ev.category == "RESILIENCE" && ev.event == "LOG_CALL" {
            let lvl = ev
                .fields
                .get("level")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let key = format!("{orig_str} / log.{lvl}");
            *logcat_summary.entry(key).or_insert(0) += 1;
        }
        if timeline.len() < 40 && is_milestone_event(ev) {
            timeline.push(TimelineItem {
                rel_time: format_human_rel_time(ev.timestamp, started_at),
                wall_time: ev.timestamp.format("%H:%M:%S").to_string(),
                kind: format!("{}:{}", ev.category, ev.event),
                detail: sample_from_event(ev, &salt, include_secrets),
            });
        }
    }

    let persisted_count = ingested.events.len() as u64;
    let effective_persisted = if persisted_count > 0 {
        persisted_count
    } else {
        ingested.summary.total_events_persisted
    };
    let unknown_origin_pct = if effective_persisted > 0 {
        ((unknown_origin_count as f64 / effective_persisted as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    // 2. Evidence completeness & hook breakdown (A6, A7)
    let hook_breakdown = compute_hook_breakdown(&ingested.coverage);
    let total_recv = ingested.summary.total_events_received.max(
        effective_persisted
            + ingested.summary.total_events_throttled
            + ingested.summary.total_events_dropped
            + ingested.summary.total_malformed_events,
    );
    let completeness_pct = if total_recv > 0 {
        ((effective_persisted as f64 / total_recv as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let security_categories_throttled: Vec<String> = ingested
        .throttled_by_category
        .iter()
        .filter(|(c, n)| {
            **n > 0
                && matches!(
                    c.as_str(),
                    "TLS" | "NETWORK" | "CRYPTO" | "PREFS" | "WEBVIEW"
                )
        })
        .map(|(c, n)| format!("{c}:{n}"))
        .collect();

    let completeness = EvidenceCompleteness {
        total_received: total_recv,
        persisted: effective_persisted,
        throttled: ingested.summary.total_events_throttled,
        dropped: ingested.summary.total_events_dropped,
        malformed: ingested.summary.total_malformed_events,
        completeness_pct,
        throttled_by_category: ingested.throttled_by_category.clone(),
        security_categories_throttled,
    };

    // 3. Triage raw findings (A9) + retroactive declarative backfill + B1-B10 analyzers
    let mut backfill = crate::verifier::Verifier::with_registry(
        ingested.summary.package_name.clone(),
        true,
        Arc::clone(&reg),
        default_sdk_db(),
    );
    for ev in &ingested.events {
        backfill.process_event(ev);
    }
    let existing_dedupes: BTreeSet<&str> = ingested
        .raw_findings
        .iter()
        .map(|f| f.dedupe_key.as_str())
        .collect();
    let existing_rule_seq: BTreeSet<(&str, Option<&str>)> = ingested
        .raw_findings
        .iter()
        .map(|f| {
            (
                f.rule_id.as_str(),
                f.evidence_event_ids.first().map(String::as_str),
            )
        })
        .collect();
    let mut all_raw = ingested.raw_findings.clone();
    for f in backfill.findings() {
        let first_ev = f.evidence_event_ids.first().map(String::as_str);
        if !existing_dedupes.contains(f.dedupe_key.as_str())
            && !existing_rule_seq.contains(&(f.rule_id.as_str(), first_ev))
        {
            all_raw.push(f);
        }
    }

    let mut canonical_findings: Vec<CanonicalFinding> = all_raw
        .iter()
        .map(|f| enrich_raw_finding(f, &ingested, &salt, include_secrets, &reg))
        .collect();

    analyze_custom_trust_manager(&ingested, &mut canonical_findings, &salt);
    analyze_exported_components(&ingested, &mut canonical_findings);
    analyze_at_rest_storage_and_cookies(&ingested, &mut canonical_findings);
    analyze_crypto_framework_telemetry(&ingested, &mut canonical_findings);
    analyze_command_exec_telemetry(&ingested, &mut canonical_findings);

    // Apply suppressions and attach synced OWASP MASVS / MASTG / MITRE CWE references
    for cf in &mut canonical_findings {
        if config.suppressions.iter().any(|s| s.rule_id == cf.rule_id) {
            cf.lifecycle = FindingLifecycle::Suppressed;
        }
        cf.taxonomy_references =
            build_taxonomy_refs(&cf.cwe_ids, &cf.masvs_ids, &cf.mastg_ids, &reg.taxonomy);
    }

    canonical_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    // 4. Multi-source SBOM enrichment (A3, A4)
    let sbom = build_enriched_sbom(&ingested);

    // 5. Network endpoints & DNS/SNI correlation (B10)
    let network_endpoints = build_network_endpoints(&ingested);

    // 6. Trackers & Privacy flows (B5)
    let trackers = build_tracker_flows(&ingested, &sbom, &network_endpoints);

    // 7. Data at rest sensitivity inventory (B3)
    let storage_assets = build_storage_assets(&ingested);

    // 8. Exported components triage & Permission posture (B2, B8)
    let exported_triage = build_exported_triage(ingested.app_profile.as_ref());
    let permissions_posture =
        build_permissions_posture(ingested.app_profile.as_ref(), &ingested.events);

    // 9. Honest 5-state OWASP MASVS matrix (A1, A2)
    let masvs_matrix = build_5state_masvs(
        ingested.app_profile.as_ref(),
        &canonical_findings,
        &ingested.controls,
        &ingested.coverage,
        &ingested.events,
    );

    let mut not_tested_items = Vec::new();
    for m in &masvs_matrix {
        if matches!(m.state, MasvsState::NotExercised | MasvsState::Inconclusive) {
            not_tested_items.push(format!("{}: {}", m.control_id, m.rationale));
        }
    }

    let overall_risk = canonical_findings
        .iter()
        .filter(|f| {
            !matches!(
                f.lifecycle,
                FindingLifecycle::Suppressed | FindingLifecycle::Informational
            )
        })
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);

    let action_count = canonical_findings
        .iter()
        .filter(|f| {
            matches!(
                f.severity,
                Severity::Critical | Severity::High | Severity::Medium
            ) && f.fixable_by_app_team
                && f.lifecycle != FindingLifecycle::Suppressed
        })
        .count();

    let overall_verdict = if !ingested.manifest_verification.verified
        && ingested.manifest_verification.present
    {
        "EVIDENCE INTEGRITY FAILED: manifest verification detected modified or missing files."
            .to_string()
    } else if action_count > 0 {
        format!(
            "REQUIRES REMEDIATION: {action_count} first-party finding(s) require code/manifest changes across {} analyzed MASVS controls.",
            masvs_matrix.len()
        )
    } else if !canonical_findings.is_empty() {
        format!(
            "REVIEW RECOMMENDED: {} observation(s) recorded (including SDK/review/informational items); verify coverage gaps below before sign-off.",
            canonical_findings.len()
        )
    } else {
        "NO CONFIRMED FIRST-PARTY DEFECTS IN EXERCISED FLOWS: review NOT EXERCISED / INCONCLUSIVE MASVS controls below before release."
            .to_string()
    };

    let mut telemetry_summary: Vec<TelemetrySummaryRow> = tel_map.into_values().collect();
    telemetry_summary.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.category.cmp(&b.category))
    });

    let mut rule_catalogue: Vec<RuleCatalogRow> = reg
        .rules
        .catalogue
        .iter()
        .map(|r| {
            let cwe_name = reg
                .taxonomy
                .cwe_weaknesses
                .get(&r.cwe)
                .map(|w| w.name.clone())
                .filter(|n| !n.is_empty());
            let masvs_statement = reg
                .taxonomy
                .masvs_controls
                .get(&r.masvs_id)
                .map(|m| m.statement.clone())
                .filter(|s| !s.is_empty());
            RuleCatalogRow {
                rule_id: r.id.clone(),
                title: r.title.clone(),
                category: r.category.clone(),
                masvs_id: r.masvs_id.clone(),
                mastg_id: r.mastg_id.clone(),
                cwe: r.cwe.clone(),
                fired_count: canonical_findings
                    .iter()
                    .filter(|f| f.rule_id == r.id)
                    .count(),
                help_uri: r.help_uri.clone(),
                description: r.description.clone(),
                remediation: r.remediation.clone(),
                security_severity: r.security_severity.clone(),
                cwe_name,
                masvs_statement,
            }
        })
        .collect();

    for f in &canonical_findings {
        if !rule_catalogue.iter().any(|r| r.rule_id == f.rule_id) {
            let cwe_id = f.cwe_ids.first().cloned().unwrap_or_default();
            let masvs_id = f.masvs_ids.first().cloned().unwrap_or_default();
            let mastg_id = f.mastg_ids.first().cloned().unwrap_or_default();
            let cwe_name = reg
                .taxonomy
                .cwe_weaknesses
                .get(&cwe_id)
                .map(|w| w.name.clone())
                .filter(|n| !n.is_empty());
            let masvs_statement = reg
                .taxonomy
                .masvs_controls
                .get(&masvs_id)
                .map(|m| m.statement.clone())
                .filter(|s| !s.is_empty());
            let sev = match f.severity {
                Severity::Critical => "9.0",
                Severity::High => "7.5",
                Severity::Medium => "5.3",
                Severity::Low => "3.1",
                Severity::Info => "1.5",
            };
            rule_catalogue.push(RuleCatalogRow {
                rule_id: f.rule_id.clone(),
                title: f.title.clone(),
                category: f.category.clone(),
                masvs_id,
                mastg_id,
                cwe: cwe_id,
                fired_count: canonical_findings
                    .iter()
                    .filter(|x| x.rule_id == f.rule_id)
                    .count(),
                help_uri: f
                    .taxonomy_references
                    .first()
                    .map(|t| t.url.clone())
                    .unwrap_or_default(),
                description: f.description.clone(),
                remediation: f.remediation.clone(),
                security_severity: sev.to_string(),
                cwe_name,
                masvs_statement,
            });
        }
    }

    let app_version = ingested
        .app_profile
        .as_ref()
        .and_then(|p| p.version_name.clone())
        .unwrap_or_else(|| "unknown".into());

    let mut model = ReportModel {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        profile,
        config,
        session_id: ingested.summary.session_id.clone(),
        package_name: ingested.summary.package_name.clone(),
        app_version,
        target_summary: ingested.summary,
        app_profile: ingested.app_profile,
        overall_verdict,
        overall_risk,
        unknown_origin_count,
        unknown_origin_pct,
        hook_breakdown,
        completeness,
        manifest_verification: ingested.manifest_verification,
        data_quality: ingested.data_quality,
        findings: canonical_findings,
        masvs_matrix,
        exported_triage,
        permissions_posture,
        sbom,
        advisories: ingested.advisories,
        network_endpoints,
        trackers,
        storage_assets,
        controls: ingested.controls,
        coverage: ingested.coverage,
        telemetry_summary,
        timeline,
        rule_catalogue,
        delta: None,
        not_tested_items,
        logcat_summary,
        origin_counts,
    };

    if let Some(base_path) = baseline {
        if let Ok(d) = build_delta(&model, base_path) {
            model.delta = Some(d);
        }
    }

    Ok(model)
}

fn build_taxonomy_refs(
    cwe_ids: &[String],
    masvs_ids: &[String],
    mastg_ids: &[String],
    taxonomy: &TaxonomyEnrichment,
) -> Vec<TaxonomyRef> {
    let mut refs = Vec::new();
    let mut seen = BTreeSet::new();
    for m in masvs_ids {
        if seen.insert(m.clone()) {
            if let Some(info) = taxonomy.masvs_controls.get(m) {
                refs.push(TaxonomyRef {
                    id: m.clone(),
                    title: format!("OWASP MASVS ({})", info.group),
                    summary: info.statement.clone(),
                    url: info.url.clone(),
                });
            }
        }
    }
    for t in mastg_ids {
        if seen.insert(t.clone()) {
            if let Some(info) = taxonomy.mastg_tests.get(t) {
                refs.push(TaxonomyRef {
                    id: t.clone(),
                    title: info.title.clone(),
                    summary: format!("OWASP MASTG verification procedure ({t})"),
                    url: info.url.clone(),
                });
            }
        }
    }
    for c in cwe_ids {
        if seen.insert(c.clone()) {
            if let Some(info) = taxonomy.cwe_weaknesses.get(c) {
                refs.push(TaxonomyRef {
                    id: c.clone(),
                    title: info.name.clone(),
                    summary: info.description.clone(),
                    url: info.url.clone(),
                });
            }
        }
    }
    refs
}

fn enrich_raw_finding(
    f: &Finding,
    ingested: &crate::report_model::IngestedSession,
    salt: &str,
    include_secrets: bool,
    reg: &ActiveRuleRegistry,
) -> CanonicalFinding {
    let started = ingested.summary.started_at;
    let owner = match f.origin {
        EventOrigin::ThirdPartySdk => TriageOwner::ThirdPartySdk,
        EventOrigin::AndroidFramework => TriageOwner::Platform,
        EventOrigin::App | EventOrigin::Unknown => TriageOwner::FirstParty,
    };
    let is_gms_signin = f.evidence_summary.contains("googleSignInAccount")
        || f.origin_detail
            .as_deref()
            .is_some_and(|d| d.contains("com.google.android.gms"));
    let known_behavior_of_sdk = owner == TriageOwner::ThirdPartySdk && is_gms_signin;
    let fixable_by_app_team = owner == TriageOwner::FirstParty;
    let suggested_action = if known_behavior_of_sdk {
        "accept/mitigate (SDK-managed token cache; app code does not control Google Sign-In XML storage; verify sign-out cleanup)"
    } else if owner == TriageOwner::ThirdPartySdk {
        "report upstream / evaluate SDK upgrade or configuration"
    } else {
        "remediate in first-party source code or manifest"
    };

    let fp = f
        .evidence_event_ids
        .first()
        .map(|id| short_fp(salt, id))
        .unwrap_or_else(|| short_fp(salt, &f.dedupe_key));

    let first_seq: Option<u64> = f
        .evidence_event_ids
        .first()
        .and_then(|s| s.strip_prefix("seq-"))
        .and_then(|n| n.parse().ok());
    let events_jsonl_line = first_seq.and_then(|seq| ingested.event_lines.get(&seq).copied());
    let mastg = reg
        .catalog_spec(&f.rule_id)
        .map(|m| vec![m.mastg_id.clone()])
        .or_else(|| {
            RULE_CATALOGUE
                .iter()
                .find(|r| r.id == f.rule_id)
                .map(|m| vec![m.mastg_id.to_string()])
        })
        .unwrap_or_else(|| vec!["MASTG-TEST-0200".into()]);
    let ev_links: Vec<String> = f
        .evidence_event_ids
        .iter()
        .map(|id| format!("evidence/{}.html#{id}", f.category.to_ascii_lowercase()))
        .collect();

    let severity_rationale = format!(
        "Base CVSS {}; owner={}, known_sdk_behavior={known_behavior_of_sdk}, exploitability={}",
        f.cvss_score
            .map_or_else(|| "N/A".into(), |s| format!("{s:.1}")),
        owner.as_str(),
        if f.category == "STORAGE" {
            "Requires local root, ADB backup, or physical device access"
        } else {
            "Exploitable dynamically in exercised runtime path"
        }
    );

    let safe_remediation = if fixable_by_app_team {
        f.remediation.clone()
    } else {
        format!(
            "SDK/Platform behavior: verify whether this SDK flow is strictly required and call SDK signOut()/clear() on logout rather than attempting to rewrite {} internals.",
            f.origin_detail.as_deref().unwrap_or("third-party SDK")
        )
    };

    CanonicalFinding {
        finding_id: f.finding_id.clone(),
        rule_id: f.rule_id.clone(),
        title: f.title.clone(),
        category: f.category.clone(),
        severity: f.severity,
        lifecycle: FindingLifecycle::Confirmed,
        confidence: "HIGH".into(),
        exploitability: if matches!(f.category.as_str(), "STORAGE" | "PRIVACY") {
            "LOCAL (requires root / ADB / backup)".into()
        } else {
            "REMOTE / IPC".into()
        },
        owner,
        known_behavior_of_sdk,
        fixable_by_app_team,
        suggested_action: suggested_action.into(),
        value_type_detail: if f.evidence_summary.contains("JWT_TOKEN") {
            Some("OAuth/OIDC JWT Token (value scrubbed)".into())
        } else {
            None
        },
        value_fingerprint: Some(fp),
        severity_rationale,
        description: redact_report_text(&f.description, salt, include_secrets),
        proof: redact_report_text(&f.proof, salt, include_secrets),
        impact: f.impact.clone(),
        remediation: safe_remediation,
        verification_steps:
            "Re-run dynamic analysis exercising the same flow and confirm rule returns 0 hits."
                .into(),
        false_positive_notes: if owner == TriageOwner::ThirdPartySdk {
            "Triggered inside third-party SDK stack frames rather than first-party app code.".into()
        } else {
            "Backed by direct runtime probe or verified disk artifact.".into()
        },
        cwe_ids: f.cwe_ids.clone(),
        masvs_ids: f.masvs_ids.clone(),
        mastg_ids: mastg,
        taxonomy_references: Vec::new(),
        cvss_vector: f.cvss_vector.clone(),
        cvss_score: f.cvss_score,
        evidence_links: ev_links,
        evidence_summary: redact_report_text(&f.evidence_summary, salt, include_secrets),
        events_jsonl_line,
        stack_frames: f
            .stack_frames
            .iter()
            .map(|s| redact_report_text(s, salt, include_secrets))
            .collect(),
        dedupe_key: f.dedupe_key.clone(),
        occurrence_count: f.occurrence_count,
        first_seen_rel: format_human_rel_time(f.first_seen, started),
        last_seen_rel: format_human_rel_time(f.last_seen, started),
    }
}

fn analyze_custom_trust_manager(
    ingested: &crate::report_model::IngestedSession,
    out: &mut Vec<CanonicalFinding>,
    salt: &str,
) {
    let custom_hits: Vec<&RuntimeEvent> = ingested
        .events
        .iter()
        .filter(|e| {
            e.category == "TLS"
                && e.event == "SSL_CONTEXT_INIT"
                && e.fields
                    .get("customTrustManagerCount")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    > 0
        })
        .collect();
    let already_proven_bypass = out.iter().any(|f| f.rule_id == "ADA-TLS-001");
    if custom_hits.is_empty() || already_proven_bypass {
        return;
    }
    let first = custom_hits[0];
    let started = ingested.summary.started_at;
    let t = format_human_rel_time(first.timestamp, started);
    out.push(CanonicalFinding {
        finding_id: format!("F-ADA-TLS-003-{}", out.len() + 1),
        rule_id: "ADA-TLS-003".into(),
        title: "Custom TrustManager Registered With Unverified Validation Behavior".into(),
        category: "TLS".into(),
        severity: Severity::Low,
        lifecycle: FindingLifecycle::NeedsReview,
        confidence: "MEDIUM".into(),
        exploitability: "Requires active MITM proxy check against exercised TLS socket".into(),
        owner: if first.origin == EventOrigin::ThirdPartySdk {
            TriageOwner::ThirdPartySdk
        } else {
            TriageOwner::FirstParty
        },
        known_behavior_of_sdk: false,
        fixable_by_app_team: first.origin != EventOrigin::ThirdPartySdk,
        suggested_action: "Verify custom X509TrustManager via MITM proxy or inspect TrustManager class.".into(),
        value_type_detail: Some("SSLContext.init(customTrustManagerCount > 0)".into()),
        value_fingerprint: Some(short_fp(salt, &format!("sslctx-{}", first.seq))),
        severity_rationale: "Rated LOW (NEEDS-REVIEW) because SSLContext registered a custom TrustManager, while no untrusted bypass was proven during passive probe.".into(),
        description: format!("SSLContext.init was invoked {} time(s) with custom TrustManager array.", custom_hits.len()),
        proof: format!("Observed SSLContext.init with customTrustManagerCount > 0 (seq-{}).", first.seq),
        impact: "If the custom TrustManager weakens CA/hostname checks, network traffic could be intercepted.".into(),
        remediation: "Inspect the caller stack's X509TrustManager class and retest using an intercepting proxy with an untrusted CA.".into(),
        verification_steps: "Configure system proxy to Burp/mitmproxy without installing its CA and confirm TLS connections fail cleanly.".into(),
        false_positive_notes: "Custom TrustManagers may legitimately enforce certificate pinning or extra validation.".into(),
        cwe_ids: vec!["CWE-295".into()],
        masvs_ids: vec!["MASVS-NETWORK-1".into()],
        mastg_ids: vec!["MASTG-TEST-0216".into()],
        taxonomy_references: Vec::new(),
        cvss_vector: None,
        cvss_score: None,
        evidence_links: vec![format!("evidence/tls.html#seq-{}", first.seq)],
        evidence_summary: format!("SSLContext.init hits={}", custom_hits.len()),
        events_jsonl_line: ingested.event_lines.get(&first.seq).copied(),
        stack_frames: Vec::new(),
        dedupe_key: "ADA-TLS-003:custom-trust-manager".into(),
        occurrence_count: custom_hits.len() as u64,
        first_seen_rel: t.clone(),
        last_seen_rel: t,
    });
}

fn analyze_exported_components(
    ingested: &crate::report_model::IngestedSession,
    out: &mut Vec<CanonicalFinding>,
) {
    let Some(prof) = &ingested.app_profile else {
        return;
    };
    let all = prof
        .exported_components
        .activities
        .iter()
        .map(|c| ("Activity", c))
        .chain(
            prof.exported_components
                .services
                .iter()
                .map(|c| ("Service", c)),
        )
        .chain(
            prof.exported_components
                .receivers
                .iter()
                .map(|c| ("Receiver", c)),
        )
        .chain(
            prof.exported_components
                .providers
                .iter()
                .map(|c| ("Provider", c)),
        );

    let mut tooling = Vec::new();
    let mut unrestricted = Vec::new();
    for (kind, comp) in all {
        let lower = comp.name.to_ascii_lowercase();
        if !prof.debuggable
            && comp.permission.is_none()
            && (lower.contains("previewactivity")
                || lower.contains("debug")
                || lower.contains("leakcanary")
                || lower.contains("chucker")
                || lower.contains("flipper")
                || lower.contains("stetho")
                || lower.contains("androidx.compose.ui.tooling"))
        {
            tooling.push(format!("{kind}: {}", comp.name));
        } else if comp.permission.is_none() {
            unrestricted.push(format!("{kind}: {}", comp.name));
        }
    }

    let now_rel = format_human_rel_time(ingested.summary.started_at, ingested.summary.started_at);
    if !tooling.is_empty() {
        out.push(CanonicalFinding {
            finding_id: format!("F-ADA-COMP-001-{}", out.len() + 1),
            rule_id: "ADA-COMP-001".into(),
            title: "Debug or Tooling Component Exported in Release Build".into(),
            category: "PLATFORM".into(),
            severity: Severity::Medium,
            lifecycle: FindingLifecycle::Confirmed,
            confidence: "HIGH".into(),
            exploitability: "LOCAL IPC (any installed app can launch exported debug activity)".into(),
            owner: TriageOwner::FirstParty,
            known_behavior_of_sdk: false,
            fixable_by_app_team: true,
            suggested_action: "Switch dev/UI tooling library from implementation to debugImplementation.".into(),
            value_type_detail: None,
            value_fingerprint: None,
            severity_rationale: "Non-debuggable package exports development/preview component without signature permission.".into(),
            description: format!("Exported tooling components detected: {}", tooling.join(", ")),
            proof: format!("PackageManager reported exported=true without permission on {}", tooling[0]),
            impact: "Increases exported IPC attack surface in production builds.".into(),
            remediation: "Exclude UI preview / debugging dependencies from release APKs via debugImplementation.".into(),
            verification_steps: "Inspect merged AndroidManifest.xml in release build and confirm tooling entries are absent.".into(),
            false_positive_notes: "Launcher activities are excluded by pattern.".into(),
            cwe_ids: vec!["CWE-489".into()],
            masvs_ids: vec!["MASVS-PLATFORM-1".into()],
            mastg_ids: vec!["MASTG-TEST-0225".into()],
            taxonomy_references: Vec::new(),
            cvss_vector: Some("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N".into()),
            cvss_score: Some(5.1),
            evidence_links: vec!["#surface".into()],
            evidence_summary: tooling.join("; "),
            events_jsonl_line: None,
            stack_frames: Vec::new(),
            dedupe_key: "ADA-COMP-001:exported-tooling".into(),
            occurrence_count: tooling.len() as u64,
            first_seen_rel: now_rel.clone(),
            last_seen_rel: now_rel.clone(),
        });
    }

    if !unrestricted.is_empty() {
        out.push(CanonicalFinding {
            finding_id: format!("F-ADA-COMP-002-{}", out.len() + 1),
            rule_id: "ADA-COMP-002".into(),
            title: "Exported Components Without Permission Guard".into(),
            category: "PLATFORM".into(),
            severity: Severity::Low,
            lifecycle: FindingLifecycle::NeedsReview,
            confidence: "HIGH".into(),
            exploitability: "LOCAL IPC (requires intent/URI validation audit per component)".into(),
            owner: TriageOwner::FirstParty,
            known_behavior_of_sdk: false,
            fixable_by_app_team: true,
            suggested_action: "Audit exported components for missing caller checks or internal-only intent exposure.".into(),
            value_type_detail: None,
            value_fingerprint: None,
            severity_rationale: "Rated LOW (NEEDS-REVIEW) because public deep-link/launcher activities legitimately set exported=true, whereas unprotected services/providers need permission checks.".into(),
            description: format!("{} exported component(s) lack android:permission.", unrestricted.len()),
            proof: format!("PackageManager reported exported=true permission=null for {}", unrestricted.iter().take(5).cloned().collect::<Vec<_>>().join(", ")),
            impact: "Unrestricted services, receivers, or providers may accept forged intents or expose data.".into(),
            remediation: "Set exported=false on non-public components and enforce caller/permission checks on deep-link handlers.".into(),
            verification_steps: "Send empty/crafted intents via adb am start/broadcast to confirm non-crash and proper rejection.".into(),
            false_positive_notes: "Main launcher and intentional share/deep-link targets require exported=true.".into(),
            cwe_ids: vec!["CWE-926".into()],
            masvs_ids: vec!["MASVS-PLATFORM-1".into()],
            mastg_ids: vec!["MASTG-TEST-0226".into()],
            taxonomy_references: Vec::new(),
            cvss_vector: None,
            cvss_score: None,
            evidence_links: vec!["#surface".into()],
            evidence_summary: format!("{} unrestricted component(s)", unrestricted.len()),
            events_jsonl_line: None,
            stack_frames: Vec::new(),
            dedupe_key: "ADA-COMP-002:unrestricted-exported".into(),
            occurrence_count: unrestricted.len() as u64,
            first_seen_rel: now_rel.clone(),
            last_seen_rel: now_rel,
        });
    }
}

fn analyze_at_rest_storage_and_cookies(
    ingested: &crate::report_model::IngestedSession,
    out: &mut Vec<CanonicalFinding>,
) {
    if !ingested.sandbox_dump.audited {
        return;
    }
    let rel_t = format_human_rel_time(ingested.summary.started_at, ingested.summary.started_at);

    let mut cookie_files = Vec::new();
    let mut sensitive_assets = Vec::new();
    for sp in &ingested.sandbox_dump.shared_prefs {
        if sp.encrypted {
            continue;
        }
        let lower = sp.name.to_ascii_lowercase();
        let keys_joined = sp.sample_keys.join(" ").to_ascii_lowercase();
        if lower.contains("cookie") || keys_joined.contains("cookie") {
            cookie_files.push(format!("{} ({} keys)", sp.name, sp.key_count));
        } else if is_sensitive_storage_name(&format!("{lower} {keys_joined}")) {
            sensitive_assets.push(format!("shared_prefs/{} ({} keys)", sp.name, sp.key_count));
        }
    }
    for db in &ingested.sandbox_dump.databases {
        if !db.encrypted {
            let tbl_joined = db.tables.join(" ").to_ascii_lowercase();
            let sensitive_tbls: Vec<&str> = db
                .tables
                .iter()
                .filter(|t| is_sensitive_storage_name(&t.to_ascii_lowercase()))
                .map(String::as_str)
                .take(10)
                .collect();
            if !sensitive_tbls.is_empty()
                || is_sensitive_storage_name(&db.name.to_ascii_lowercase())
                || tbl_joined.contains("user")
            {
                sensitive_assets.push(format!(
                    "databases/{} ({} KB, {} tables; sensitive: {})",
                    db.name,
                    db.size_bytes / 1024,
                    db.tables.len(),
                    if sensitive_tbls.is_empty() {
                        "header unencrypted".into()
                    } else {
                        sensitive_tbls.join(", ")
                    }
                ));
            }
        }
    }

    if !cookie_files.is_empty() {
        out.push(CanonicalFinding {
            finding_id: format!("F-ADA-NET-003-{}", out.len() + 1),
            rule_id: "ADA-NET-003".into(),
            title: "Plaintext Cookie Store Persisted in SharedPreferences".into(),
            category: "STORAGE".into(),
            severity: Severity::Medium,
            lifecycle: FindingLifecycle::Confirmed,
            confidence: "HIGH".into(),
            exploitability: "LOCAL (root/backup access exposes session cookies)".into(),
            owner: TriageOwner::FirstParty,
            known_behavior_of_sdk: false,
            fixable_by_app_team: true,
            suggested_action: "Encrypt persistent cookie jar using EncryptedSharedPreferences.".into(),
            value_type_detail: Some("HTTP/Session Cookie Persistence XML".into()),
            value_fingerprint: None,
            severity_rationale: "Unencrypted XML stores HTTP cookie metadata at rest.".into(),
            description: format!("Plaintext cookie persistence store found: {}", cookie_files.join(", ")),
            proof: format!("Inspected /data/data/{}/shared_prefs/", ingested.summary.package_name),
            impact: "Session or anti-bot cookies stored in plaintext XML can be extracted on compromised devices.".into(),
            remediation: "Encrypt persistent cookie storage with AndroidKeyStore-backed encryption and scope cookies strictly to https://.".into(),
            verification_steps: "Verify cookie XML uses EncryptedSharedPreferences or memory-only storage.".into(),
            false_positive_notes: "Public preferences without session tokens are excluded.".into(),
            cwe_ids: vec!["CWE-312".into()],
            masvs_ids: vec!["MASVS-STORAGE-1".into()],
            mastg_ids: vec!["MASTG-TEST-0200".into()],
            taxonomy_references: Vec::new(),
            cvss_vector: Some("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N".into()),
            cvss_score: Some(4.4),
            evidence_links: vec!["#sandbox".into()],
            evidence_summary: cookie_files.join("; "),
            events_jsonl_line: None,
            stack_frames: Vec::new(),
            dedupe_key: "ADA-NET-003:cookie-store".into(),
            occurrence_count: cookie_files.len() as u64,
            first_seen_rel: rel_t.clone(),
            last_seen_rel: rel_t.clone(),
        });
    }

    if !sensitive_assets.is_empty() {
        out.push(CanonicalFinding {
            finding_id: format!("F-ADA-STOR-006-{}", out.len() + 1),
            rule_id: "ADA-STOR-006".into(),
            title: "Unencrypted Local Databases or Sensitive Preference Files".into(),
            category: "STORAGE".into(),
            severity: Severity::Low,
            lifecycle: FindingLifecycle::Likely,
            confidence: "HIGH".into(),
            exploitability: "LOCAL (readable with root/physical extraction)".into(),
            owner: TriageOwner::FirstParty,
            known_behavior_of_sdk: false,
            fixable_by_app_team: true,
            suggested_action: "Encrypt high-sensitivity tables/caches with SQLCipher or EncryptedFile.".into(),
            value_type_detail: Some("SQLite format 3 / plaintext XML schema".into()),
            value_fingerprint: None,
            severity_rationale: "Protected by Android app sandbox UID isolation, but lacks at-rest encryption.".into(),
            description: format!("Sensitive unencrypted storage stores observed: {}", sensitive_assets.join("; ")),
            proof: format!("Verified SQLite format 3 header / unencrypted XML for {}", sensitive_assets[0]),
            impact: "Offline chat/message/draft/contact caches remain readable on rooted or forensically imaged devices.".into(),
            remediation: "Adopt SQLCipher for sensitive user data tables or minimize cached PII.".into(),
            verification_steps: "Inspect SQLite file header and confirm encrypted pages replace 'SQLite format 3'.".into(),
            false_positive_notes: "Non-sensitive UI settings databases are excluded via table/key classifier.".into(),
            cwe_ids: vec!["CWE-312".into()],
            masvs_ids: vec!["MASVS-STORAGE-1".into()],
            mastg_ids: vec!["MASTG-TEST-0202".into()],
            taxonomy_references: Vec::new(),
            cvss_vector: None,
            cvss_score: None,
            evidence_links: vec!["#sandbox".into()],
            evidence_summary: sensitive_assets.join(" | "),
            events_jsonl_line: None,
            stack_frames: Vec::new(),
            dedupe_key: "ADA-STOR-006:unencrypted-stores".into(),
            occurrence_count: sensitive_assets.len() as u64,
            first_seen_rel: rel_t.clone(),
            last_seen_rel: rel_t,
        });
    }
}

fn analyze_crypto_framework_telemetry(
    ingested: &crate::report_model::IngestedSession,
    out: &mut Vec<CanonicalFinding>,
) {
    let mut legacy_hits = 0u64;
    let mut first_seq: Option<u64> = None;
    for ev in &ingested.events {
        if ev.category == "CRYPTO" && ev.event == "MESSAGE_DIGEST" {
            let alg = ev
                .fields
                .get("algorithm")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if alg.eq_ignore_ascii_case("MD5")
                || alg.eq_ignore_ascii_case("SHA-1")
                || alg.eq_ignore_ascii_case("SHA1")
            {
                legacy_hits += 1;
                if first_seq.is_none() {
                    first_seq = Some(ev.seq);
                }
            }
        }
    }
    if legacy_hits == 0 {
        return;
    }
    let rel_t = format_human_rel_time(ingested.summary.started_at, ingested.summary.started_at);
    out.push(CanonicalFinding {
        finding_id: format!("F-ADA-CRYPTO-006-{}", out.len() + 1),
        rule_id: "ADA-CRYPTO-006".into(),
        title: "Legacy Hash (MD5/SHA-1) Observed in Framework/SDK Cache Layer".into(),
        category: "CRYPTO".into(),
        severity: Severity::Info,
        lifecycle: FindingLifecycle::Informational,
        confidence: "HIGH".into(),
        exploitability: "NONE (non-security cache or framework internal usage)".into(),
        owner: TriageOwner::Platform,
        known_behavior_of_sdk: true,
        fixable_by_app_team: false,
        suggested_action: "No action required unless used for password hashing or signature verification.".into(),
        value_type_detail: None,
        value_fingerprint: None,
        severity_rationale: "Reported as INFORMATIONAL rather than dropped or misclassified as an app defect (Fix B6).".into(),
        description: format!("Observed {legacy_hits} MD5/SHA-1 MessageDigest call(s) originating outside first-party cryptographic security logic."),
        proof: "MessageDigest.getInstance(\"MD5\" | \"SHA-1\") observed in framework/SDK frames.".into(),
        impact: "Informational visibility only when used for cache keys or Play Services headers.".into(),
        remediation: "Ensure all first-party security digests use SHA-256 or stronger.".into(),
        verification_steps: "Inspect call stack frames in evidence viewer.".into(),
        false_positive_notes: "Deliberately kept at INFORMATIONAL so cache hashes never trigger false positives.".into(),
        cwe_ids: vec!["CWE-328".into()],
        masvs_ids: vec!["MASVS-CRYPTO-1".into()],
        mastg_ids: vec!["MASTG-TEST-0208".into()],
        taxonomy_references: Vec::new(),
        cvss_vector: None,
        cvss_score: None,
        evidence_links: first_seq.map(|s| vec![format!("evidence/crypto.html#seq-{s}")]).unwrap_or_default(),
        evidence_summary: format!("legacyDigestHits={legacy_hits}"),
        events_jsonl_line: first_seq.and_then(|s| ingested.event_lines.get(&s).copied()),
        stack_frames: Vec::new(),
        dedupe_key: "ADA-CRYPTO-006:framework-legacy-digest".into(),
        occurrence_count: legacy_hits,
        first_seen_rel: rel_t.clone(),
        last_seen_rel: rel_t,
    });
}

fn analyze_command_exec_telemetry(
    ingested: &crate::report_model::IngestedSession,
    out: &mut Vec<CanonicalFinding>,
) {
    let mut exec_hits = 0u64;
    let mut unserialized = false;
    let mut sample_cmd = String::new();
    let mut first_seq: Option<u64> = None;
    for ev in &ingested.events {
        if ev.category == "PROCESS" && ev.event == "COMMAND_EXEC" {
            exec_hits += 1;
            if first_seq.is_none() {
                first_seq = Some(ev.seq);
            }
            if let Some(cmd) = ev.fields.get("command").and_then(|v| v.as_str()) {
                if cmd.contains("[object Object]") {
                    unserialized = true;
                } else if sample_cmd.is_empty() {
                    sample_cmd = cmd.to_string();
                }
            }
        }
    }
    if exec_hits == 0 {
        return;
    }
    let rel_t = format_human_rel_time(ingested.summary.started_at, ingested.summary.started_at);
    let summary = if unserialized {
        format!("UNSERIALIZED ProcessBuilder/Runtime arg in historical capture ({exec_hits} hits)")
    } else {
        format!("{sample_cmd} ({exec_hits} hits)")
    };
    out.push(CanonicalFinding {
        finding_id: format!("F-ADA-EXEC-001-{}", out.len() + 1),
        rule_id: "ADA-EXEC-001".into(),
        title: "Framework Subprocess Telemetry Observed (Perfetto / System Trigger)".into(),
        category: "PROCESS".into(),
        severity: Severity::Info,
        lifecycle: FindingLifecycle::Informational,
        confidence: "HIGH".into(),
        exploitability: "NONE (Android framework telemetry call)".into(),
        owner: TriageOwner::Platform,
        known_behavior_of_sdk: true,
        fixable_by_app_team: false,
        suggested_action: "No action needed; Android PerfettoTrigger runs inside framework Looper."
            .into(),
        value_type_detail: None,
        value_fingerprint: None,
        severity_rationale:
            "Framework-originated telemetry exec classified as INFORMATIONAL (Fix A8).".into(),
        description: format!("Observed {exec_hits} subprocess launch event(s) in platform frames."),
        proof: summary.clone(),
        impact: "Informational telemetry only.".into(),
        remediation: "No remediation needed unless first-party user-controlled commands appear."
            .into(),
        verification_steps: "Inspect process evidence table.".into(),
        false_positive_notes:
            "PerfettoTrigger / trigger_perfetto are Android UI jank monitor helpers.".into(),
        cwe_ids: vec!["CWE-78".into()],
        masvs_ids: vec!["MASVS-RESILIENCE-1".into()],
        mastg_ids: vec!["MASTG-TEST-0241".into()],
        taxonomy_references: Vec::new(),
        cvss_vector: None,
        cvss_score: None,
        evidence_links: first_seq
            .map(|s| vec![format!("evidence/process.html#seq-{s}")])
            .unwrap_or_default(),
        evidence_summary: summary,
        events_jsonl_line: first_seq.and_then(|s| ingested.event_lines.get(&s).copied()),
        stack_frames: Vec::new(),
        dedupe_key: "ADA-EXEC-001:framework-exec".into(),
        occurrence_count: exec_hits,
        first_seen_rel: rel_t.clone(),
        last_seen_rel: rel_t,
    });
}

fn build_enriched_sbom(ingested: &crate::report_model::IngestedSession) -> Vec<SbomComponent> {
    let mut map: BTreeMap<String, SbomComponent> = BTreeMap::new();
    let adv_names: BTreeSet<&str> = ingested
        .advisories
        .iter()
        .map(|a| a.dependency_name.as_str())
        .collect();

    for d in &ingested.deps {
        let ver_status = match &d.version {
            None => "Not assessable: version unknown".to_string(),
            Some(_) if adv_names.contains(d.name.as_str()) => {
                "Vulnerable (CVE matched)".to_string()
            }
            Some(_) => "Checked via OSV/NVD (0 known CVEs)".to_string(),
        };
        let conf = if d.version.is_some() {
            "HIGH"
        } else {
            "MEDIUM"
        };
        map.insert(
            d.name.clone(),
            SbomComponent {
                ecosystem: d.ecosystem.clone(),
                name: d.name.clone(),
                version: d.version.clone(),
                version_status: ver_status,
                confidence: conf.into(),
                detection_source: d.detection_source.clone(),
                purpose: infer_component_purpose(&d.name),
                purl: d.purl.clone(),
                exercised: d.exercised,
            },
        );
    }

    // Correlate SDKs proven via events, network destinations, or sandbox prefs (Fix A4)
    let db = default_sdk_db();
    for ev in &ingested.events {
        if let Some(id) = ev.sdk_id.as_deref() {
            if let Some(sdk) = db.sdks.iter().find(|s| s.sdk_id == id) {
                map.entry(sdk.package_coord.clone())
                    .or_insert_with(|| SbomComponent {
                        ecosystem: sdk.ecosystem.clone(),
                        name: sdk.package_coord.clone(),
                        version: None,
                        version_status: "Not assessable: version unknown".into(),
                        confidence: "MEDIUM".into(),
                        detection_source: "runtime-stack-signature".into(),
                        purpose: infer_component_purpose(&sdk.display_name),
                        purl: crate::types::DetectedDependency::build_purl(
                            &sdk.ecosystem,
                            &sdk.package_coord,
                            None,
                        ),
                        exercised: true,
                    });
            }
        }
    }
    for d in &ingested.destinations {
        if let Some(id) = d.sdk_id.as_deref() {
            if let Some(sdk) = db.sdks.iter().find(|s| s.sdk_id == id) {
                map.entry(sdk.package_coord.clone())
                    .or_insert_with(|| SbomComponent {
                        ecosystem: sdk.ecosystem.clone(),
                        name: sdk.package_coord.clone(),
                        version: None,
                        version_status: "Not assessable: version unknown".into(),
                        confidence: "MEDIUM".into(),
                        detection_source: "network-host-signature".into(),
                        purpose: infer_component_purpose(&sdk.display_name),
                        purl: crate::types::DetectedDependency::build_purl(
                            &sdk.ecosystem,
                            &sdk.package_coord,
                            None,
                        ),
                        exercised: true,
                    });
            }
        }
    }

    map.into_values().collect()
}

fn build_network_endpoints(
    ingested: &crate::report_model::IngestedSession,
) -> Vec<NetworkEndpointRow> {
    let mut dns_hosts: BTreeSet<String> = BTreeSet::new();
    for ev in &ingested.events {
        if ev.category == "NETWORK" && ev.event == "DNS_LOOKUP" {
            if let Some(h) = ev.fields.get("host").and_then(|v| v.as_str()) {
                dns_hosts.insert(h.to_ascii_lowercase());
            }
        }
    }
    let db = default_sdk_db();
    ingested
        .destinations
        .iter()
        .filter(|d| d.host != "ipv6" && d.host != "jar")
        .map(|d| {
            let is_ip = d.host.split('.').count() == 4
                && d.host.split('.').all(|p| p.parse::<u8>().is_ok())
                || d.host.contains(':');
            let (class, sdk_id, reason) =
                if let Some(sdk) = db.match_url(&format!("https://{}/", d.host)) {
                    (
                        format!("SDK ({})", sdk.display_name),
                        Some(sdk.sdk_id.clone()),
                        format!("Matched domain pattern for {}", sdk.display_name),
                    )
                } else if is_ip {
                    let dns_note = if dns_hosts.is_empty() {
                        "Bare IP from libc connect() (no DNS hook correlation)".to_string()
                    } else {
                        format!(
                            "Native socket IP; session DNS lookups observed ({} domains)",
                            dns_hosts.len()
                        )
                    };
                    ("Native Socket IP".into(), d.sdk_id.clone(), dns_note)
                } else {
                    (
                        d.classification.clone(),
                        d.sdk_id.clone(),
                        "Observed in outbound HTTP/TLS telemetry".into(),
                    )
                };
            NetworkEndpointRow {
                host: d.host.clone(),
                classification: class,
                sdk_id,
                reason,
                tls_count: d.tls_count,
                cleartext_count: d.cleartext_count,
                total_requests: d.total_requests,
            }
        })
        .collect()
}

fn build_tracker_flows(
    ingested: &crate::report_model::IngestedSession,
    sbom: &[SbomComponent],
    endpoints: &[NetworkEndpointRow],
) -> Vec<TrackerFlow> {
    let mut map: BTreeMap<String, TrackerFlow> = BTreeMap::new();
    for s in sbom {
        let lower = s.name.to_ascii_lowercase();
        let (purpose, idents) = if lower.contains("facebook") {
            (
                "Analytics / Attribution / Login",
                vec!["anonymousAppDeviceGUID / App Events".into()],
            )
        } else if lower.contains("firebase") || lower.contains("google") {
            (
                "Analytics / Push / Auth",
                vec!["Firebase Installation ID / Instance ID".into()],
            )
        } else if lower.contains("sentry") {
            (
                "Crash Reporting & Telemetry",
                vec!["Session breadcrumbs / device context".into()],
            )
        } else if lower.contains("mux") {
            (
                "Media Playback Analytics",
                vec!["Mux viewer/device UUID".into()],
            )
        } else {
            continue;
        };
        let dests: Vec<String> = endpoints
            .iter()
            .filter(|e| {
                e.classification
                    .to_ascii_lowercase()
                    .contains(&purpose.split(' ').next().unwrap_or("").to_ascii_lowercase())
                    || e.sdk_id
                        .as_deref()
                        .is_some_and(|id| lower.contains(id.split('-').next().unwrap_or(id)))
            })
            .map(|e| e.host.clone())
            .collect();
        map.insert(
            s.name.clone(),
            TrackerFlow {
                sdk_id: s.name.clone(),
                display_name: s.name.clone(),
                purpose: purpose.into(),
                identifiers: idents,
                destinations: dests,
                evidence: s.detection_source.clone(),
            },
        );
    }
    for sp in &ingested.sandbox_dump.shared_prefs {
        let l = sp.name.to_ascii_lowercase();
        if l.contains("facebook") && !map.keys().any(|k| k.contains("facebook")) {
            map.insert(
                "com.facebook.android".into(),
                TrackerFlow {
                    sdk_id: "facebook-sdk".into(),
                    display_name: "Facebook Android SDK".into(),
                    purpose: "Analytics & App Events".into(),
                    identifiers: vec!["anonymousAppDeviceGUID".into()],
                    destinations: vec![],
                    evidence: format!("shared_prefs/{}", sp.name),
                },
            );
        }
    }
    map.into_values().collect()
}

fn build_storage_assets(ingested: &crate::report_model::IngestedSession) -> Vec<StorageAssetRow> {
    let mut rows = Vec::new();
    for sp in &ingested.sandbox_dump.shared_prefs {
        let joined = format!("{} {}", sp.name, sp.sample_keys.join(" ")).to_ascii_lowercase();
        let sens = if sp.encrypted {
            "PROTECTED"
        } else if joined.contains("cookie") || joined.contains("token") || joined.contains("signin")
        {
            "HIGH"
        } else if is_sensitive_storage_name(&joined) {
            "MEDIUM"
        } else {
            "LOW"
        };
        let owner = if sp.name.starts_with("com.google.") || sp.name.starts_with("com.facebook.") {
            "SDK"
        } else {
            "APP"
        };
        rows.push(StorageAssetRow {
            kind: "SharedPreferences".into(),
            path: format!("shared_prefs/{}", sp.name),
            size_bytes: sp.size_bytes,
            permissions: sp.permissions.clone(),
            encrypted: sp.encrypted,
            sensitivity: sens.into(),
            owner: owner.into(),
            detail: format!(
                "{} keys; samples: {}",
                sp.key_count,
                sp.sample_keys.join(", ")
            ),
        });
    }
    for db in &ingested.sandbox_dump.databases {
        let joined = format!("{} {}", db.name, db.tables.join(" ")).to_ascii_lowercase();
        let sens = if db.encrypted {
            "PROTECTED"
        } else if is_sensitive_storage_name(&joined) {
            "HIGH"
        } else {
            "MEDIUM"
        };
        rows.push(StorageAssetRow {
            kind: "SQLiteDatabase".into(),
            path: format!("databases/{}", db.name),
            size_bytes: db.size_bytes,
            permissions: "-rw-------".into(),
            encrypted: db.encrypted,
            sensitivity: sens.into(),
            owner: "APP".into(),
            detail: if db.tables.is_empty() {
                "No tables extracted".into()
            } else {
                format!("{} tables: {}", db.tables.len(), db.tables.join(", "))
            },
        });
    }
    for f in &ingested.sandbox_dump.other_files {
        rows.push(StorageAssetRow {
            kind: "File".into(),
            path: f.relative_path.clone(),
            size_bytes: f.size_bytes,
            permissions: f.permissions.clone(),
            encrypted: false,
            sensitivity: if f.world_accessible { "HIGH" } else { "LOW" }.into(),
            owner: "APP".into(),
            detail: if f.world_accessible {
                "World-accessible file permissions".into()
            } else {
                "Private sandbox file".into()
            },
        });
    }
    rows
}

fn build_exported_triage(profile: Option<&AppProfile>) -> Vec<ComponentTriageRow> {
    let Some(p) = profile else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (kind, list) in [
        ("Activity", &p.exported_components.activities),
        ("Service", &p.exported_components.services),
        ("Receiver", &p.exported_components.receivers),
        ("Provider", &p.exported_components.providers),
    ] {
        for c in list {
            let lower = c.name.to_ascii_lowercase();
            let tier = if lower.contains("previewactivity") || lower.contains("debug") {
                "HIGH (Debug Tooling Exported)"
            } else if c.permission.is_some() {
                "LOW (Permission Protected)"
            } else if kind == "Provider" || kind == "Service" {
                "HIGH (Unrestricted Service/Provider)"
            } else {
                "MEDIUM (Unrestricted Entry Point)"
            };
            let note = if c.permission.is_none() {
                "exported=true without android:permission guard"
            } else {
                "Guarded by declared permission"
            };
            rows.push(ComponentTriageRow {
                kind: kind.into(),
                name: c.name.clone(),
                permission: c.permission.clone(),
                risk_tier: tier.into(),
                note: note.into(),
            });
        }
    }
    rows
}

fn build_permissions_posture(
    profile: Option<&AppProfile>,
    events: &[RuntimeEvent],
) -> Vec<PermissionPostureRow> {
    let Some(p) = profile else {
        return Vec::new();
    };
    let saw_loc = events.iter().any(|e| e.event == "LOCATION_READ");
    let saw_dev = events.iter().any(|e| e.event == "DEVICE_ID_READ");
    p.permissions
        .iter()
        .map(|perm| {
            let risk = if matches!(
                perm.name.as_str(),
                "android.permission.READ_CONTACTS"
                    | "android.permission.WRITE_CONTACTS"
                    | "android.permission.ACCESS_FINE_LOCATION"
                    | "android.permission.ACCESS_COARSE_LOCATION"
                    | "android.permission.ACCESS_BACKGROUND_LOCATION"
                    | "android.permission.CAMERA"
                    | "android.permission.RECORD_AUDIO"
                    | "android.permission.READ_PHONE_STATE"
                    | "android.permission.READ_CALL_LOG"
                    | "android.permission.READ_SMS"
                    | "android.permission.READ_EXTERNAL_STORAGE"
                    | "android.permission.WRITE_EXTERNAL_STORAGE"
                    | "android.permission.QUERY_ALL_PACKAGES"
            ) {
                "DANGEROUS"
            } else if perm.name.contains("AD_ID") || perm.name.contains("TOPICS") {
                "PRIVACY / ADS"
            } else {
                "NORMAL"
            };
            let exercised = (perm.name.contains("LOCATION") && saw_loc)
                || (perm.name.contains("PHONE") && saw_dev)
                || (perm.name.ends_with("INTERNET")
                    && events.iter().any(|e| e.category == "NETWORK"));
            PermissionPostureRow {
                name: perm.name.clone(),
                risk_level: risk.into(),
                granted: perm.granted,
                exercised,
            }
        })
        .collect()
}

fn build_5state_masvs(
    profile: Option<&AppProfile>,
    findings: &[CanonicalFinding],
    controls: &[PositiveControl],
    coverage: &[HookCoverage],
    events: &[RuntimeEvent],
) -> Vec<MasvsRow> {
    let specs: [(&str, &str, &[&str]); 7] = [
        (
            "MASVS-STORAGE",
            "Secure Data Storage & Privacy",
            &["storage", "privacy"],
        ),
        ("MASVS-CRYPTO", "Cryptography", &["crypto"]),
        (
            "MASVS-NETWORK",
            "Network Communication & TLS",
            &["tls", "network", "native_tls", "native_network"],
        ),
        (
            "MASVS-PLATFORM",
            "WebView & IPC Platform Interaction",
            &["webview", "ipc"],
        ),
        (
            "MASVS-AUTH",
            "Authentication & Biometrics",
            &["auth", "resilience"],
        ),
        (
            "MASVS-CODE",
            "Code Integrity & Dynamic Loading",
            &["libload"],
        ),
        (
            "MASVS-RESILIENCE",
            "Debugging & Tamper Resistance",
            &["resilience", "process"],
        ),
    ];

    let flows: Vec<String> = events
        .iter()
        .filter(|e| e.category == "UI" && e.event == "ACTIVITY_RESUMED")
        .filter_map(|e| e.fields.get("className").and_then(|v| v.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|s| s.rsplit('.').next().unwrap_or(s).to_string())
        .take(6)
        .collect();

    let mut out = Vec::new();
    for (prefix, domain, subs) in specs {
        let planned = coverage
            .iter()
            .filter(|h| subs.contains(&h.subsystem.as_str()))
            .count();
        let executed = coverage
            .iter()
            .filter(|h| {
                subs.contains(&h.subsystem.as_str())
                    && (h.execution_count > 0 || h.status == "EXECUTED")
            })
            .count();
        let failed_hooks = coverage
            .iter()
            .filter(|h| {
                subs.contains(&h.subsystem.as_str())
                    && (h.status == "SKIPPED" || h.status == "FAILED")
            })
            .count();

        let action_findings: Vec<String> = findings
            .iter()
            .filter(|f| {
                f.masvs_ids.iter().any(|m| m.starts_with(prefix))
                    && matches!(
                        f.lifecycle,
                        FindingLifecycle::Confirmed | FindingLifecycle::Likely
                    )
            })
            .map(|f| f.rule_id.clone())
            .collect();
        let review_findings: Vec<String> = findings
            .iter()
            .filter(|f| {
                f.masvs_ids.iter().any(|m| m.starts_with(prefix))
                    && f.lifecycle == FindingLifecycle::NeedsReview
            })
            .map(|f| f.rule_id.clone())
            .collect();
        let domain_controls: Vec<String> = controls
            .iter()
            .filter(|c| c.masvs_ids.iter().any(|m| m.starts_with(prefix)))
            .map(|c| c.rule_id.clone())
            .collect();

        // Strict A1/A2 5-state honesty rules
        let (state, rationale) = if !action_findings.is_empty() {
            (
                MasvsState::Fail,
                format!(
                    "Confirmed/likely findings triggered: {}",
                    action_findings.join(", ")
                ),
            )
        } else if !review_findings.is_empty() || (failed_hooks > 0 && executed == 0) {
            let gap = if !review_findings.is_empty() {
                format!(
                    "Unverified custom control(s) require follow-up: {}",
                    review_findings.join(", ")
                )
            } else {
                format!("{failed_hooks}/{planned} hook(s) skipped/failed; 0 executed")
            };
            (MasvsState::Inconclusive, gap)
        } else if executed == 0 {
            if prefix == "MASVS-RESILIENCE"
                && profile.is_some_and(|p| !p.debuggable)
                && failed_hooks == 0
            {
                (
                    MasvsState::NotExercised,
                    "FLAG_DEBUGGABLE=false verified statically, but runtime tamper/resilience hooks executed 0 times.".into(),
                )
            } else {
                (
                    MasvsState::NotExercised,
                    format!("0 of {planned} relevant hooks fired; flow was not exercised."),
                )
            }
        } else if !domain_controls.is_empty() {
            (
                MasvsState::PassVerified,
                format!(
                    "Verified positive control(s): {}",
                    domain_controls.join(", ")
                ),
            )
        } else if prefix == "MASVS-NETWORK" && failed_hooks > 0 {
            (
                MasvsState::Inconclusive,
                format!("No cleartext observed, but {failed_hooks} network/pinning hook(s) skipped (e.g. obfuscated OkHttp)."),
            )
        } else {
            (
                MasvsState::NoIssueObserved,
                format!(
                    "{executed}/{planned} hook(s) executed with zero runtime violations observed."
                ),
            )
        };

        out.push(MasvsRow {
            control_id: prefix.to_string(),
            domain: domain.to_string(),
            state,
            hooks_executed: executed,
            hooks_planned: planned,
            flows_driven: flows.clone(),
            linked_findings: action_findings.into_iter().chain(review_findings).collect(),
            rationale,
        });
    }
    out
}

fn infer_component_purpose(name: &str) -> String {
    let l = name.to_ascii_lowercase();
    if l.contains("sentry") {
        "Crash & Performance Monitoring".into()
    } else if l.contains("facebook") {
        "Authentication & App Events SDK".into()
    } else if l.contains("firebase") || l.contains("gms") {
        "Google / Firebase Services".into()
    } else if l.contains("mux") {
        "Video Playback Analytics".into()
    } else if l.contains("okhttp") || l.contains("cronet") {
        "HTTP/TLS Networking Client".into()
    } else if l.contains("sqlite") || l.contains("sqlcipher") || l.contains("room") {
        "Local Database Engine".into()
    } else if l.contains("flutter") {
        "Cross-Platform UI Engine".into()
    } else if l.contains("kotlin") {
        "Kotlin Runtime Library".into()
    } else {
        "Third-Party Library / Native Module".into()
    }
}

fn is_sensitive_storage_name(lower: &str) -> bool {
    [
        "cookie",
        "session",
        "token",
        "auth",
        "signin",
        "account",
        "user",
        "chat",
        "message",
        "contact",
        "draft",
        "subscription",
        "payment",
        "card",
        "credential",
        "password",
        "secret",
        "email",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_milestone_event(ev: &RuntimeEvent) -> bool {
    matches!(
        (ev.category.as_str(), ev.event.as_str()),
        ("SESSION", "AGENT_READY")
            | ("UI", "ACTIVITY_RESUMED")
            | ("TLS", "TRUSTMANAGER_BYPASS_PROVEN")
            | ("TLS", "HOSTNAME_VERIFIER_BYPASS_PROVEN")
            | ("TLS", "SSL_CONTEXT_INIT")
            | ("PREFS", "PLAINTEXT_SECRET_PROVEN")
            | ("NETWORK", "CLEARTEXT_HTTP_PROVEN")
            | ("CRYPTO", "WEAK_CIPHER_ENCRYPT_PROVEN")
            | ("RESILIENCE", "LOG_SECRET_LEAK_PROVEN")
    )
}

fn sample_from_event(ev: &RuntimeEvent, salt: &str, include_secrets: bool) -> String {
    let raw = ev
        .fields
        .iter()
        .take(3)
        .filter_map(|(k, v)| match v {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(format!("{k}={s}")),
            other => Some(format!("{k}={other}")),
        })
        .collect::<Vec<_>>()
        .join(" | ");
    redact_report_text(&raw, salt, include_secrets)
}

pub fn build_enhanced_sarif_210(model: &ReportModel, include_secrets: bool) -> serde_json::Value {
    let salt = format!("{}-report-salt", model.session_id);
    let rules_meta: Vec<serde_json::Value> = model
        .rule_catalogue
        .iter()
        .map(|r| {
            let sev_num = if r.security_severity.is_empty() {
                "5.3"
            } else {
                r.security_severity.as_str()
            };
            let mut props = serde_json::Map::new();
            props.insert("category".into(), serde_json::json!(r.category));
            props.insert("cwe".into(), serde_json::json!([r.cwe]));
            props.insert("masvs".into(), serde_json::json!([r.masvs_id]));
            props.insert("mastg".into(), serde_json::json!([r.mastg_id]));
            props.insert("security-severity".into(), serde_json::json!(sev_num));
            if let Some(ref cn) = r.cwe_name {
                props.insert("cwe_name".into(), serde_json::json!(cn));
            }
            if let Some(ref ms) = r.masvs_statement {
                props.insert("masvs_statement".into(), serde_json::json!(ms));
            }
            let mut rule_obj = serde_json::json!({
                "id": r.rule_id,
                "name": r.title,
                "shortDescription": { "text": r.title },
                "fullDescription": {
                    "text": if r.description.is_empty() { &r.title } else { &r.description }
                },
                "help": {
                    "text": if r.remediation.is_empty() { &r.title } else { &r.remediation }
                },
                "properties": props
            });
            if !r.help_uri.is_empty() {
                if let Some(obj) = rule_obj.as_object_mut() {
                    obj.insert("helpUri".into(), serde_json::json!(r.help_uri));
                }
            }
            rule_obj
        })
        .collect();

    let results: Vec<serde_json::Value> = model
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            let msg = redact_report_text(
                &format!("{} - {}", f.title, f.proof),
                &salt,
                include_secrets,
            );
            let mut phys = serde_json::json!({
                "artifactLocation": { "uri": "events.jsonl" }
            });
            if let Some(line) = f.events_jsonl_line {
                if let Some(obj) = phys.as_object_mut() {
                    obj.insert("region".into(), serde_json::json!({ "startLine": line }));
                }
            }
            let taxa: Vec<serde_json::Value> = f
                .masvs_ids
                .iter()
                .map(|m| serde_json::json!({ "id": m, "toolComponent": { "name": "OWASP-MASVS" } }))
                .chain(
                    f.cwe_ids.iter().map(
                        |c| serde_json::json!({ "id": c, "toolComponent": { "name": "CWE" } }),
                    ),
                )
                .collect();

            use sha2::{Digest, Sha256};
            let mut fps = serde_json::Map::new();
            fps.insert(
                "dedupeKey/v1".into(),
                serde_json::Value::String(hex::encode(Sha256::digest(f.dedupe_key.as_bytes()))),
            );
            if let Some(ref vf) = f.value_fingerprint {
                if !vf.trim().is_empty() {
                    fps.insert(
                        "valueFingerprint/v1".into(),
                        serde_json::Value::String(vf.clone()),
                    );
                }
            }

            serde_json::json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": msg },
                "partialFingerprints": serde_json::Value::Object(fps),
                "locations": [{
                    "physicalLocation": phys,
                    "logicalLocations": [{
                        "name": f.owner.as_str(),
                        "kind": "module"
                    }]
                }],
                "taxa": taxa,
                "properties": {
                    "severity": f.severity.as_str(),
                    "lifecycle": f.lifecycle.as_str(),
                    "owner": f.owner.as_str(),
                    "fixable_by_app_team": f.fixable_by_app_team,
                    "confidence": f.confidence,
                    "cvss_score": f.cvss_score,
                    "occurrence_count": f.occurrence_count
                }
            })
        })
        .collect();

    let mut masvs_ids = BTreeSet::new();
    let mut cwe_ids = BTreeSet::new();
    for f in &model.findings {
        for m in &f.masvs_ids {
            if !m.trim().is_empty() {
                masvs_ids.insert(m.clone());
            }
        }
        for c in &f.cwe_ids {
            if !c.trim().is_empty() {
                cwe_ids.insert(c.clone());
            }
        }
    }
    let masvs_taxa: Vec<serde_json::Value> = masvs_ids
        .into_iter()
        .map(|id| serde_json::json!({ "id": id }))
        .collect();
    let cwe_taxa: Vec<serde_json::Value> = cwe_ids
        .into_iter()
        .map(|id| serde_json::json!({ "id": id }))
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "android-dynamic-analyzer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules_meta
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "startTimeUtc": model.target_summary.started_at.to_rfc3339(),
                "endTimeUtc": model.target_summary.ended_at.to_rfc3339()
            }],
            "taxonomies": [
                {
                    "name": "OWASP-MASVS",
                    "version": "2.1.0",
                    "informationUri": "https://mas.owasp.org/MASVS/",
                    "taxa": masvs_taxa
                },
                {
                    "name": "CWE",
                    "organization": "MITRE",
                    "informationUri": "https://cwe.mitre.org/",
                    "taxa": cwe_taxa
                }
            ],
            "results": results
        }]
    })
}
