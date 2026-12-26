use crate::attribution::{default_sdk_db, extract_url_host, SdkDatabase};
use crate::rules_feed::{active_rule_registry, ActiveRuleRegistry};
use crate::types::{
    AppProfile, DestinationSummary, DetectedDependency, EventOrigin, ExportedComponents, Finding,
    PermissionEntry, PositiveControl, RuntimeEvent, Severity,
};
use crate::version::calculate_cvss_v31;
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const CDN_SUFFIXES: &[&str] = &[
    ".cloudfront.net",
    ".akamaized.net",
    ".fastly.net",
    ".cloudflare.com",
    ".cloudflareinsights.com",
    ".edgesuite.net",
    ".edgekey.net",
    ".azureedge.net",
    ".googleapis.com",
    ".gstatic.com",
];

type IvHistoryMap = HashMap<(String, String), Vec<(DateTime<Utc>, String, String)>>;

/// Stateful zero-false-positive runtime proof verifier.
/// Emits findings ONLY for runtime-proven security flaws (never heuristics/unverified guesses).
pub struct Verifier {
    ignore_debuggable: bool,
    target_package: String,
    registry: Arc<ActiveRuleRegistry>,
    sdk_db: Arc<SdkDatabase>,
    findings: BTreeMap<String, Finding>,
    controls: BTreeMap<String, PositiveControl>,
    dependencies: BTreeMap<(String, String), DetectedDependency>,
    destinations: BTreeMap<String, DestinationSummary>,
    app_profile: Option<AppProfile>,
    encrypt_iv_history: IvHistoryMap,
    url_ver_regexes: Vec<(String, String, Regex)>,
}

impl Verifier {
    pub fn new(target_package: String, ignore_debuggable: bool) -> Self {
        Self::with_registry(
            target_package,
            ignore_debuggable,
            active_rule_registry(),
            default_sdk_db(),
        )
    }

    pub fn with_registry(
        target_package: String,
        ignore_debuggable: bool,
        registry: Arc<ActiveRuleRegistry>,
        sdk_db: Arc<SdkDatabase>,
    ) -> Self {
        let mut url_ver_regexes = Vec::new();
        for sdk in &sdk_db.sdks {
            for pat in &sdk.url_version_regexes {
                if let Ok(re) = Regex::new(pat) {
                    url_ver_regexes.push((sdk.ecosystem.clone(), sdk.package_coord.clone(), re));
                }
            }
        }
        Self {
            ignore_debuggable,
            target_package,
            registry,
            sdk_db,
            findings: BTreeMap::new(),
            controls: BTreeMap::new(),
            dependencies: BTreeMap::new(),
            destinations: BTreeMap::new(),
            app_profile: None,
            encrypt_iv_history: HashMap::new(),
            url_ver_regexes,
        }
    }

    pub fn process_event(&mut self, ev: &RuntimeEvent) {
        self.inspect_dependency_signals(ev);
        self.inspect_network_destination(ev);

        let reg = Arc::clone(&self.registry);

        for (pc, detail) in reg.matching_controls(ev) {
            let masvs_refs: Vec<&str> = pc.masvs_ids.iter().map(String::as_str).collect();
            self.record_control(
                &pc.id,
                &pc.title,
                &pc.control_category,
                &masvs_refs,
                &detail,
            );
        }

        for m in reg.matching_runtime_rules(ev, &self.target_package, self.ignore_debuggable) {
            let r = m.rule;
            let cwe_refs: Vec<&str> = r.cwe_ids.iter().map(String::as_str).collect();
            let masvs_refs: Vec<&str> = r.masvs_ids.iter().map(String::as_str).collect();
            self.record_finding(
                ev,
                &r.id,
                &r.title,
                &r.category,
                &r.cvss_vector,
                &cwe_refs,
                &masvs_refs,
                &m.dedupe_key,
                &m.proof,
                &r.impact,
                &r.remediation,
                &m.evidence_summary,
            );
        }

        match (ev.category.as_str(), ev.event.as_str()) {
            ("CRYPTO", "CIPHER_ENCRYPT_IV") => {
                if ev.origin != EventOrigin::App {
                    return;
                }
                let t = field_str(ev, "transformation").unwrap_or("AES");
                let key_fp = field_str(ev, "keyFingerprint").unwrap_or("nokey");
                let iv_fp = field_str(ev, "ivFingerprint").unwrap_or("");
                let all_zero = ev
                    .fields
                    .get("ivAllZero")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                if all_zero {
                    self.record_finding(
                        ev,
                        "ADA-CRYPTO-002",
                        "All-Zero Cryptographic IV Used During Encryption",
                        "CRYPTO",
                        "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        &["CWE-329"],
                        &["MASVS-CRYPTO-1"],
                        &format!("iv-zero:{key_fp}:{t}"),
                        "Cipher.init(ENCRYPT_MODE) passed an all-zero initialization vector.",
                        "Breaks semantic security and compromises GCM/CBC confidentiality under the same key.",
                        "Generate a fresh random IV per encryption via SecureRandom.",
                        &format!("transformation={t} key={key_fp}"),
                    );
                } else if !iv_fp.is_empty() && key_fp != "nokey" {
                    let map_key = (key_fp.to_string(), iv_fp.to_string());
                    let count = {
                        let bucket = self.encrypt_iv_history.entry(map_key).or_default();
                        bucket.push((ev.timestamp, ev.seq.to_string(), t.to_string()));
                        let cutoff = ev.timestamp - Duration::seconds(120);
                        bucket.retain(|(ts, _, _)| *ts >= cutoff);
                        bucket.len()
                    };
                    if count >= 2 {
                        self.record_finding(
                            ev,
                            "ADA-CRYPTO-002",
                            "IV Reused Under Same Key in ENCRYPT_MODE",
                            "CRYPTO",
                            "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                            &["CWE-329"],
                            &["MASVS-CRYPTO-1"],
                            &format!("iv-reuse:{key_fp}:{iv_fp}"),
                            &format!("Observed {count} ENCRYPT_MODE operations reusing the same key+IV pair."),
                            "Compromises CBC/GCM semantic security and enables authentication tag forgery in GCM.",
                            "Generate a unique random IV per Cipher.init(ENCRYPT_MODE) call.",
                            &format!("transformation={t} key={key_fp} iv={iv_fp}"),
                        );
                    }
                }
            }
            ("AUTH", "BIOMETRIC_PROMPT") => {
                let crypto_bound = ev
                    .fields
                    .get("cryptoBound")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let is_keystore = ev
                    .fields
                    .get("keystoreProvider")
                    .or_else(|| ev.fields.get("provider"))
                    .and_then(|v| v.as_str())
                    .map(|p| p.eq_ignore_ascii_case("AndroidKeyStore"))
                    .unwrap_or(false);
                let hw_backed = ev
                    .fields
                    .get("isInsideSecureHardware")
                    .or_else(|| ev.fields.get("hardwareBacked"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if crypto_bound && is_keystore && hw_backed {
                    self.record_control(
                        "CTL-AUTH-BIOMETRIC",
                        "CryptoObject-Bound Biometric Authentication",
                        "AUTH",
                        &["MASVS-AUTH-2"],
                        "BiometricPrompt bound authentication to a hardware-backed AndroidKeyStore CryptoObject.",
                    );
                }
            }
            ("DISCOVERY", "ENVIRONMENT_PROBE") => {
                self.capture_environment_profile(ev);
            }
            _ => {}
        }
    }

    pub fn inject_finding(&mut self, f: Finding) {
        self.findings.entry(f.dedupe_key.clone()).or_insert(f);
    }

    pub fn inject_positive_control(&mut self, c: PositiveControl) {
        self.controls.entry(c.rule_id.clone()).or_insert(c);
    }

    fn inspect_dependency_signals(&mut self, ev: &RuntimeEvent) {
        if ev.category == "DISCOVERY" && ev.event == "DEPENDENCY" {
            let Some(name) = field_str(ev, "name") else {
                return;
            };
            let eco = field_str(ev, "ecosystem").unwrap_or("Maven");
            let ver = field_str(ev, "version").map(str::to_string);
            let src = field_str(ev, "source").unwrap_or("runtime-probe");
            let exercised = ev
                .fields
                .get("exercised")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            self.upsert_dep(eco, name, ver, src, exercised);
        }

        if let Some(sdk_id) = ev.sdk_id.as_deref() {
            let sdk_db = Arc::clone(&self.sdk_db);
            if let Some(sdk) = sdk_db.sdks.iter().find(|s| s.sdk_id == sdk_id) {
                self.upsert_dep(
                    &sdk.ecosystem,
                    &sdk.package_coord,
                    None,
                    "runtime-sdk-signature",
                    true,
                );
            }
        }

        if let Some(url) = field_str(ev, "url").map(str::to_string) {
            let mut matched: Vec<(String, String, String)> = Vec::new();
            for (eco, coord, re) in &self.url_ver_regexes {
                if let Some(cap) = re.captures(&url) {
                    if let Some(m) = cap.get(1) {
                        matched.push((eco.clone(), coord.clone(), m.as_str().to_string()));
                    }
                }
            }
            for (eco, coord, ver) in matched {
                self.upsert_dep(&eco, &coord, Some(ver), "url-probe", true);
            }
        }
    }

    fn upsert_dep(
        &mut self,
        eco: &str,
        name: &str,
        version: Option<String>,
        source: &str,
        exercised: bool,
    ) {
        let key = (eco.to_string(), name.to_string());
        match self.dependencies.get_mut(&key) {
            Some(existing) => {
                if existing.version.is_none() && version.is_some() {
                    existing.version = version;
                    existing.purl =
                        DetectedDependency::build_purl(eco, name, existing.version.as_deref());
                }
                existing.exercised |= exercised;
            }
            None => {
                let purl = DetectedDependency::build_purl(eco, name, version.as_deref());
                self.dependencies.insert(
                    key,
                    DetectedDependency {
                        ecosystem: eco.to_string(),
                        name: name.to_string(),
                        version,
                        detection_source: source.to_string(),
                        purl,
                        exercised,
                    },
                );
            }
        }
    }

    fn inspect_network_destination(&mut self, ev: &RuntimeEvent) {
        if !matches!(ev.category.as_str(), "NETWORK" | "TLS") {
            return;
        }
        let raw = field_str(ev, "url")
            .or_else(|| field_str(ev, "host"))
            .or_else(|| field_str(ev, "ip"));
        let Some(raw) = raw else {
            return;
        };
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("jar:") || lower.starts_with("file:") || lower == "ipv6" {
            return;
        }
        let host = extract_url_host(&lower).unwrap_or(lower.as_str());
        if host.is_empty() || (!host.contains('.') && !host.contains(':')) {
            return;
        }
        let (classification, sdk_id) = classify_host(host, &self.target_package);
        let entry = self
            .destinations
            .entry(host.to_string())
            .or_insert_with(|| DestinationSummary {
                host: host.to_string(),
                classification,
                sdk_id,
                cleartext_count: 0,
                tls_count: 0,
                total_requests: 0,
            });
        entry.total_requests += 1;
        let port = ev.fields.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
        if lower.starts_with("http://") || port == 80 {
            entry.cleartext_count += 1;
        } else {
            entry.tls_count += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_finding(
        &mut self,
        ev: &RuntimeEvent,
        rule_id: &str,
        title: &str,
        category: &str,
        cvss_vector: &str,
        cwe_ids: &[&str],
        masvs_ids: &[&str],
        dedupe_key: &str,
        proof: &str,
        impact: &str,
        remediation: &str,
        evidence_summary: &str,
    ) {
        let (cvss_score, severity) = calculate_cvss_v31(cvss_vector)
            .map(|(s, sev)| (Some(s), sev))
            .unwrap_or((None, Severity::Medium));

        let key = format!("{rule_id}:{dedupe_key}");
        let ev_id = format!("seq-{}", ev.seq);
        if let Some(f) = self.findings.get_mut(&key) {
            f.occurrence_count += 1;
            f.last_seen = ev.timestamp;
            if f.evidence_event_ids.len() < 10 {
                f.evidence_event_ids.push(ev_id);
            }
            return;
        }

        let stack_frames = ev
            .stack
            .as_deref()
            .map(|s| {
                s.split('|')
                    .map(str::trim)
                    .filter(|f| !f.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        self.findings.insert(
            key.clone(),
            Finding {
                finding_id: format!("F-{rule_id}-{}", self.findings.len() + 1),
                rule_id: rule_id.to_string(),
                title: title.to_string(),
                category: category.to_string(),
                severity,
                status: "CONFIRMED".to_string(),
                origin: ev.origin,
                origin_detail: ev.origin_detail.clone(),
                description: proof.to_string(),
                proof: proof.to_string(),
                impact: impact.to_string(),
                remediation: remediation.to_string(),
                cwe_ids: cwe_ids.iter().map(|s| (*s).to_string()).collect(),
                masvs_ids: masvs_ids.iter().map(|s| (*s).to_string()).collect(),
                cvss_vector: Some(cvss_vector.to_string()),
                cvss_score,
                evidence_event_ids: vec![ev_id],
                evidence_summary: evidence_summary.to_string(),
                stack_frames,
                dedupe_key: key,
                occurrence_count: 1,
                first_seen: ev.timestamp,
                last_seen: ev.timestamp,
            },
        );
    }

    fn record_control(
        &mut self,
        rule_id: &str,
        title: &str,
        category: &str,
        masvs_ids: &[&str],
        summary: &str,
    ) {
        if let Some(c) = self.controls.get_mut(rule_id) {
            c.occurrence_count += 1;
            return;
        }
        self.controls.insert(
            rule_id.to_string(),
            PositiveControl {
                rule_id: rule_id.to_string(),
                title: title.to_string(),
                category: category.to_string(),
                masvs_ids: masvs_ids.iter().map(|s| (*s).to_string()).collect(),
                summary: summary.to_string(),
                occurrence_count: 1,
            },
        );
    }

    pub fn findings(&self) -> Vec<Finding> {
        let mut out: Vec<Finding> = self.findings.values().cloned().collect();
        out.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        out
    }

    pub fn positive_controls(&self) -> Vec<PositiveControl> {
        self.controls.values().cloned().collect()
    }

    pub fn dependencies(&self) -> Vec<DetectedDependency> {
        self.dependencies.values().cloned().collect()
    }

    pub fn destinations(&self) -> Vec<DestinationSummary> {
        let mut out: Vec<DestinationSummary> = self.destinations.values().cloned().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.total_requests));
        out
    }

    pub fn findings_map(&self) -> &BTreeMap<String, Finding> {
        &self.findings
    }

    pub fn controls_map(&self) -> &BTreeMap<String, PositiveControl> {
        &self.controls
    }

    pub fn dependencies_map(&self) -> &BTreeMap<(String, String), DetectedDependency> {
        &self.dependencies
    }

    pub fn destinations_map(&self) -> &BTreeMap<String, DestinationSummary> {
        &self.destinations
    }

    pub fn app_profile(&self) -> Option<&AppProfile> {
        self.app_profile.as_ref()
    }

    fn capture_environment_profile(&mut self, ev: &RuntimeEvent) {
        let get_str = |k: &str| {
            ev.fields
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let get_bool = |k: &str| ev.fields.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
        let permissions = ev
            .fields
            .get("permissions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| serde_json::from_value::<PermissionEntry>(item.clone()).ok())
                    .collect()
            })
            .unwrap_or_default();
        let exported_components = ev
            .fields
            .get("exportedComponents")
            .and_then(|v| serde_json::from_value::<ExportedComponents>(v.clone()).ok())
            .unwrap_or_default();
        self.app_profile = Some(AppProfile {
            package: get_str("package").unwrap_or_else(|| self.target_package.clone()),
            version_name: get_str("versionName"),
            version_code: ev.fields.get("versionCode").and_then(|v| v.as_i64()),
            min_sdk_version: ev
                .fields
                .get("minSdkVersion")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32),
            target_sdk_version: ev
                .fields
                .get("targetSdkVersion")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32),
            uid: ev
                .fields
                .get("uid")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32),
            data_dir: get_str("dataDir"),
            source_dir: get_str("sourceDir"),
            debuggable: get_bool("debuggable"),
            allow_backup: get_bool("allowBackup"),
            cleartext_permitted: ev
                .fields
                .get("cleartextPermitted")
                .and_then(|v| v.as_bool()),
            signing_cert_sha256: get_str("signingCertSha256"),
            signing_subject: get_str("signingSubject"),
            permissions,
            exported_components,
        });
    }
}

fn field_str<'a>(ev: &'a RuntimeEvent, key: &str) -> Option<&'a str> {
    ev.fields.get(key).and_then(|v| v.as_str())
}

pub fn classify_host(host_lower: &str, target_package: &str) -> (String, Option<String>) {
    if let Some(sdk) = default_sdk_db().match_url(&format!("https://{host_lower}/")) {
        return (
            format!("SDK ({})", sdk.display_name),
            Some(sdk.sdk_id.clone()),
        );
    }
    let pkg_tokens: Vec<&str> = target_package
        .split('.')
        .filter(|t| t.len() >= 4 && !matches!(*t, "com" | "org" | "net" | "app" | "android"))
        .collect();
    if pkg_tokens.iter().any(|t| {
        host_lower == *t
            || host_lower.starts_with(&format!("{t}."))
            || host_lower.contains(&format!(".{t}."))
    }) {
        return ("FIRST_PARTY".to_string(), None);
    }
    if CDN_SUFFIXES.iter().any(|s| host_lower.ends_with(s)) {
        return ("CDN".to_string(), None);
    }
    ("UNKNOWN".to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event(
        cat: &str,
        ev_name: &str,
        origin: EventOrigin,
        fields: BTreeMap<String, serde_json::Value>,
    ) -> RuntimeEvent {
        RuntimeEvent {
            schema_version: "1.0".into(),
            session_id: "s1".into(),
            seq: 1,
            timestamp: Utc::now(),
            pid: Some(1),
            tid: Some(1),
            process_name: Some("com.demo.app".into()),
            category: cat.into(),
            event: ev_name.into(),
            fields,
            stack: None,
            stack_truncated: false,
            origin,
            origin_detail: None,
            sdk_id: None,
            value_fingerprint: None,
        }
    }

    #[test]
    fn enforces_zero_fp_on_sdk_ipc_and_only_flags_app_proven_issues() {
        let mut v = Verifier::new("com.demo.app".into(), false);
        // Third-party SDK mutable PendingIntent MUST NOT generate a finding
        v.process_event(&mk_event(
            "IPC",
            "IMPLICIT_MUTABLE_PENDING_INTENT_PROVEN",
            EventOrigin::ThirdPartySdk,
            BTreeMap::from([
                ("method".into(), serde_json::json!("getBroadcast")),
                ("flags".into(), serde_json::json!(33554432)),
            ]),
        ));
        assert!(v.findings().is_empty());

        // App-origin proven TrustManager bypass MUST generate a CONFIRMED CRITICAL finding
        v.process_event(&mk_event(
            "TLS",
            "TRUSTMANAGER_BYPASS_PROVEN",
            EventOrigin::App,
            BTreeMap::from([(
                "className".into(),
                serde_json::json!("com.demo.app.InsecureTM"),
            )]),
        ));
        let fs = v.findings();
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].rule_id, "ADA-NET-002");
        assert_eq!(fs[0].status, "CONFIRMED");
    }

    #[test]
    fn handles_new_observe_js_events_and_null_exercised_deps() {
        let mut v = Verifier::new("com.demo.app".into(), false);
        v.process_event(&mk_event(
            "CRYPTO",
            "IV_REUSE_PROVEN",
            EventOrigin::App,
            BTreeMap::from([
                (
                    "transformation".into(),
                    serde_json::json!("AES/GCM/NoPadding"),
                ),
                ("keyFingerprint".into(), serde_json::json!("k1")),
                ("ivFingerprint".into(), serde_json::json!("iv1")),
            ]),
        ));
        v.process_event(&mk_event(
            "CRYPTO",
            "CONSTANT_BYTE_KEY_PROVEN",
            EventOrigin::App,
            BTreeMap::from([
                ("algorithm".into(), serde_json::json!("AES")),
                ("keyFingerprint".into(), serde_json::json!("k2")),
            ]),
        ));
        v.process_event(&mk_event(
            "PROCESS",
            "WRITABLE_BINARY_EXEC_PROVEN",
            EventOrigin::App,
            BTreeMap::from([("command".into(), serde_json::json!("/data/local/tmp/evil"))]),
        ));
        v.process_event(&mk_event(
            "AUTH",
            "BIOMETRIC_PROMPT",
            EventOrigin::App,
            BTreeMap::from([
                ("cryptoBound".into(), serde_json::json!(true)),
                (
                    "keystoreProvider".into(),
                    serde_json::json!("AndroidKeyStore"),
                ),
                ("isInsideSecureHardware".into(), serde_json::json!(true)),
            ]),
        ));
        v.process_event(&mk_event(
            "DISCOVERY",
            "DEPENDENCY",
            EventOrigin::Unknown,
            BTreeMap::from([
                ("ecosystem".into(), serde_json::json!("Maven")),
                ("name".into(), serde_json::json!("com.example:lib")),
                ("version".into(), serde_json::json!("1.2.3")),
                ("source".into(), serde_json::json!("META-INF/lib.version")),
                ("exercised".into(), serde_json::Value::Null),
            ]),
        ));

        let findings = v.findings();
        let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rule_ids.contains(&"ADA-CRYPTO-002"));
        assert!(rule_ids.contains(&"ADA-CRYPTO-003"));
        assert!(rule_ids.contains(&"ADA-RES-001"));
        assert_eq!(v.positive_controls().len(), 1);
        assert_eq!(v.positive_controls()[0].rule_id, "CTL-AUTH-BIOMETRIC");
        assert_eq!(v.dependencies().len(), 1);
        assert!(!v.dependencies()[0].exercised);
    }
}
