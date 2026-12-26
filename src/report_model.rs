use crate::storage::{sha256_file, EvidenceManifest};
use crate::types::{
    AdvisoryMatch, AnalyzerError, ApiMonitorEntry, AppProfile, DestinationSummary,
    DetectedDependency, Finding, HookCoverage, PositiveControl, Result, RuntimeEvent, SandboxDump,
    SessionSummary, Severity, TelemetrySummaryRow,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

pub const REPORT_SCHEMA_VERSION: &str = "2.0.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReportProfile {
    Executive,
    #[default]
    Developer,
    Auditor,
}

impl std::str::FromStr for ReportProfile {
    type Err = AnalyzerError;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "executive" | "exec" => Ok(Self::Executive),
            "developer" | "dev" => Ok(Self::Developer),
            "auditor" | "audit" => Ok(Self::Auditor),
            _ => Err(AnalyzerError::Config(format!(
                "invalid report profile '{s}' (use executive|developer|auditor)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportConfig {
    #[serde(default)]
    pub profile: ReportProfile,
    #[serde(default = "default_true")]
    pub redaction: bool,
    #[serde(default = "default_brand")]
    pub brand_name: String,
    #[serde(default = "default_accent")]
    pub accent_color: String,
    #[serde(default = "default_page_size")]
    pub evidence_page_size: usize,
    #[serde(default)]
    pub suppressions: Vec<SuppressionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionEntry {
    pub rule_id: String,
    pub justification: String,
    #[serde(default)]
    pub expires: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_brand() -> String {
    "Android Dynamic Analyzer".to_string()
}
fn default_accent() -> String {
    "#0f766e".to_string()
}
fn default_page_size() -> usize {
    100
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            profile: ReportProfile::Developer,
            redaction: true,
            brand_name: default_brand(),
            accent_color: default_accent(),
            evidence_page_size: default_page_size(),
            suppressions: Vec::new(),
        }
    }
}

impl ReportConfig {
    pub fn load_optional(path: Option<&Path>) -> Self {
        if let Some(p) = path {
            if let Ok(raw) = fs::read_to_string(p) {
                if let Ok(cfg) = serde_yaml_ng::from_str::<Self>(&raw) {
                    return cfg;
                }
            }
        }
        Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MasvsState {
    Fail,
    PassVerified,
    NoIssueObserved,
    NotExercised,
    Inconclusive,
}

impl MasvsState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Fail => "FAIL",
            Self::PassVerified => "PASS (verified)",
            Self::NoIssueObserved => "NO ISSUE OBSERVED (exercised)",
            Self::NotExercised => "NOT EXERCISED",
            Self::Inconclusive => "INCONCLUSIVE (instrumentation gap)",
        }
    }

    pub fn icon(&self) -> &'static str {
        match self {
            Self::Fail => "[!]",
            Self::PassVerified => "[OK]",
            Self::NoIssueObserved => "[--]",
            Self::NotExercised => "[?]",
            Self::Inconclusive => "[~]",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasvsRow {
    pub control_id: String,
    pub domain: String,
    pub state: MasvsState,
    pub hooks_executed: usize,
    pub hooks_planned: usize,
    pub flows_driven: Vec<String>,
    pub linked_findings: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriageOwner {
    FirstParty,
    ThirdPartySdk,
    Platform,
}

impl TriageOwner {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FirstParty => "FIRST_PARTY",
            Self::ThirdPartySdk => "THIRD_PARTY_SDK",
            Self::Platform => "PLATFORM",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingLifecycle {
    Confirmed,
    Likely,
    NeedsReview,
    Informational,
    Suppressed,
}

impl FindingLifecycle {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "CONFIRMED",
            Self::Likely => "LIKELY",
            Self::NeedsReview => "NEEDS-REVIEW",
            Self::Informational => "INFORMATIONAL",
            Self::Suppressed => "SUPPRESSED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxonomyRef {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalFinding {
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub lifecycle: FindingLifecycle,
    pub confidence: String,
    pub exploitability: String,
    pub owner: TriageOwner,
    pub known_behavior_of_sdk: bool,
    pub fixable_by_app_team: bool,
    pub suggested_action: String,
    pub value_type_detail: Option<String>,
    pub value_fingerprint: Option<String>,
    pub severity_rationale: String,
    pub description: String,
    pub proof: String,
    pub impact: String,
    pub remediation: String,
    pub verification_steps: String,
    pub false_positive_notes: String,
    pub cwe_ids: Vec<String>,
    pub masvs_ids: Vec<String>,
    pub mastg_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taxonomy_references: Vec<TaxonomyRef>,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f32>,
    pub evidence_links: Vec<String>,
    pub evidence_summary: String,
    pub events_jsonl_line: Option<usize>,
    pub stack_frames: Vec<String>,
    pub dedupe_key: String,
    pub occurrence_count: u64,
    pub first_seen_rel: String,
    pub last_seen_rel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookBreakdown {
    pub planned: usize,
    pub executed: usize,
    pub idle: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceCompleteness {
    pub total_received: u64,
    pub persisted: u64,
    pub throttled: u64,
    pub dropped: u64,
    pub malformed: u64,
    pub completeness_pct: f64,
    pub throttled_by_category: BTreeMap<String, u64>,
    pub security_categories_throttled: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactHashStatus {
    pub relative_path: String,
    pub size_bytes: u64,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub status: String, // "OK" | "MISMATCH" | "MISSING"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestVerification {
    pub present: bool,
    pub verified: bool,
    pub verified_count: usize,
    pub failed_count: usize,
    pub entries: Vec<ArtifactHashStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataQualityNotice {
    pub source: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomComponent {
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
    pub version_status: String, // "Vulnerable" | "Checked" | "Not assessable: version unknown"
    pub confidence: String,
    pub detection_source: String,
    pub purpose: String,
    pub purl: String,
    pub exercised: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentTriageRow {
    pub kind: String,
    pub name: String,
    pub permission: Option<String>,
    pub risk_tier: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionPostureRow {
    pub name: String,
    pub risk_level: String,
    pub granted: bool,
    pub exercised: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackerFlow {
    pub sdk_id: String,
    pub display_name: String,
    pub purpose: String,
    pub identifiers: Vec<String>,
    pub destinations: Vec<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageAssetRow {
    pub kind: String, // "SharedPreferences" | "SQLiteDatabase" | "File"
    pub path: String,
    pub size_bytes: u64,
    pub permissions: String,
    pub encrypted: bool,
    pub sensitivity: String,
    pub owner: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEndpointRow {
    pub host: String,
    pub classification: String,
    pub sdk_id: Option<String>,
    pub reason: String,
    pub tls_count: usize,
    pub cleartext_count: usize,
    pub total_requests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineItem {
    pub rel_time: String,
    pub wall_time: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCatalogRow {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub masvs_id: String,
    pub mastg_id: String,
    pub cwe: String,
    pub fired_count: usize,
    #[serde(default)]
    pub help_uri: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub security_severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masvs_statement: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeltaSummary {
    pub baseline_session_id: String,
    pub new_findings: Vec<String>,
    pub resolved_findings: Vec<String>,
    pub unchanged_findings: Vec<String>,
    pub new_hosts: Vec<String>,
    pub new_sdks: Vec<String>,
    pub new_exported_components: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportModel {
    pub schema_version: String,
    pub generated_at: String,
    pub profile: ReportProfile,
    pub config: ReportConfig,
    pub session_id: String,
    pub package_name: String,
    pub app_version: String,
    pub target_summary: SessionSummary,
    pub app_profile: Option<AppProfile>,
    pub overall_verdict: String,
    pub overall_risk: Severity,
    pub unknown_origin_count: u64,
    pub unknown_origin_pct: f64,
    pub hook_breakdown: HookBreakdown,
    pub completeness: EvidenceCompleteness,
    pub manifest_verification: ManifestVerification,
    pub data_quality: Vec<DataQualityNotice>,
    pub findings: Vec<CanonicalFinding>,
    pub masvs_matrix: Vec<MasvsRow>,
    pub exported_triage: Vec<ComponentTriageRow>,
    pub permissions_posture: Vec<PermissionPostureRow>,
    pub sbom: Vec<SbomComponent>,
    pub advisories: Vec<AdvisoryMatch>,
    pub network_endpoints: Vec<NetworkEndpointRow>,
    pub trackers: Vec<TrackerFlow>,
    pub storage_assets: Vec<StorageAssetRow>,
    pub controls: Vec<PositiveControl>,
    pub coverage: Vec<HookCoverage>,
    pub telemetry_summary: Vec<TelemetrySummaryRow>,
    pub timeline: Vec<TimelineItem>,
    pub rule_catalogue: Vec<RuleCatalogRow>,
    pub delta: Option<DeltaSummary>,
    pub not_tested_items: Vec<String>,
    pub logcat_summary: BTreeMap<String, u64>,
    pub origin_counts: BTreeMap<String, u64>,
}

pub struct IngestedSession {
    pub summary: SessionSummary,
    pub app_profile: Option<AppProfile>,
    pub raw_findings: Vec<Finding>,
    pub controls: Vec<PositiveControl>,
    pub coverage: Vec<HookCoverage>,
    pub deps: Vec<DetectedDependency>,
    pub advisories: Vec<AdvisoryMatch>,
    pub destinations: Vec<DestinationSummary>,
    pub sandbox_dump: SandboxDump,
    pub api_monitor: Vec<ApiMonitorEntry>,
    pub events: Vec<RuntimeEvent>,
    pub event_lines: BTreeMap<u64, usize>,
    pub throttled_by_category: BTreeMap<String, u64>,
    pub manifest_verification: ManifestVerification,
    pub data_quality: Vec<DataQualityNotice>,
}

pub fn ingest_session_dir(session_dir: &Path) -> Result<IngestedSession> {
    let mut data_quality = Vec::new();
    let summary_path = session_dir.join("summary.json");
    let summary: SessionSummary = serde_json::from_str(&fs::read_to_string(&summary_path)?)
        .map_err(|e| AnalyzerError::Config(format!("invalid summary.json: {e}")))?;

    let app_profile = load_checked(
        &session_dir.join("app_profile.json"),
        "app_profile.json",
        &mut data_quality,
    );
    let raw_findings: Vec<Finding> = load_checked(
        &session_dir.join("findings.json"),
        "findings.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let controls: Vec<PositiveControl> = load_checked(
        &session_dir.join("positive_controls.json"),
        "positive_controls.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let coverage: Vec<HookCoverage> = load_checked(
        &session_dir.join("coverage.json"),
        "coverage.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let deps: Vec<DetectedDependency> = load_checked(
        &session_dir.join("dependencies.json"),
        "dependencies.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let advisories: Vec<AdvisoryMatch> = load_checked(
        &session_dir.join("advisories.json"),
        "advisories.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let destinations: Vec<DestinationSummary> = load_checked(
        &session_dir.join("network_destinations.json"),
        "network_destinations.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let sandbox_dump: SandboxDump = load_checked(
        &session_dir.join("sandbox_dump.json"),
        "sandbox_dump.json",
        &mut data_quality,
    )
    .unwrap_or_default();
    let api_monitor: Vec<ApiMonitorEntry> = load_checked(
        &session_dir.join("api_monitor.json"),
        "api_monitor.json",
        &mut data_quality,
    )
    .unwrap_or_default();

    let mut events = Vec::new();
    let mut event_lines = BTreeMap::new();
    let mut throttled_by_category: BTreeMap<String, u64> = BTreeMap::new();

    let events_path = session_dir.join("events.jsonl");
    if events_path.exists() {
        if let Ok(file) = File::open(&events_path) {
            let reader = BufReader::new(file);
            for (idx, line_res) in reader.lines().enumerate() {
                let Ok(line) = line_res else {
                    continue;
                };
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<RuntimeEvent>(&line) {
                    Ok(ev) => {
                        if ev.category == "SESSION" && ev.event == "FLUSH_SUMMARY" {
                            if let Some(val) = ev.fields.get("throttled_counts") {
                                let mut snap: BTreeMap<String, u64> = BTreeMap::new();
                                if let Some(obj) = val.as_object() {
                                    for (k, v) in obj {
                                        if let Some(n) = v.as_u64() {
                                            let cat =
                                                k.split(':').next().unwrap_or("OTHER").to_string();
                                            *snap.entry(cat).or_insert(0) += n;
                                        }
                                    }
                                } else if let Some(arr) = val.as_array() {
                                    for item in arr {
                                        if let Some(obj) = item.as_object() {
                                            if let (Some(k), Some(n)) = (
                                                obj.get("key")
                                                    .or_else(|| obj.get("category"))
                                                    .and_then(|x| x.as_str()),
                                                obj.get("count").and_then(|x| x.as_u64()),
                                            ) {
                                                let cat = k
                                                    .split(':')
                                                    .next()
                                                    .unwrap_or("OTHER")
                                                    .to_string();
                                                *snap.entry(cat).or_insert(0) += n;
                                            }
                                        } else if let Some(pair) = item.as_array() {
                                            if pair.len() == 2 {
                                                if let (Some(k), Some(n)) =
                                                    (pair[0].as_str(), pair[1].as_u64())
                                                {
                                                    let cat = k
                                                        .split(':')
                                                        .next()
                                                        .unwrap_or("OTHER")
                                                        .to_string();
                                                    *snap.entry(cat).or_insert(0) += n;
                                                }
                                            }
                                        }
                                    }
                                }
                                throttled_by_category = snap;
                            }
                        }
                        event_lines.insert(ev.seq, idx + 1);
                        events.push(ev);
                    }
                    Err(err) => {
                        if data_quality.len() < 10 {
                            data_quality.push(DataQualityNotice {
                                source: format!("events.jsonl:{}", idx + 1),
                                severity: "WARN".into(),
                                message: format!("Skipped malformed JSONL event line: {err}"),
                            });
                        }
                    }
                }
            }
        }
    } else {
        data_quality.push(DataQualityNotice {
            source: "events.jsonl".into(),
            severity: "WARN".into(),
            message: "Raw event log events.jsonl not found; timeline/evidence viewer limited."
                .into(),
        });
    }

    let manifest_verification = verify_manifest_detailed(session_dir);
    if manifest_verification.present && !manifest_verification.verified {
        data_quality.push(DataQualityNotice {
            source: "manifest.json".into(),
            severity: "CRITICAL".into(),
            message: format!(
                "Evidence integrity check FAILED: {} artifact(s) tampered or missing.",
                manifest_verification.failed_count
            ),
        });
    }

    Ok(IngestedSession {
        summary,
        app_profile,
        raw_findings,
        controls,
        coverage,
        deps,
        advisories,
        destinations,
        sandbox_dump,
        api_monitor,
        events,
        event_lines,
        throttled_by_category,
        manifest_verification,
        data_quality,
    })
}

pub fn verify_manifest_detailed(session_dir: &Path) -> ManifestVerification {
    let manifest_path = session_dir.join("manifest.json");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return ManifestVerification {
            present: false,
            verified: false,
            verified_count: 0,
            failed_count: 0,
            entries: Vec::new(),
        };
    };
    let Ok(manifest) = serde_json::from_str::<EvidenceManifest>(&raw) else {
        return ManifestVerification {
            present: true,
            verified: false,
            verified_count: 0,
            failed_count: 1,
            entries: vec![ArtifactHashStatus {
                relative_path: "manifest.json".into(),
                size_bytes: 0,
                expected_sha256: "valid JSON".into(),
                actual_sha256: Some("parse error".into()),
                status: "MISMATCH".into(),
            }],
        };
    };

    let mut entries = Vec::with_capacity(manifest.files.len());
    let mut verified_count = 0usize;
    let mut failed_count = 0usize;
    let mut expected_set = std::collections::BTreeSet::new();
    for entry in &manifest.files {
        if !crate::storage::is_safe_manifest_rel_path(&entry.relative_path) {
            failed_count += 1;
            entries.push(ArtifactHashStatus {
                relative_path: entry.relative_path.clone(),
                size_bytes: entry.size_bytes,
                expected_sha256: entry.sha256.clone(),
                actual_sha256: None,
                status: "UNSAFE_PATH".into(),
            });
            continue;
        }
        expected_set.insert(entry.relative_path.clone());
        let target = session_dir.join(&entry.relative_path);
        if !target.exists() {
            failed_count += 1;
            entries.push(ArtifactHashStatus {
                relative_path: entry.relative_path.clone(),
                size_bytes: entry.size_bytes,
                expected_sha256: entry.sha256.clone(),
                actual_sha256: None,
                status: "MISSING".into(),
            });
            continue;
        }
        let actual_size = fs::metadata(&target).map(|m| m.len()).unwrap_or(u64::MAX);
        if actual_size != entry.size_bytes {
            failed_count += 1;
            entries.push(ArtifactHashStatus {
                relative_path: entry.relative_path.clone(),
                size_bytes: actual_size,
                expected_sha256: entry.sha256.clone(),
                actual_sha256: Some(format!("size mismatch (expected {})", entry.size_bytes)),
                status: "MISMATCH".into(),
            });
            continue;
        }
        match sha256_file(&target) {
            Ok(actual) if actual == entry.sha256 => {
                verified_count += 1;
                entries.push(ArtifactHashStatus {
                    relative_path: entry.relative_path.clone(),
                    size_bytes: entry.size_bytes,
                    expected_sha256: entry.sha256.clone(),
                    actual_sha256: Some(actual),
                    status: "OK".into(),
                });
            }
            Ok(actual) => {
                failed_count += 1;
                entries.push(ArtifactHashStatus {
                    relative_path: entry.relative_path.clone(),
                    size_bytes: entry.size_bytes,
                    expected_sha256: entry.sha256.clone(),
                    actual_sha256: Some(actual),
                    status: "MISMATCH".into(),
                });
            }
            Err(_) => {
                failed_count += 1;
                entries.push(ArtifactHashStatus {
                    relative_path: entry.relative_path.clone(),
                    size_bytes: entry.size_bytes,
                    expected_sha256: entry.sha256.clone(),
                    actual_sha256: None,
                    status: "MISSING".into(),
                });
            }
        }
    }
    // Flag unlisted extra files present in session_dir (excluding manifest.json & *.tmp)
    fn walk_rel(root: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk_rel(root, &p, out);
            } else if p.is_file() {
                if let Ok(rel) = p.strip_prefix(root) {
                    let s = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if s != "manifest.json"
                        && !s.ends_with(".tmp")
                        && s != "report.html"
                        && !s.starts_with("report/")
                    {
                        out.push(s);
                    }
                }
            }
        }
    }
    let mut disk_files = Vec::new();
    walk_rel(session_dir, session_dir, &mut disk_files);
    for rel in disk_files {
        if !expected_set.contains(&rel) {
            failed_count += 1;
            entries.push(ArtifactHashStatus {
                relative_path: rel,
                size_bytes: 0,
                expected_sha256: "(unlisted)".into(),
                actual_sha256: None,
                status: "EXTRA".into(),
            });
        }
    }

    ManifestVerification {
        present: true,
        verified: failed_count == 0,
        verified_count,
        failed_count,
        entries,
    }
}

fn load_checked<T: serde::de::DeserializeOwned>(
    path: &Path,
    name: &str,
    notices: &mut Vec<DataQualityNotice>,
) -> Option<T> {
    if !path.exists() {
        return None;
    }
    match fs::read_to_string(path) {
        Ok(raw) => match serde_json::from_str::<T>(&raw) {
            Ok(val) => Some(val),
            Err(err) => {
                notices.push(DataQualityNotice {
                    source: name.to_string(),
                    severity: "WARN".into(),
                    message: format!("Schema validation failed for {name}: {err}"),
                });
                None
            }
        },
        Err(err) => {
            notices.push(DataQualityNotice {
                source: name.to_string(),
                severity: "WARN".into(),
                message: format!("Unreadable {name}: {err}"),
            });
            None
        }
    }
}

/// Scrubs JWTs, emails, phone numbers, payment cards, bearer tokens, OTP/PIN, and key strings across exported reports.
pub fn redact_report_text(input: &str, salt: &str, include_secrets: bool) -> String {
    crate::attribution::redact_text_for_report(input, salt, include_secrets)
}

pub fn short_fp(salt: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(value.as_bytes());
    hex::encode(h.finalize())[..12].to_string()
}

pub fn redact_and_hash_secret(raw: &str, salt: &str) -> String {
    if raw.len() <= 8 {
        format!("[REDACTED:{}]", short_fp(salt, raw))
    } else {
        format!(
            "[REDACTED:{}:{}ch]",
            short_fp(salt, raw),
            raw.chars().count()
        )
    }
}

pub fn masked_key_preview(raw: &str, salt: &str) -> String {
    redact_report_text(raw, salt, false)
}

pub fn compute_hook_breakdown(coverage: &[HookCoverage]) -> HookBreakdown {
    let planned = coverage.len();
    let executed = coverage
        .iter()
        .filter(|h| h.execution_count > 0 || h.status == "EXECUTED")
        .count();
    let failed = coverage
        .iter()
        .filter(|h| h.status == "SKIPPED" || h.status == "FAILED")
        .count();
    let idle = planned.saturating_sub(executed + failed);
    HookBreakdown {
        planned,
        executed,
        idle,
        failed,
    }
}

pub fn format_human_rel_time(
    ts: chrono::DateTime<Utc>,
    session_start: chrono::DateTime<Utc>,
) -> String {
    let delta_ms = (ts - session_start).num_milliseconds().max(0);
    let secs = delta_ms / 1000;
    let tenths = (delta_ms % 1000) / 100;
    format!(
        "{} (+{:02}:{:02}.{tenths})",
        ts.format("%H:%M:%S"),
        secs / 60,
        secs % 60
    )
}

pub fn build_delta(current: &ReportModel, baseline_dir: &Path) -> Result<DeltaSummary> {
    let base_ingested = ingest_session_dir(baseline_dir)?;
    let cur_keys: BTreeSet<&str> = current
        .findings
        .iter()
        .map(|f| f.dedupe_key.as_str())
        .collect();
    let base_keys: BTreeSet<&str> = base_ingested
        .raw_findings
        .iter()
        .map(|f| f.dedupe_key.as_str())
        .collect();

    let mut delta = DeltaSummary {
        baseline_session_id: base_ingested.summary.session_id.clone(),
        ..DeltaSummary::default()
    };
    for f in &current.findings {
        if base_keys.contains(f.dedupe_key.as_str()) {
            delta
                .unchanged_findings
                .push(format!("[{}] {}", f.rule_id, f.title));
        } else {
            delta
                .new_findings
                .push(format!("[{}] {}", f.rule_id, f.title));
        }
    }
    for bf in &base_ingested.raw_findings {
        if !cur_keys.contains(bf.dedupe_key.as_str()) {
            delta
                .resolved_findings
                .push(format!("[{}] {}", bf.rule_id, bf.title));
        }
    }

    let base_hosts: BTreeSet<&str> = base_ingested
        .destinations
        .iter()
        .map(|d| d.host.as_str())
        .collect();
    for h in &current.network_endpoints {
        if !base_hosts.contains(h.host.as_str()) {
            delta.new_hosts.push(h.host.clone());
        }
    }

    let base_sdks: BTreeSet<&str> = base_ingested.deps.iter().map(|d| d.name.as_str()).collect();
    for s in &current.sbom {
        if !base_sdks.contains(s.name.as_str()) {
            delta.new_sdks.push(s.name.clone());
        }
    }

    if let (Some(cp), Some(bp)) = (&current.app_profile, &base_ingested.app_profile) {
        let mut base_comps: BTreeSet<&str> = BTreeSet::new();
        for c in bp
            .exported_components
            .activities
            .iter()
            .chain(bp.exported_components.services.iter())
            .chain(bp.exported_components.receivers.iter())
            .chain(bp.exported_components.providers.iter())
        {
            base_comps.insert(c.name.as_str());
        }
        for c in cp
            .exported_components
            .activities
            .iter()
            .chain(cp.exported_components.services.iter())
            .chain(cp.exported_components.receivers.iter())
            .chain(cp.exported_components.providers.iter())
        {
            if !base_comps.contains(c.name.as_str()) {
                delta.new_exported_components.push(c.name.clone());
            }
        }
    }

    Ok(delta)
}
