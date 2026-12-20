use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

pub type Result<T> = std::result::Result<T, AnalyzerError>;

#[derive(Debug)]
pub enum AnalyzerError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Yaml(serde_yaml_ng::Error),
    Http(String),
    Adb(String),
    Config(String),
    Validation(String),
    Integrity(String),
}

impl fmt::Display for AnalyzerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Yaml(e) => write!(f, "YAML error: {e}"),
            Self::Http(m) => write!(f, "Network/HTTP error: {m}"),
            Self::Adb(m) => write!(f, "ADB error: {m}"),
            Self::Config(m) => write!(f, "Configuration error: {m}"),
            Self::Validation(m) => write!(f, "Validation error: {m}"),
            Self::Integrity(m) => write!(f, "Integrity error: {m}"),
        }
    }
}

impl std::error::Error for AnalyzerError {}

impl From<std::io::Error> for AnalyzerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for AnalyzerError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

impl From<serde_yaml_ng::Error> for AnalyzerError {
    fn from(value: serde_yaml_ng::Error) -> Self {
        Self::Yaml(value)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttachMode {
    Attach,
    Spawn,
}

impl AttachMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Attach => "attach",
            Self::Spawn => "spawn",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventOrigin {
    App,
    ThirdPartySdk,
    AndroidFramework,
    #[default]
    Unknown,
}

impl EventOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::App => "APP",
            Self::ThirdPartySdk => "THIRD_PARTY_SDK",
            Self::AndroidFramework => "ANDROID_FRAMEWORK",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEvent {
    pub schema_version: String,
    pub session_id: String,
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub tid: Option<u64>,
    #[serde(default)]
    pub process_name: Option<String>,
    pub category: String,
    pub event: String,
    #[serde(default)]
    pub fields: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub stack_truncated: bool,
    #[serde(default)]
    pub origin: EventOrigin,
    #[serde(default)]
    pub origin_detail: Option<String>,
    #[serde(default)]
    pub sdk_id: Option<String>,
    #[serde(default)]
    pub value_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub status: String, // Always "CONFIRMED" (runtime-proven)
    pub origin: EventOrigin,
    #[serde(default)]
    pub origin_detail: Option<String>,
    pub description: String,
    pub proof: String,
    pub impact: String,
    pub remediation: String,
    pub cwe_ids: Vec<String>,
    pub masvs_ids: Vec<String>,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    pub evidence_event_ids: Vec<String>,
    pub evidence_summary: String,
    #[serde(default)]
    pub stack_frames: Vec<String>,
    pub dedupe_key: String,
    pub occurrence_count: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositiveControl {
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub masvs_ids: Vec<String>,
    pub summary: String,
    pub occurrence_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookCoverage {
    pub hook_name: String,
    pub subsystem: String,
    pub status: String,
    pub execution_count: u64,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedDependency {
    pub ecosystem: String,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    pub detection_source: String,
    pub purl: String,
    pub exercised: bool,
}

impl DetectedDependency {
    pub fn build_purl(ecosystem: &str, name: &str, version: Option<&str>) -> String {
        let base = if ecosystem.eq_ignore_ascii_case("Maven") {
            if let Some((group, artifact)) = name.split_once(':') {
                format!("pkg:maven/{group}/{artifact}")
            } else {
                format!("pkg:maven/{name}")
            }
        } else {
            format!("pkg:generic/{name}")
        };
        match version.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => format!("{base}@{v}"),
            None => base,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryMatch {
    pub dependency_name: String,
    pub dependency_version: String,
    pub advisory_id: String,
    pub source: String,
    pub severity: Severity,
    #[serde(default)]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub epss_score: Option<f32>,
    pub priority_score: f32,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub cwe_ids: Vec<String>,
    pub cisa_kev: bool,
    pub affected_range: String,
    pub vex_status: String,
    pub vex_justification: String,
    pub summary: String,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationSummary {
    pub host: String,
    pub classification: String,
    #[serde(default)]
    pub sdk_id: Option<String>,
    pub cleartext_count: usize,
    pub tls_count: usize,
    pub total_requests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub serial: String,
    pub model: String,
    pub abi: String,
    pub process_arch: String,
    pub android_release: String,
    pub sdk_int: u32,
    pub is_emulator: bool,
    pub root_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub package_name: String,
    pub pid: u32,
    pub attach_mode: AttachMode,
    pub device: DeviceInfo,
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub termination_reason: String,
    pub total_events_received: u64,
    pub total_events_persisted: u64,
    pub total_events_throttled: u64,
    pub total_events_dropped: u64,
    pub total_malformed_events: u64,
    pub proven_findings_count: usize,
    pub positive_controls_count: usize,
    pub dependencies_count: usize,
    pub advisories_count: usize,
    pub unknown_origin_pct: f64,
}

pub fn atomic_write_str(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = path
        .file_name()
        .map(|n| format!("{}.tmp", n.to_string_lossy()))
        .unwrap_or_else(|| "artifact.tmp".to_string());
    let tmp = path.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySummaryRow {
    pub category: String,
    pub event: String,
    pub origin: String,
    pub count: u64,
    pub sample: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PermissionEntry {
    pub name: String,
    #[serde(default)]
    pub granted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportedComponentEntry {
    pub name: String,
    #[serde(default)]
    pub permission: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportedComponents {
    #[serde(default)]
    pub activities: Vec<ExportedComponentEntry>,
    #[serde(default)]
    pub services: Vec<ExportedComponentEntry>,
    #[serde(default)]
    pub receivers: Vec<ExportedComponentEntry>,
    #[serde(default)]
    pub providers: Vec<ExportedComponentEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppProfile {
    pub package: String,
    #[serde(default)]
    pub version_name: Option<String>,
    #[serde(default)]
    pub version_code: Option<i64>,
    #[serde(default)]
    pub min_sdk_version: Option<u32>,
    #[serde(default)]
    pub target_sdk_version: Option<u32>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub data_dir: Option<String>,
    #[serde(default)]
    pub source_dir: Option<String>,
    #[serde(default)]
    pub debuggable: bool,
    #[serde(default)]
    pub allow_backup: bool,
    #[serde(default)]
    pub cleartext_permitted: Option<bool>,
    #[serde(default)]
    pub signing_cert_sha256: Option<String>,
    #[serde(default)]
    pub signing_subject: Option<String>,
    #[serde(default)]
    pub permissions: Vec<PermissionEntry>,
    #[serde(default)]
    pub exported_components: ExportedComponents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiMonitorEntry {
    pub seq: u64,
    pub time: String,
    pub category: String,
    pub event: String,
    pub origin: String,
    #[serde(default)]
    pub sdk_id: Option<String>,
    pub details: String,
    #[serde(default)]
    pub stack: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SharedPrefFileInfo {
    pub name: String,
    pub size_bytes: u64,
    pub permissions: String,
    pub encrypted: bool,
    pub key_count: usize,
    #[serde(default)]
    pub sample_keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DatabaseFileInfo {
    pub name: String,
    pub size_bytes: u64,
    pub encrypted: bool,
    #[serde(default)]
    pub tables: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxFileInfo {
    pub relative_path: String,
    pub size_bytes: u64,
    pub permissions: String,
    pub world_accessible: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxDump {
    pub audited: bool,
    #[serde(default)]
    pub shared_prefs: Vec<SharedPrefFileInfo>,
    #[serde(default)]
    pub databases: Vec<DatabaseFileInfo>,
    #[serde(default)]
    pub other_files: Vec<SandboxFileInfo>,
    #[serde(default)]
    pub extracted_urls: Vec<String>,
}

pub fn sanitize_filename(name: &str) -> Result<String> {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.contains("..") {
        return Err(AnalyzerError::Validation(format!(
            "invalid filename component '{name}'"
        )));
    }
    Ok(cleaned)
}

pub fn salted_fingerprint(salt: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(value.as_bytes());
    format!("fp:{}", &hex::encode(h.finalize())[..24])
}

pub fn mask_secret_preview(raw: &str) -> String {
    let n = raw.chars().count();
    if n <= 8 {
        "[REDACTED]".to_string()
    } else {
        let prefix: String = raw.chars().take(4).collect();
        format!("{prefix}...[REDACTED:{n}ch]")
    }
}
