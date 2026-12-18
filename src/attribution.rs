use crate::retrace::Retracer;
use crate::types::{
    mask_secret_preview, salted_fingerprint, AnalyzerError, EventOrigin, Result, RuntimeEvent,
};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::Zeroize;

const DEFAULT_SDK_YAML: &str = include_str!("../data/sdk_signatures.yaml");

const FRAMEWORK_PREFIXES: &[&str] = &[
    "android.",
    "androidx.core.",
    "androidx.appcompat.",
    "androidx.fragment.",
    "androidx.lifecycle.",
    "androidx.activity.",
    "androidx.recyclerview.",
    "com.android.",
    "com.android.internal.",
    "com.android.org.conscrypt.",
    "dalvik.",
    "java.",
    "javax.",
    "sun.",
    "libcore.",
    "org.json.",
    "org.xml.",
    "org.w3c.",
    "kotlin.",
    "kotlinx.android.",
];

#[derive(Debug, Clone, Deserialize)]
pub struct SdkSignature {
    pub sdk_id: String,
    pub display_name: String,
    pub ecosystem: String,
    pub package_coord: String,
    #[serde(default)]
    pub package_prefixes: Vec<String>,
    #[serde(default)]
    pub url_host_patterns: Vec<String>,
    #[serde(default)]
    pub url_version_regexes: Vec<String>,
    #[serde(default)]
    pub native_libs: Vec<String>,
    #[serde(default)]
    pub structural_hints: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct SdkSignaturesFile {
    #[serde(default)]
    pub sdks: Vec<SdkSignature>,
}

#[derive(Debug, Clone)]
pub struct SdkDatabase {
    pub sdks: Vec<SdkSignature>,
}

impl SdkDatabase {
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let parsed: SdkSignaturesFile = serde_yaml_ng::from_str(raw)
            .map_err(|e| AnalyzerError::Config(format!("invalid sdk_signatures.yaml feed: {e}")))?;
        for sdk in &parsed.sdks {
            for pat in &sdk.url_version_regexes {
                Regex::new(pat).map_err(|e| {
                    AnalyzerError::Config(format!(
                        "invalid url_version_regex in SDK '{}': {e}",
                        sdk.sdk_id
                    ))
                })?;
            }
        }
        Ok(Self { sdks: parsed.sdks })
    }

    pub fn merge_overlay(&mut self, overlay: SdkDatabase) {
        for incoming in overlay.sdks {
            if let Some(existing) = self.sdks.iter_mut().find(|s| s.sdk_id == incoming.sdk_id) {
                *existing = incoming;
            } else {
                self.sdks.push(incoming);
            }
        }
    }

    pub fn load_default() -> Self {
        let mut base = Self::from_yaml_str(DEFAULT_SDK_YAML).unwrap_or(Self { sdks: vec![] });
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                candidates.push(parent.join("data/sdk_signatures.yaml"));
            }
        }
        candidates.push(Path::new("data/sdk_signatures.yaml").to_path_buf());
        for path in candidates {
            if path.is_file() {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(parsed) = Self::from_yaml_str(&raw) {
                        base.merge_overlay(parsed);
                    }
                }
            }
        }
        base
    }

    pub fn match_stack_frame(&self, frame: &str) -> Option<&SdkSignature> {
        self.sdks
            .iter()
            .find(|sdk| sdk.package_prefixes.iter().any(|p| frame.starts_with(p)))
    }

    pub fn match_url(&self, raw_url: &str) -> Option<&SdkSignature> {
        let lower = raw_url.to_ascii_lowercase();
        let host = extract_url_host(&lower).unwrap_or(lower.as_str());
        self.sdks.iter().find(|sdk| {
            sdk.url_host_patterns.iter().any(|pat| {
                let p = pat.to_ascii_lowercase();
                host == p || host.ends_with(&format!(".{p}"))
            })
        })
    }

    pub fn match_hint(&self, text: &str) -> Option<&SdkSignature> {
        let lower = text.to_ascii_lowercase();
        self.sdks.iter().find(|sdk| {
            sdk.structural_hints
                .iter()
                .any(|h| !h.is_empty() && lower.contains(&h.to_ascii_lowercase()))
                || sdk
                    .native_libs
                    .iter()
                    .any(|lib| lower.contains(&lib.to_ascii_lowercase()))
                || sdk
                    .package_prefixes
                    .iter()
                    .any(|p| text.contains(p.trim_end_matches('.')))
        })
    }
}

static ACTIVE_SDK_DB: OnceLock<RwLock<Option<Arc<SdkDatabase>>>> = OnceLock::new();

fn sdk_store() -> &'static RwLock<Option<Arc<SdkDatabase>>> {
    ACTIVE_SDK_DB.get_or_init(|| RwLock::new(None))
}

pub fn default_sdk_db() -> Arc<SdkDatabase> {
    if let Ok(guard) = sdk_store().read() {
        if let Some(ref db) = *guard {
            return Arc::clone(db);
        }
    }
    let loaded = Arc::new(SdkDatabase::load_default());
    if let Ok(mut guard) = sdk_store().write() {
        return Arc::clone(guard.get_or_insert_with(|| loaded));
    }
    loaded
}

pub fn set_active_sdk_db(db: SdkDatabase) {
    if let Ok(mut guard) = sdk_store().write() {
        *guard = Some(Arc::new(db));
    }
}

#[derive(Debug, Clone)]
pub struct AttributionResult {
    pub origin: EventOrigin,
    pub sdk_id: Option<String>,
    pub origin_detail: Option<String>,
    pub retraced_stack: Option<String>,
}

pub struct AttributionEngine {
    pub sdk_db: Arc<SdkDatabase>,
}

impl Default for AttributionEngine {
    fn default() -> Self {
        Self {
            sdk_db: default_sdk_db(),
        }
    }
}

impl AttributionEngine {
    pub fn attribute_event(
        &self,
        ev: &RuntimeEvent,
        target_package: &str,
        retracer: Option<&Retracer>,
    ) -> AttributionResult {
        if matches!(ev.category.as_str(), "HOOK" | "SESSION" | "DISCOVERY") {
            return AttributionResult {
                origin: if ev.event == "APP_DEBUGGABLE_PROVEN" || ev.event == "ENVIRONMENT_PROBE" {
                    EventOrigin::App
                } else {
                    EventOrigin::AndroidFramework
                },
                sdk_id: None,
                origin_detail: Some(format!("{}:{}", ev.category, ev.event)),
                retraced_stack: None,
            };
        }

        let mut retraced_stack: Option<String> = None;
        let effective_stack: Option<&str> = match (ev.stack.as_deref(), retracer) {
            (Some(s), Some(r)) if r.class_count() > 0 => {
                let (mapped, changed) = r.retrace_stack(s);
                if changed > 0 {
                    retraced_stack = Some(mapped);
                    retraced_stack.as_deref()
                } else {
                    Some(s)
                }
            }
            (s, _) => s,
        };

        let pkg_dot = if target_package.is_empty() {
            String::new()
        } else {
            format!("{target_package}.")
        };

        let frames: Vec<&str> = effective_stack
            .unwrap_or("")
            .split('|')
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .collect();

        let mut saw_sdk: Option<(&SdkSignature, String)> = None;
        let mut saw_framework: Option<String> = None;
        let mut non_fw_frames: Vec<&str> = Vec::new();

        for frame in &frames {
            if !pkg_dot.is_empty() && frame.starts_with(&pkg_dot) {
                return AttributionResult {
                    origin: EventOrigin::App,
                    sdk_id: None,
                    origin_detail: Some(truncate_frame(frame)),
                    retraced_stack,
                };
            }
            if saw_sdk.is_none() {
                if let Some(sdk) = self.sdk_db.match_stack_frame(frame) {
                    saw_sdk = Some((sdk, truncate_frame(frame)));
                }
            }
            if FRAMEWORK_PREFIXES.iter().any(|p| frame.starts_with(p)) {
                if saw_framework.is_none() {
                    saw_framework = Some(truncate_frame(frame));
                }
            } else {
                non_fw_frames.push(frame);
            }
        }

        if let Some((sdk, frame)) = saw_sdk {
            return AttributionResult {
                origin: EventOrigin::ThirdPartySdk,
                sdk_id: Some(sdk.sdk_id.clone()),
                origin_detail: Some(format!("{}: {frame}", sdk.display_name)),
                retraced_stack,
            };
        }

        if let Some(url) = ev.fields.get("url").and_then(|v| v.as_str()) {
            if let Some(sdk) = self.sdk_db.match_url(url) {
                return AttributionResult {
                    origin: EventOrigin::ThirdPartySdk,
                    sdk_id: Some(sdk.sdk_id.clone()),
                    origin_detail: Some(sdk.display_name.clone()),
                    retraced_stack,
                };
            }
        }

        for key in ["className", "path", "name"] {
            if let Some(raw_val) = ev.fields.get(key).and_then(|v| v.as_str()) {
                let (retraced_val, _) = retracer
                    .map(|r| r.retrace_frame(raw_val))
                    .unwrap_or_else(|| (raw_val.to_string(), false));
                let val = retraced_val.as_str();
                if !pkg_dot.is_empty()
                    && (val.starts_with(&pkg_dot) || val.contains(target_package))
                {
                    return AttributionResult {
                        origin: EventOrigin::App,
                        sdk_id: None,
                        origin_detail: Some(truncate_frame(val)),
                        retraced_stack,
                    };
                }
                if let Some(sdk) = self.sdk_db.match_hint(val) {
                    return AttributionResult {
                        origin: EventOrigin::ThirdPartySdk,
                        sdk_id: Some(sdk.sdk_id.clone()),
                        origin_detail: Some(sdk.display_name.clone()),
                        retraced_stack,
                    };
                }
            }
        }

        if let Some(fw) = saw_framework {
            if non_fw_frames.is_empty() {
                return AttributionResult {
                    origin: EventOrigin::AndroidFramework,
                    sdk_id: None,
                    origin_detail: Some(fw),
                    retraced_stack,
                };
            }
            return AttributionResult {
                origin: EventOrigin::App,
                sdk_id: None,
                origin_detail: Some(format!(
                    "Unretraced app frame: {}",
                    truncate_frame(non_fw_frames[0])
                )),
                retraced_stack,
            };
        }

        if !non_fw_frames.is_empty() {
            return AttributionResult {
                origin: EventOrigin::App,
                sdk_id: None,
                origin_detail: Some(truncate_frame(non_fw_frames[0])),
                retraced_stack,
            };
        }

        if matches!(ev.category.as_str(), "NETWORK" | "TLS") {
            if let Some(host) = ev
                .fields
                .get("host")
                .or_else(|| ev.fields.get("ip"))
                .and_then(|v| v.as_str())
            {
                if let Some(sdk) = self.sdk_db.match_url(&format!("https://{host}/")) {
                    return AttributionResult {
                        origin: EventOrigin::ThirdPartySdk,
                        sdk_id: Some(sdk.sdk_id.clone()),
                        origin_detail: Some(sdk.display_name.clone()),
                        retraced_stack,
                    };
                }
                return AttributionResult {
                    origin: EventOrigin::App,
                    sdk_id: None,
                    origin_detail: Some(format!("Native network ({host})")),
                    retraced_stack,
                };
            }
            if let Some(mod_name) = ev.fields.get("module").and_then(|v| v.as_str()) {
                return AttributionResult {
                    origin: if mod_name.contains("flutter") {
                        EventOrigin::App
                    } else {
                        EventOrigin::AndroidFramework
                    },
                    sdk_id: None,
                    origin_detail: Some(mod_name.to_string()),
                    retraced_stack,
                };
            }
        }

        AttributionResult {
            origin: EventOrigin::Unknown,
            sdk_id: None,
            origin_detail: frames.first().map(|f| truncate_frame(f)),
            retraced_stack,
        }
    }
}

pub fn redact_event_in_place(ev: &mut RuntimeEvent, salt: &str) {
    static SECRET_PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let pats = SECRET_PATTERNS.get_or_init(|| {
        vec![
            Regex::new(r"(?i)(bearer\s+)?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap(),
            Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap(),
            Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap(),
            Regex::new(r"(?i)([?&](?:token|access_token|api_key|apikey|password|secret|session|jwt)=)[^&\s]+").unwrap(),
        ]
    });

    let mut next_fields = BTreeMap::new();
    for (k, v) in &ev.fields {
        if let Some(s) = v.as_str() {
            let mut mutated = s.to_string();
            let mut hit = false;
            for re in pats {
                if re.is_match(&mutated) {
                    hit = true;
                    mutated = re
                        .replace_all(&mutated, |_: &regex::Captures| mask_secret_preview(s))
                        .into_owned();
                }
            }
            if hit && ev.value_fingerprint.is_none() {
                ev.value_fingerprint = Some(salted_fingerprint(salt, s));
            }
            next_fields.insert(k.clone(), serde_json::Value::String(mutated));
        } else {
            next_fields.insert(k.clone(), v.clone());
        }
    }
    let mut temp = String::new();
    temp.zeroize();
    ev.fields = next_fields;
}

pub fn extract_url_host(url_lower: &str) -> Option<&str> {
    let after = url_lower
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(url_lower);
    let auth = after.split('/').next()?;
    let host_port = auth.rsplit('@').next()?;
    let host = host_port.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn truncate_frame(frame: &str) -> String {
    if frame.len() <= 140 {
        frame.to_string()
    } else {
        format!("{}...", &frame[..140])
    }
}
