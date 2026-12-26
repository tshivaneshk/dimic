use crate::retrace::Retracer;
use crate::types::{
    mask_secret_preview, salted_fingerprint, AnalyzerError, EventOrigin, Result, RuntimeEvent,
};
use regex::Regex;
use serde::Deserialize;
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

pub fn redact_string_secrets(input: &str) -> (String, bool) {
    struct PatternSpec {
        re: Regex,
        preserve_group1: bool,
    }
    static SECRET_PATTERNS: OnceLock<Vec<PatternSpec>> = OnceLock::new();
    let pats = SECRET_PATTERNS.get_or_init(|| {
        vec![
            PatternSpec {
                re: Regex::new(
                    r"(?i)(bearer\s+)?eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+)+",
                )
                .expect("jwt regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(
                    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                )
                .expect("pem regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").expect("aws regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").expect("gcp regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\b(?:ghp|gho|ghu)_[A-Za-z0-9]{20,}\b").expect("gh regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b").expect("stripe regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\bxox[bpa]-[A-Za-z0-9-]{10,}\b").expect("slack regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}").expect("bearer regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(r"(?i)(basic\s+)[A-Za-z0-9+/=]{12,}").expect("basic regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(
                    r"(?i)([?&](?:token|access_token|api_key|apikey|password|passwd|secret|session|jwt|auth|otp|pin)=)[^&\s]+",
                )
                .expect("query secret regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(
                    r#"(?i)("(?:password|passwd|secret|token|access_token|refresh_token|api_key|apikey|authorization|cookie|set-cookie|otp|pin|cvv)"\s*:\s*")[^"]+"#,
                )
                .expect("json secret regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(
                    r"(?i)\b((?:password|passwd|secret|token|access_token|refresh_token|api_key|apikey|otp|pin)\s*=\s*)[^\s&,;]+",
                )
                .expect("kv secret regex"),
                preserve_group1: true,
            },
            PatternSpec {
                re: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                    .expect("email regex"),
                preserve_group1: false,
            },
            PatternSpec {
                re: Regex::new(r"\b\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
                    .expect("phone regex"),
                preserve_group1: false,
            },
        ]
    });

    let mut mutated = input.to_string();
    let mut hit = false;
    for spec in pats {
        if spec.re.is_match(&mutated) {
            hit = true;
            mutated = spec
                .re
                .replace_all(&mutated, |caps: &regex::Captures| {
                    if spec.preserve_group1 {
                        if let Some(prefix) = caps.get(1) {
                            let matched_secret =
                                &caps[0][prefix.end() - caps.get(0).map_or(0, |m| m.start())..];
                            return format!(
                                "{}{}",
                                prefix.as_str(),
                                mask_secret_preview(matched_secret)
                            );
                        }
                    }
                    mask_secret_preview(&caps[0])
                })
                .into_owned();
        }
    }
    // Luhn-validated payment card masking (13-19 digits with optional spaces/dashes)
    static CARD_RE: OnceLock<Regex> = OnceLock::new();
    let card_re =
        CARD_RE.get_or_init(|| Regex::new(r"\b(?:\d[ -]*?){13,19}\b").expect("card regex"));
    if card_re.is_match(&mutated) {
        mutated = card_re
            .replace_all(&mutated, |caps: &regex::Captures| {
                let raw = &caps[0];
                if is_luhn_valid_card(raw) {
                    hit = true;
                    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
                    let last4 = &digits[digits.len().saturating_sub(4)..];
                    format!("[REDACTED_CARD:****{last4}]")
                } else {
                    raw.to_string()
                }
            })
            .into_owned();
    }
    (mutated, hit)
}

fn is_luhn_valid_card(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Shared unified redaction helper for exported reports (delegates to `redact_string_secrets`
/// and attaches salted fingerprints where appropriate).
pub fn redact_text_for_report(input: &str, salt: &str, include_secrets: bool) -> String {
    if include_secrets || input.is_empty() {
        return input.to_string();
    }
    let (redacted, hit) = redact_string_secrets(input);
    if hit {
        let _ = salt;
    }
    redacted
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "otp"
            | "pin"
            | "cvv"
    )
}

fn redact_value(
    val: &mut serde_json::Value,
    salt: &str,
    key_hint: Option<&str>,
    fp: &mut Option<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            if key_hint.is_some_and(is_sensitive_key_name) && !s.is_empty() && !s.contains("***") {
                if fp.is_none() {
                    *fp = Some(salted_fingerprint(salt, s));
                }
                let masked = mask_secret_preview(s);
                s.zeroize();
                *s = masked;
                return;
            }
            let (mutated, hit) = redact_string_secrets(s);
            if hit {
                if fp.is_none() {
                    *fp = Some(salted_fingerprint(salt, s));
                }
                s.zeroize();
                *s = mutated;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_value(item, salt, key_hint, fp);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                redact_value(v, salt, Some(k.as_str()), fp);
            }
        }
        _ => {}
    }
}

pub fn redact_event_in_place(ev: &mut RuntimeEvent, salt: &str) {
    let mut fp = ev.value_fingerprint.take();
    for (k, v) in ev.fields.iter_mut() {
        redact_value(v, salt, Some(k.as_str()), &mut fp);
    }
    if let Some(ref mut stack) = ev.stack {
        let (mutated, hit) = redact_string_secrets(stack);
        if hit {
            if fp.is_none() {
                fp = Some(salted_fingerprint(salt, stack));
            }
            stack.zeroize();
            *stack = mutated;
        }
    }
    if let Some(ref mut detail) = ev.origin_detail {
        let (mutated, hit) = redact_string_secrets(detail);
        if hit {
            if fp.is_none() {
                fp = Some(salted_fingerprint(salt, detail));
            }
            detail.zeroize();
            *detail = mutated;
        }
    }
    ev.value_fingerprint = fp;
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
    let mut chars = frame.chars();
    let truncated: String = chars.by_ref().take(140).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn sample_event() -> RuntimeEvent {
        RuntimeEvent {
            schema_version: "1.0".into(),
            session_id: "s1".into(),
            seq: 1,
            timestamp: Utc::now(),
            pid: Some(1),
            tid: Some(1),
            process_name: Some("com.example.app".into()),
            category: "NET".into(),
            event: "HTTP".into(),
            origin: EventOrigin::App,
            origin_detail: None,
            sdk_id: None,
            fields: BTreeMap::new(),
            stack: None,
            stack_truncated: false,
            value_fingerprint: None,
        }
    }

    #[test]
    fn redacts_nested_query_and_stack_preserving_prefixes() {
        let mut ev = sample_event();
        ev.fields.insert(
            "url".into(),
            serde_json::json!("https://api.example.com/v1?token=supersecretvalue123&ok=1"),
        );
        ev.fields.insert(
            "headers".into(),
            serde_json::json!({
                "Authorization": "Bearer opaque_token_1234567890",
                "nested": ["ghp_12345678901234567890123456"]
            }),
        );
        ev.stack = Some("com.example.A.foo?api_key=mysecretkey999".into());

        redact_event_in_place(&mut ev, "salt");

        let url = ev.fields["url"].as_str().unwrap();
        assert!(url.contains("?token="));
        assert!(!url.contains("supersecretvalue123"));
        assert!(url.ends_with("&ok=1"));

        let auth = ev.fields["headers"]["Authorization"].as_str().unwrap();
        assert!(!auth.contains("opaque_token_1234567890"));

        let nested = ev.fields["headers"]["nested"][0].as_str().unwrap();
        assert!(!nested.contains("ghp_12345678901234567890123456"));

        let stack = ev.stack.as_deref().unwrap();
        assert!(stack.contains("?api_key="));
        assert!(!stack.contains("mysecretkey999"));
        assert!(ev.value_fingerprint.is_some());
    }

    #[test]
    fn truncate_frame_handles_multibyte_utf8() {
        let s = "é".repeat(150);
        let t = truncate_frame(&s);
        assert!(t.ends_with("..."));
        assert_eq!(t.chars().count(), 143);
    }
}
