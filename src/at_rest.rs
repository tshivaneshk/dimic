use crate::adb::{sh_quote, validate_package, AdbClient, RootMode};
use crate::types::{
    mask_secret_preview, DatabaseFileInfo, EventOrigin, Finding, Result, SandboxDump,
    SandboxFileInfo, Severity, SharedPrefFileInfo,
};
use crate::version::calculate_cvss_v31;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtRestFindingSummary {
    pub relative_path: String,
    pub secret_type: String,
    pub key: String,
    pub redacted_preview: String,
}

pub fn inspect_sandbox_at_rest(
    adb: &AdbClient,
    serial: &str,
    root: RootMode,
    package_name: &str,
) -> Result<(Vec<Finding>, Vec<AtRestFindingSummary>, SandboxDump)> {
    validate_package(package_name)?;
    let data_dir = format!("/data/data/{package_name}");
    let pref_dir = format!("{data_dir}/shared_prefs");
    let db_dir = format!("{data_dir}/databases");
    let files_dir = format!("{data_dir}/files");
    let mut findings = Vec::new();
    let mut matches = Vec::new();
    let mut dump = SandboxDump {
        audited: true,
        ..SandboxDump::default()
    };
    let mut urls_set: BTreeSet<String> = BTreeSet::new();

    // 1. SharedPreferences XML inventory & verified secret scan
    if let Ok(list) = adb.run_root(
        serial,
        root,
        &format!("ls -la {} 2>/dev/null || true", sh_quote(&pref_dir)),
    ) {
        for (file, size, perms) in parse_ls_la(&list) {
            if !file.ends_with(".xml") || !is_safe_device_filename(&file) {
                continue;
            }
            let encrypted =
                file.contains("encrypted") || file.contains("__androidx_security_crypto_");
            let mut key_count = 0usize;
            let mut sample_keys = Vec::new();

            if !encrypted {
                let full_pref = format!("{pref_dir}/{file}");
                if let Ok(xml) =
                    adb.run_root(serial, root, &format!("cat {}", sh_quote(&full_pref)))
                {
                    let (kcnt, keys) = extract_pref_keys(&xml);
                    key_count = kcnt;
                    sample_keys = keys;
                    collect_urls(&xml, &mut urls_set);
                    let rel = format!("shared_prefs/{file}");
                    let origin = classify_sandbox_file_origin(&file);

                    for hit in scan_prefs_for_verified_secrets(&rel, &xml) {
                        let (score, _) =
                            calculate_cvss_v31("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N")
                                .unwrap_or((4.4, Severity::Medium));
                        let dedupe = format!("ADA-STOR-003:{}:{}", hit.relative_path, hit.key);
                        let now = Utc::now();
                        findings.push(Finding {
                            finding_id: format!("F-STOR-ATREST-{}", findings.len() + 1),
                            rule_id: "ADA-STOR-003".to_string(),
                            title: "Verified Concrete Secret Persisted Unencrypted on Disk".to_string(),
                            category: "STORAGE".to_string(),
                            severity: Severity::High,
                            status: "CONFIRMED".to_string(),
                            origin,
                            origin_detail: Some(hit.relative_path.clone()),
                            description: format!(
                                "Post-session sandbox inspection verified an unencrypted {} secret stored inside {}.",
                                hit.secret_type, hit.relative_path
                            ),
                            proof: format!(
                                "Inspected {} on device filesystem and observed concrete {} pattern.",
                                hit.relative_path, hit.secret_type
                            ),
                            impact: "Extractable via backups, forensic dumps, or root access.".to_string(),
                            remediation: "Encrypt secrets using AndroidKeyStore / EncryptedSharedPreferences.".to_string(),
                            cwe_ids: vec!["CWE-312".to_string()],
                            masvs_ids: vec!["MASVS-STORAGE-1".to_string()],
                            cvss_vector: Some("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N".into()),
                            cvss_score: Some(score),
                            evidence_event_ids: vec![],
                            evidence_summary: format!("{} ({})", hit.redacted_preview, hit.secret_type),
                            stack_frames: vec![],
                            dedupe_key: dedupe,
                            occurrence_count: 1,
                            first_seen: now,
                            last_seen: now,
                        });
                        matches.push(hit);
                    }
                }
            }
            dump.shared_prefs.push(SharedPrefFileInfo {
                name: file,
                size_bytes: size,
                permissions: perms,
                encrypted,
                key_count,
                sample_keys,
            });
        }
    }

    // 2. SQLite database inventory (encryption header check & table extraction)
    if let Ok(list) = adb.run_root(
        serial,
        root,
        &format!("ls -la {} 2>/dev/null || true", sh_quote(&db_dir)),
    ) {
        for (file, size, _) in parse_ls_la(&list) {
            if file.ends_with("-journal")
                || file.ends_with("-wal")
                || file.ends_with("-shm")
                || !is_safe_device_filename(&file)
            {
                continue;
            }
            let full = format!("{db_dir}/{file}");
            let full_q = sh_quote(&full);
            let header = adb
                .run_root(
                    serial,
                    root,
                    &format!("head -c 16 {full_q} 2>/dev/null || true"),
                )
                .unwrap_or_default();
            let encrypted = !header.starts_with("SQLite format 3");
            let mut tables = Vec::new();
            if !encrypted {
                if let Ok(tbl_out) = adb.run_root(
                    serial,
                    root,
                    &format!("sqlite3 {full_q} '.tables' 2>/dev/null || true"),
                ) {
                    for tok in tbl_out.split_whitespace() {
                        if tables.len() < 40 {
                            tables.push(tok.to_string());
                        }
                    }
                }
            }
            dump.databases.push(DatabaseFileInfo {
                name: file,
                size_bytes: size,
                encrypted,
                tables,
            });
        }
    }

    // 3. Internal files directory POSIX permission check
    if let Ok(list) = adb.run_root(
        serial,
        root,
        &format!("ls -la {} 2>/dev/null || true", sh_quote(&files_dir)),
    ) {
        for (file, size, perms) in parse_ls_la(&list).into_iter().take(60) {
            let world_acc = is_world_accessible(&perms);
            let rel = format!("files/{file}");
            if world_acc {
                let (score, _) = calculate_cvss_v31("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N")
                    .unwrap_or((6.1, Severity::Medium));
                let now = Utc::now();
                findings.push(Finding {
                    finding_id: format!("F-STOR-PERM-{}", findings.len() + 1),
                    rule_id: "ADA-STOR-004".to_string(),
                    title: "World-Accessible File in App Sandbox".to_string(),
                    category: "STORAGE".to_string(),
                    severity: Severity::High,
                    status: "CONFIRMED".to_string(),
                    origin: EventOrigin::App,
                    origin_detail: Some(rel.clone()),
                    description: format!("File {rel} has permissive POSIX mode ({perms})."),
                    proof: format!("ls -la reported {perms} on {rel}."),
                    impact: "Other local processes or users can read/modify sandbox data."
                        .to_string(),
                    remediation: "Restrict file permissions to MODE_PRIVATE (0600).".to_string(),
                    cwe_ids: vec!["CWE-732".to_string()],
                    masvs_ids: vec!["MASVS-STORAGE-1".to_string()],
                    cvss_vector: Some("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N".into()),
                    cvss_score: Some(score),
                    evidence_event_ids: vec![],
                    evidence_summary: format!("{rel} ({perms})"),
                    stack_frames: vec![],
                    dedupe_key: format!("ADA-STOR-004:{rel}"),
                    occurrence_count: 1,
                    first_seen: now,
                    last_seen: now,
                });
            }
            dump.other_files.push(SandboxFileInfo {
                relative_path: rel,
                size_bytes: size,
                permissions: perms,
                world_accessible: world_acc,
            });
        }
    }

    dump.extracted_urls = urls_set.into_iter().take(100).collect();
    Ok((findings, matches, dump))
}

fn classify_sandbox_file_origin(file: &str) -> EventOrigin {
    let lower = file.to_ascii_lowercase();
    if lower.starts_with("com.google.")
        || lower.starts_with("com.facebook.")
        || lower.starts_with("com.crashlytics.")
        || lower.starts_with("io.sentry.")
        || lower.contains("webview")
    {
        EventOrigin::ThirdPartySdk
    } else {
        EventOrigin::App
    }
}

fn is_safe_device_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn parse_ls_la(output: &str) -> Vec<(String, u64, String)> {
    let mut rows = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("total ") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 8 {
            continue;
        }
        let perms = parts[0];
        if !perms.starts_with('-') {
            continue;
        }
        let size = parts
            .get(4)
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| {
                parts
                    .iter()
                    .rev()
                    .nth(3)
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .unwrap_or(0);
        // Extract filename preserving spaces (after the timestamp field HH:MM or YYYY).
        let name = if let Some(idx) = parts.iter().position(|p| {
            (p.len() == 5
                && p.as_bytes()[2] == b':'
                && p.chars()
                    .enumerate()
                    .all(|(i, c)| i == 2 || c.is_ascii_digit()))
                || (p.len() == 4 && p.chars().all(|c| c.is_ascii_digit()))
        }) {
            if let Some(time_tok) = parts.get(idx) {
                if let Some(pos) = trimmed.find(time_tok) {
                    trimmed[pos + time_tok.len()..].trim().to_string()
                } else {
                    parts[idx + 1..].join(" ")
                }
            } else {
                continue;
            }
        } else if let Some(last) = parts.last() {
            (*last).to_string()
        } else {
            continue;
        };
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        rows.push((name, size, perms.to_string()));
    }
    rows
}

fn is_world_accessible(perms: &str) -> bool {
    let bytes = perms.as_bytes();
    bytes.len() >= 10 && (bytes[7] == b'r' || bytes[8] == b'w')
}

fn extract_pref_keys(xml: &str) -> (usize, Vec<String>) {
    static KEY_RE: OnceLock<Regex> = OnceLock::new();
    let re = KEY_RE.get_or_init(|| Regex::new(r#"\bname="([^"]+)""#).expect("key regex"));
    let mut keys = Vec::new();
    let mut count = 0usize;
    for cap in re.captures_iter(xml) {
        count += 1;
        if keys.len() < 12 {
            keys.push(cap[1].to_string());
        }
    }
    (count, keys)
}

fn collect_urls(text: &str, out: &mut BTreeSet<String>) {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let re = URL_RE
        .get_or_init(|| Regex::new(r#"https?://[A-Za-z0-9._:/?=&%-]{6,120}"#).expect("url regex"));
    for m in re.find_iter(text) {
        let clean = m.as_str().split('&').next().unwrap_or(m.as_str());
        if out.len() < 150 {
            out.insert(clean.to_string());
        }
    }
}

pub fn scan_prefs_for_verified_secrets(rel_path: &str, xml: &str) -> Vec<AtRestFindingSummary> {
    static ENTRY_RE: OnceLock<Regex> = OnceLock::new();
    let re = ENTRY_RE.get_or_init(|| {
        Regex::new(r#"<string\s+name="([^"]+)">([^<]+)</string>"#).expect("prefs string regex")
    });
    let mut out = Vec::new();
    for cap in re.captures_iter(xml) {
        let key = &cap[1];
        let val = cap[2].trim();
        if let Some(secret_type) = detect_concrete_secret(val) {
            out.push(AtRestFindingSummary {
                relative_path: rel_path.to_string(),
                secret_type: secret_type.to_string(),
                key: key.to_string(),
                redacted_preview: format!("{key}={}", mask_secret_preview(val)),
            });
        }
    }
    out
}

fn detect_concrete_secret(val: &str) -> Option<&'static str> {
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static AWS_RE: OnceLock<Regex> = OnceLock::new();
    static GCP_RE: OnceLock<Regex> = OnceLock::new();
    static GH_RE: OnceLock<Regex> = OnceLock::new();
    static STRIPE_RE: OnceLock<Regex> = OnceLock::new();
    if val.len() < 16 {
        return None;
    }
    if JWT_RE
        .get_or_init(|| {
            Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap()
        })
        .is_match(val)
    {
        return Some("JWT_TOKEN");
    }
    if val.contains("-----BEGIN ") && val.contains("PRIVATE KEY-----") {
        return Some("PEM_PRIVATE_KEY");
    }
    if AWS_RE
        .get_or_init(|| Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap())
        .is_match(val)
    {
        return Some("AWS_ACCESS_KEY");
    }
    if GCP_RE
        .get_or_init(|| Regex::new(r"\bAIza[0-9A-Za-z\-_]{35}\b").unwrap())
        .is_match(val)
    {
        return Some("GCP_API_KEY");
    }
    if GH_RE
        .get_or_init(|| Regex::new(r"\b(ghp|gho|ghu)_[A-Za-z0-9]{20,}\b").unwrap())
        .is_match(val)
    {
        return Some("GITHUB_TOKEN");
    }
    if STRIPE_RE
        .get_or_init(|| Regex::new(r"\bsk_(live|test)_[A-Za-z0-9]{16,}\b").unwrap())
        .is_match(val)
    {
        return Some("STRIPE_KEY");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_non_secret_strings_and_detects_verified_jwt() {
        let xml = r#"<map>
            <string name="user_theme">dark</string>
            <string name="auth_jwt">eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.abcdefghijkl</string>
        </map>"#;
        let res = scan_prefs_for_verified_secrets("shared_prefs/app.xml", xml);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].secret_type, "JWT_TOKEN");
        assert!(!res[0].redacted_preview.contains("abcdefghijkl"));
    }

    #[test]
    fn filename_validation_and_ls_parsing_with_spaces() {
        assert!(is_safe_device_filename("app_prefs.xml"));
        assert!(!is_safe_device_filename("evil';id;.xml"));
        assert!(!is_safe_device_filename("../secret.xml"));
        assert!(!is_safe_device_filename("sub/file.xml"));

        let ls = "-rw-rw---- 1 u0_a123 u0_a123 42 2026-12-19 10:15 my prefs.xml\n";
        let rows = parse_ls_la(ls);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "my prefs.xml");
        assert_eq!(rows[0].1, 42);
    }
}
