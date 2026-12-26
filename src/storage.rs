use crate::types::{
    atomic_write_str, AdvisoryMatch, AnalyzerError, DestinationSummary, DetectedDependency,
    Finding, HookCoverage, PositiveControl, Result, RuntimeEvent, SessionSummary,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Component, Path};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

fn default_manifest_schema_version() -> String {
    "1.0".to_string()
}

fn default_manifest_algorithm() -> String {
    "sha256".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceManifest {
    #[serde(default = "default_manifest_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default = "default_manifest_algorithm")]
    pub algorithm: String,
    pub session_id: String,
    pub files: Vec<ManifestEntry>,
}

pub struct JsonlEventWriter {
    writer: BufWriter<File>,
}

impl JsonlEventWriter {
    pub fn create(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        Ok(Self {
            writer: BufWriter::new(File::create(path)?),
        })
    }

    pub fn write_event(&mut self, ev: &RuntimeEvent) -> Result<()> {
        serde_json::to_writer(&mut self.writer, ev)?;
        self.writer.write_all(b"\n")?;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn export_session_artifacts(
    session_dir: &Path,
    summary: &SessionSummary,
    findings: &[Finding],
    controls: &[PositiveControl],
    coverage: &[HookCoverage],
    deps: &[DetectedDependency],
    advisories: &[AdvisoryMatch],
    destinations: &[DestinationSummary],
) -> Result<()> {
    atomic_write_str(
        &session_dir.join("summary.json"),
        &serde_json::to_string_pretty(summary)?,
    )?;
    atomic_write_str(
        &session_dir.join("findings.json"),
        &serde_json::to_string_pretty(findings)?,
    )?;
    atomic_write_str(
        &session_dir.join("positive_controls.json"),
        &serde_json::to_string_pretty(controls)?,
    )?;
    atomic_write_str(
        &session_dir.join("coverage.json"),
        &serde_json::to_string_pretty(coverage)?,
    )?;
    atomic_write_str(
        &session_dir.join("dependencies.json"),
        &serde_json::to_string_pretty(deps)?,
    )?;
    atomic_write_str(
        &session_dir.join("advisories.json"),
        &serde_json::to_string_pretty(advisories)?,
    )?;
    atomic_write_str(
        &session_dir.join("network_destinations.json"),
        &serde_json::to_string_pretty(destinations)?,
    )?;
    atomic_write_str(
        &session_dir.join("findings.sarif"),
        &serde_json::to_string_pretty(&build_sarif_210(findings))?,
    )?;
    atomic_write_str(
        &session_dir.join("runtime_sbom.cdx.json"),
        &serde_json::to_string_pretty(&build_cyclonedx_15_vex(summary, deps, advisories))?,
    )?;
    Ok(())
}

pub fn build_sarif_210(findings: &[Finding]) -> serde_json::Value {
    let mut seen_rules = BTreeSet::new();
    let mut rules_meta = Vec::new();
    for f in findings {
        if seen_rules.insert(f.rule_id.clone()) {
            rules_meta.push(serde_json::json!({
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.description },
                "help": { "text": f.remediation },
                "properties": {
                    "category": f.category,
                    "cwe": f.cwe_ids,
                    "masvs": f.masvs_ids
                }
            }));
        }
    }
    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                crate::types::Severity::Critical | crate::types::Severity::High => "error",
                crate::types::Severity::Medium => "warning",
                crate::types::Severity::Low | crate::types::Severity::Info => "note",
            };
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": format!("{} — {}", f.title, f.proof) },
                "partialFingerprints": {
                    "dedupeKey/v1": hex::encode(Sha256::digest(f.dedupe_key.as_bytes()))
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "events.jsonl" }
                    },
                    "logicalLocations": [{
                        "name": f.origin_detail.as_deref().unwrap_or(f.origin.as_str()),
                        "kind": "module"
                    }]
                }],
                "properties": {
                    "severity": f.severity.as_str(),
                    "status": f.status,
                    "origin": f.origin.as_str(),
                    "cwe": f.cwe_ids,
                    "masvs": f.masvs_ids,
                    "cvss_score": f.cvss_score,
                    "occurrence_count": f.occurrence_count
                }
            })
        })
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
            "results": results
        }]
    })
}

pub fn build_cyclonedx_15_vex(
    summary: &SessionSummary,
    deps: &[DetectedDependency],
    advisories: &[AdvisoryMatch],
) -> serde_json::Value {
    let mut dep_refs: HashMap<&str, String> = HashMap::new();
    let mut used_refs: BTreeSet<String> = BTreeSet::new();
    let components: Vec<serde_json::Value> = deps
        .iter()
        .enumerate()
        .map(|(idx, d)| {
            let bom_ref = if used_refs.insert(d.purl.clone()) {
                d.purl.clone()
            } else {
                let unique = format!("{}#{}", d.purl, idx + 1);
                used_refs.insert(unique.clone());
                unique
            };
            dep_refs.insert(d.name.as_str(), bom_ref.clone());
            let mut obj = serde_json::json!({
                "bom-ref": bom_ref,
                "type": "library",
                "name": d.name,
                "purl": d.purl,
                "properties": [
                    { "name": "ecosystem", "value": d.ecosystem },
                    { "name": "detection_source", "value": d.detection_source },
                    { "name": "confidence", "value": if d.version.is_some() { "HIGH" } else { "MEDIUM" } },
                    { "name": "ada:exercised", "value": d.exercised.to_string() }
                ]
            });
            if let Some(m) = obj.as_object_mut() {
                if let Some(ref ver) = d.version {
                    if !ver.trim().is_empty() && ver != "unknown" {
                        m.insert("version".into(), serde_json::json!(ver));
                    }
                }
                if let Some((grp, art)) = d.name.split_once(':') {
                    m.insert("group".into(), serde_json::json!(grp));
                    m.insert("name".into(), serde_json::json!(art));
                }
            }
            obj
        })
        .collect();

    let vulnerabilities: Vec<serde_json::Value> = advisories
        .iter()
        .map(|a| {
            let cdx_sev = a.severity.as_str().to_ascii_lowercase();
            let cwes: Vec<u32> = a
                .cwe_ids
                .iter()
                .filter_map(|c| {
                    c.strip_prefix("CWE-")
                        .or_else(|| c.strip_prefix("cwe-"))
                        .and_then(|n| n.parse::<u32>().ok())
                })
                .collect();
            let state = match a.vex_status.as_str() {
                "resolved" | "resolved_with_pedigree" | "exploitable" | "in_triage"
                | "false_positive" | "not_affected" => a.vex_status.as_str(),
                _ => "in_triage",
            };
            let mut analysis = serde_json::json!({
                "state": state,
                "detail": a.vex_justification
            });
            if state == "not_affected" {
                if let Some(m) = analysis.as_object_mut() {
                    m.insert("justification".into(), serde_json::json!("code_not_reachable"));
                }
            }
            let rating = if let Some(score) = a.cvss_score {
                serde_json::json!({
                    "score": score,
                    "severity": cdx_sev,
                    "method": "CVSSv31",
                    "source": { "name": a.source }
                })
            } else {
                serde_json::json!({
                    "severity": cdx_sev,
                    "source": { "name": a.source }
                })
            };
            let affects = dep_refs
                .get(a.dependency_name.as_str())
                .map(|r| vec![serde_json::json!({ "ref": r })])
                .unwrap_or_default();
            let mut vobj = serde_json::json!({
                "id": a.advisory_id,
                "source": { "name": a.source },
                "ratings": [rating],
                "description": a.summary,
                "advisories": a.references.iter().map(|u| serde_json::json!({ "url": u })).collect::<Vec<_>>(),
                "analysis": analysis,
                "affects": affects,
                "properties": [
                    { "name": "cisa_kev", "value": a.cisa_kev.to_string() },
                    { "name": "epss_score", "value": a.epss_score.map(|e| format!("{e:.4}")).unwrap_or_else(|| "unknown".into()) },
                    { "name": "priority_score", "value": format!("{:.2}", a.priority_score) }
                ]
            });
            if !cwes.is_empty() {
                if let Some(m) = vobj.as_object_mut() {
                    m.insert("cwes".into(), serde_json::json!(cwes));
                }
            }
            vobj
        })
        .collect();

    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", summary.session_id),
        "version": 1,
        "metadata": {
            "timestamp": summary.started_at.to_rfc3339(),
            "tools": [{
                "vendor": "dimic",
                "name": "android-dynamic-analyzer",
                "version": env!("CARGO_PKG_VERSION")
            }],
            "component": {
                "bom-ref": format!("app:{}", summary.package_name),
                "type": "application",
                "name": summary.package_name
            }
        },
        "components": components,
        "vulnerabilities": vulnerabilities
    })
}

fn collect_manifest_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_manifest_files(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| AnalyzerError::Integrity(format!("manifest path error: {e}")))?
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if rel != "manifest.json" && !rel.ends_with(".tmp") {
                out.push(rel);
            }
        }
    }
    Ok(())
}

pub fn is_safe_manifest_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\\') || rel.starts_with('/') {
        return false;
    }
    let p = Path::new(rel);
    let mut has_component = false;
    for c in p.components() {
        match c {
            Component::Normal(_) => has_component = true,
            _ => return false,
        }
    }
    has_component
}

pub fn generate_manifest(session_dir: &Path, session_id: &str) -> Result<EvidenceManifest> {
    let mut entries = Vec::new();
    let mut names = Vec::new();
    collect_manifest_files(session_dir, session_dir, &mut names)?;
    names.sort();

    for rel in names {
        let path = session_dir.join(&rel);
        let meta = fs::metadata(&path)?;
        let digest = sha256_file(&path)?;
        entries.push(ManifestEntry {
            relative_path: rel,
            size_bytes: meta.len(),
            sha256: digest,
        });
    }

    let manifest = EvidenceManifest {
        schema_version: default_manifest_schema_version(),
        generated_at: Some(chrono::Utc::now().to_rfc3339()),
        algorithm: default_manifest_algorithm(),
        session_id: session_id.to_string(),
        files: entries,
    };
    atomic_write_str(
        &session_dir.join("manifest.json"),
        &serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

pub fn verify_manifest(session_dir: &Path) -> Result<(String, usize)> {
    let raw = fs::read_to_string(session_dir.join("manifest.json"))?;
    let manifest: EvidenceManifest = serde_json::from_str(&raw)?;
    let mut expected_set = BTreeSet::new();
    for entry in &manifest.files {
        if !is_safe_manifest_rel_path(&entry.relative_path) {
            return Err(AnalyzerError::Integrity(format!(
                "unsafe path '{}' in manifest",
                entry.relative_path
            )));
        }
        expected_set.insert(entry.relative_path.clone());
        let target = session_dir.join(&entry.relative_path);
        if !target.exists() {
            return Err(AnalyzerError::Integrity(format!(
                "missing artifact '{}'",
                entry.relative_path
            )));
        }
        let meta = fs::metadata(&target)?;
        if meta.len() != entry.size_bytes {
            return Err(AnalyzerError::Integrity(format!(
                "size mismatch for '{}': expected {}, actual {}",
                entry.relative_path,
                entry.size_bytes,
                meta.len()
            )));
        }
        let actual = sha256_file(&target)?;
        if actual != entry.sha256 {
            return Err(AnalyzerError::Integrity(format!(
                "hash mismatch for '{}': expected {}, actual {}",
                entry.relative_path, entry.sha256, actual
            )));
        }
    }
    let mut actual_files = Vec::new();
    collect_manifest_files(session_dir, session_dir, &mut actual_files)?;
    for rel in actual_files {
        if !expected_set.contains(&rel) {
            return Err(AnalyzerError::Integrity(format!(
                "unlisted extra artifact '{}' found in session directory",
                rel
            )));
        }
    }
    Ok((manifest.session_id, manifest.files.len()))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AttachMode, DeviceInfo, Severity};
    use chrono::Utc;
    use tempfile::TempDir;

    #[test]
    fn generates_and_verifies_sarif_cyclonedx_and_manifest_tamper_detection() {
        let dir = TempDir::new().unwrap();
        let now = Utc::now();
        let summary = SessionSummary {
            session_id: "sess-1".into(),
            package_name: "com.demo.app".into(),
            pid: 123,
            attach_mode: AttachMode::Attach,
            device: DeviceInfo {
                serial: "emulator-5554".into(),
                model: "Pixel".into(),
                abi: "x86_64".into(),
                process_arch: "x86_64".into(),
                android_release: "15".into(),
                sdk_int: 35,
                is_emulator: true,
                root_mode: "uid=0(shell)".into(),
            },
            started_at: now,
            ended_at: now,
            termination_reason: "COMPLETED".into(),
            total_events_received: 5,
            total_events_persisted: 5,
            total_events_throttled: 0,
            total_events_dropped: 0,
            total_malformed_events: 0,
            proven_findings_count: 1,
            positive_controls_count: 0,
            dependencies_count: 1,
            advisories_count: 1,
            unknown_origin_pct: 0.0,
        };
        let deps = vec![DetectedDependency {
            ecosystem: "Maven".into(),
            name: "com.squareup.okhttp3:okhttp".into(),
            version: Some("4.9.0".into()),
            detection_source: "META-INF".into(),
            purl: "pkg:maven/com.squareup.okhttp3/okhttp@4.9.0".into(),
            exercised: true,
        }];
        let advs = vec![AdvisoryMatch {
            dependency_name: "com.squareup.okhttp3:okhttp".into(),
            dependency_version: "4.9.0".into(),
            advisory_id: "CVE-2023-3635".into(),
            source: "OSV".into(),
            severity: Severity::High,
            cvss_score: Some(7.5),
            epss_score: Some(0.2),
            priority_score: 8.5,
            aliases: vec![],
            cwe_ids: vec!["CWE-200".into()],
            cisa_kev: false,
            affected_range: "<4.9.2".into(),
            vex_status: "exploitable".into(),
            vex_justification: "Active".into(),
            summary: "Leak".into(),
            references: vec![],
        }];
        export_session_artifacts(dir.path(), &summary, &[], &[], &[], &deps, &advs, &[]).unwrap();
        let sarif: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("findings.sarif")).unwrap())
                .unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        let cdx: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.path().join("runtime_sbom.cdx.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(cdx["specVersion"], "1.5");
        assert_eq!(
            cdx["vulnerabilities"][0]["analysis"]["state"],
            "exploitable"
        );

        generate_manifest(dir.path(), "sess-1").unwrap();
        assert!(verify_manifest(dir.path()).is_ok());

        fs::write(dir.path().join("summary.json"), "{tampered").unwrap();
        assert!(verify_manifest(dir.path()).is_err());
    }

    #[test]
    fn manifest_rejects_windows_absolute_backslash_and_extra_files() {
        assert!(!is_safe_manifest_rel_path(r"C:\Windows\System32\cmd.exe"));
        assert!(!is_safe_manifest_rel_path(r"sub\file.json"));
        assert!(!is_safe_manifest_rel_path("../outside.json"));
        assert!(!is_safe_manifest_rel_path("/etc/passwd"));
        assert!(is_safe_manifest_rel_path("report/index.html"));

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.json"), "{}").unwrap();
        fs::create_dir_all(dir.path().join("report")).unwrap();
        fs::write(dir.path().join("report/index.html"), "<h1>ok</h1>").unwrap();
        generate_manifest(dir.path(), "sess-2").unwrap();
        assert!(verify_manifest(dir.path()).is_ok());

        fs::write(dir.path().join("injected.txt"), "x").unwrap();
        assert!(verify_manifest(dir.path()).is_err());
    }
}
