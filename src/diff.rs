use crate::types::{AnalyzerError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct SessionDiff {
    pub base_session_id: String,
    pub target_session_id: String,
    pub events_delta: i64,
    pub new_findings: Vec<String>,
    pub resolved_findings: Vec<String>,
    pub new_dependencies: Vec<String>,
    pub new_advisories: Vec<String>,
    pub resolved_advisories: Vec<String>,
}

#[derive(Deserialize)]
struct DiffSum {
    session_id: String,
    #[serde(default)]
    total_events_persisted: u64,
}

#[derive(Deserialize)]
struct DiffFinding {
    rule_id: String,
    title: String,
    dedupe_key: String,
}

#[derive(Deserialize)]
struct DiffDep {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct DiffAdv {
    dependency_name: String,
    advisory_id: String,
}

pub fn diff_sessions(base_dir: &Path, target_dir: &Path) -> Result<SessionDiff> {
    let b_sum: DiffSum = read_json(&base_dir.join("summary.json"))?;
    let t_sum: DiffSum = read_json(&target_dir.join("summary.json"))?;
    let b_f: Vec<DiffFinding> = read_json(&base_dir.join("findings.json")).unwrap_or_default();
    let t_f: Vec<DiffFinding> = read_json(&target_dir.join("findings.json")).unwrap_or_default();
    let b_d: Vec<DiffDep> = read_json(&base_dir.join("dependencies.json")).unwrap_or_default();
    let t_d: Vec<DiffDep> = read_json(&target_dir.join("dependencies.json")).unwrap_or_default();
    let b_a: Vec<DiffAdv> = read_json(&base_dir.join("advisories.json")).unwrap_or_default();
    let t_a: Vec<DiffAdv> = read_json(&target_dir.join("advisories.json")).unwrap_or_default();

    let b_fmap: BTreeMap<String, String> = b_f
        .into_iter()
        .map(|f| {
            (
                format!("{}:{}", f.rule_id, f.dedupe_key),
                format!("{} ({})", f.rule_id, f.title),
            )
        })
        .collect();
    let t_fmap: BTreeMap<String, String> = t_f
        .into_iter()
        .map(|f| {
            (
                format!("{}:{}", f.rule_id, f.dedupe_key),
                format!("{} ({})", f.rule_id, f.title),
            )
        })
        .collect();

    let new_findings = t_fmap
        .iter()
        .filter(|(k, _)| !b_fmap.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let resolved_findings = b_fmap
        .iter()
        .filter(|(k, _)| !t_fmap.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    let b_deps: BTreeSet<String> = b_d.into_iter().map(|d| d.name).collect();
    let new_dependencies = t_d
        .into_iter()
        .filter(|d| !b_deps.contains(&d.name))
        .map(|d| {
            format!(
                "{} ({})",
                d.name,
                d.version.unwrap_or_else(|| "unknown".into())
            )
        })
        .collect();

    let b_advs: BTreeSet<String> = b_a
        .into_iter()
        .map(|a| format!("{}:{}", a.dependency_name, a.advisory_id))
        .collect();
    let t_advs: BTreeSet<String> = t_a
        .into_iter()
        .map(|a| format!("{}:{}", a.dependency_name, a.advisory_id))
        .collect();

    Ok(SessionDiff {
        base_session_id: b_sum.session_id,
        target_session_id: t_sum.session_id,
        events_delta: t_sum.total_events_persisted as i64 - b_sum.total_events_persisted as i64,
        new_findings,
        resolved_findings,
        new_dependencies,
        new_advisories: t_advs.difference(&b_advs).cloned().collect(),
        resolved_advisories: b_advs.difference(&t_advs).cloned().collect(),
    })
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path)
        .map_err(|e| AnalyzerError::Config(format!("read {}: {e}", path.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| AnalyzerError::Config(format!("parse {}: {e}", path.display())))
}
