use crate::attribution::{default_sdk_db, set_active_sdk_db, SdkDatabase};
use crate::types::{atomic_write_str, AnalyzerError, Result, RuntimeEvent};
use crate::version::calculate_cvss_v31;
use crate::vuln_intel::build_http_agent;
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};

pub const DEFAULT_RUNTIME_RULES_YAML: &str = include_str!("../rules/runtime_rules.yaml");
pub const DEFAULT_TAXONOMY_JSON: &str = include_str!("../data/taxonomy_enrichment.json");

pub const DEFAULT_RULES_FEED_URL: &str =
    "https://raw.githubusercontent.com/tshivaneshk/dimic/main/rules/runtime_rules.yaml";
pub const DEFAULT_SIGNATURES_FEED_URL: &str =
    "https://raw.githubusercontent.com/tshivaneshk/dimic/main/data/sdk_signatures.yaml";
pub const DEFAULT_MASVS_FEED_URL: &str =
    "https://github.com/OWASP/masvs/releases/latest/download/OWASP_MASVS.yaml";
pub const DEFAULT_CWE_API_BASE_URL: &str = "https://cwe-api.mitre.org/api/v1/cwe/weakness";

const DEFAULT_TTL_HOURS: i64 = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogRuleSpec {
    pub id: String,
    pub title: String,
    pub category: String,
    pub masvs_id: String,
    pub mastg_id: String,
    pub cwe: String,
    pub help_uri: String,
    pub description: String,
    pub remediation: String,
    #[serde(default = "default_sev")]
    pub security_severity: String,
}

fn default_sev() -> String {
    "5.3".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositiveControlRule {
    pub id: String,
    pub title: String,
    pub category: String,
    #[serde(default)]
    pub events: Vec<String>,
    pub control_category: String,
    #[serde(default)]
    pub masvs_ids: Vec<String>,
    pub detail_template: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOp {
    Eq,
    Ne,
    In,
    Contains,
    NotContains,
    StartsWith,
    NotStartsWith,
    Regex,
    BitmaskAny,
    Gt,
    Lt,
    Exists,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldCondition {
    pub field: String,
    pub op: ConditionOp,
    #[serde(default)]
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeRuntimeRule {
    pub id: String,
    pub title: String,
    pub category: String,
    pub cvss_vector: String,
    #[serde(default)]
    pub cwe_ids: Vec<String>,
    #[serde(default)]
    pub masvs_ids: Vec<String>,
    pub match_category: String,
    #[serde(default)]
    pub match_events: Vec<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub exclude_origins: Vec<String>,
    #[serde(default)]
    pub skip_when_ignore_debuggable: bool,
    #[serde(default)]
    pub conditions: Vec<FieldCondition>,
    pub dedupe_key_template: String,
    pub proof_template: String,
    pub impact: String,
    pub remediation: String,
    pub evidence_summary_template: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesBundle {
    #[serde(default = "default_schema_v1")]
    pub schema_version: String,
    #[serde(default)]
    pub catalogue: Vec<CatalogRuleSpec>,
    #[serde(default)]
    pub positive_controls: Vec<PositiveControlRule>,
    #[serde(default)]
    pub runtime_rules: Vec<DeclarativeRuntimeRule>,
}

fn default_schema_v1() -> String {
    "1.0".to_string()
}

impl RulesBundle {
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let bundle: Self = serde_yaml_ng::from_str(raw)
            .map_err(|e| AnalyzerError::Config(format!("invalid runtime_rules.yaml: {e}")))?;
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0" {
            return Err(AnalyzerError::Config(format!(
                "unsupported runtime_rules schema_version '{}'",
                self.schema_version
            )));
        }
        for rule in &self.runtime_rules {
            if !rule.enabled {
                continue;
            }
            if calculate_cvss_v31(&rule.cvss_vector).is_err() {
                return Err(AnalyzerError::Config(format!(
                    "invalid CVSS v3.1 vector in rule '{}': {}",
                    rule.id, rule.cvss_vector
                )));
            }
            for cond in &rule.conditions {
                if cond.op == ConditionOp::Regex {
                    let pat = cond.value.as_str().ok_or_else(|| {
                        AnalyzerError::Config(format!(
                            "regex condition in rule '{}' requires string value",
                            rule.id
                        ))
                    })?;
                    Regex::new(pat).map_err(|e| {
                        AnalyzerError::Config(format!(
                            "invalid regex in rule '{}' field '{}': {e}",
                            rule.id, cond.field
                        ))
                    })?;
                }
            }
        }
        Ok(())
    }

    pub fn merge_overlay(&mut self, overlay: RulesBundle) {
        for cat in overlay.catalogue {
            if let Some(ex) = self.catalogue.iter_mut().find(|c| c.id == cat.id) {
                *ex = cat;
            } else {
                self.catalogue.push(cat);
            }
        }
        for pc in overlay.positive_controls {
            if let Some(ex) = self.positive_controls.iter_mut().find(|c| c.id == pc.id) {
                *ex = pc;
            } else {
                self.positive_controls.push(pc);
            }
        }
        for rr in overlay.runtime_rules {
            if let Some(ex) = self
                .runtime_rules
                .iter_mut()
                .find(|r| r.id == rr.id && r.match_events == rr.match_events)
            {
                *ex = rr;
            } else {
                self.runtime_rules.push(rr);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRuntimeRule {
    pub rule: DeclarativeRuntimeRule,
    pub compiled_conditions: Vec<(FieldCondition, Option<Regex>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MasvsControlInfo {
    pub id: String,
    pub group: String,
    pub statement: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MastgTestInfo {
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CweWeaknessInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TaxonomyEnrichment {
    #[serde(default)]
    pub masvs_version: String,
    #[serde(default)]
    pub masvs_controls: BTreeMap<String, MasvsControlInfo>,
    #[serde(default)]
    pub mastg_tests: BTreeMap<String, MastgTestInfo>,
    #[serde(default)]
    pub cwe_weaknesses: BTreeMap<String, CweWeaknessInfo>,
}

impl TaxonomyEnrichment {
    pub fn from_json_str(raw: &str) -> Result<Self> {
        serde_json::from_str(raw)
            .map_err(|e| AnalyzerError::Config(format!("invalid taxonomy_enrichment.json: {e}")))
    }

    pub fn merge_overlay(&mut self, other: TaxonomyEnrichment) {
        if !other.masvs_version.is_empty() {
            self.masvs_version = other.masvs_version;
        }
        for (k, v) in other.masvs_controls {
            self.masvs_controls.insert(k, v);
        }
        for (k, v) in other.mastg_tests {
            self.mastg_tests.insert(k, v);
        }
        for (k, v) in other.cwe_weaknesses {
            self.cwe_weaknesses.insert(k, v);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveRuleRegistry {
    pub rules: RulesBundle,
    pub compiled_runtime_rules: Vec<CompiledRuntimeRule>,
    pub taxonomy: TaxonomyEnrichment,
    pub rules_source: String,
    pub taxonomy_source: String,
}

impl ActiveRuleRegistry {
    pub fn compile(
        rules: RulesBundle,
        taxonomy: TaxonomyEnrichment,
        rules_source: String,
        taxonomy_source: String,
    ) -> Result<Self> {
        rules.validate()?;
        let mut compiled = Vec::with_capacity(rules.runtime_rules.len());
        for rule in rules.runtime_rules.iter().filter(|r| r.enabled).cloned() {
            let mut conds = Vec::with_capacity(rule.conditions.len());
            for c in rule.conditions.clone() {
                let re = if c.op == ConditionOp::Regex {
                    c.value.as_str().and_then(|pat| Regex::new(pat).ok())
                } else {
                    None
                };
                conds.push((c, re));
            }
            compiled.push(CompiledRuntimeRule {
                rule,
                compiled_conditions: conds,
            });
        }
        Ok(Self {
            rules,
            compiled_runtime_rules: compiled,
            taxonomy,
            rules_source,
            taxonomy_source,
        })
    }

    pub fn load_default() -> Self {
        let mut rules =
            RulesBundle::from_yaml_str(DEFAULT_RUNTIME_RULES_YAML).unwrap_or(RulesBundle {
                schema_version: "1.0".into(),
                catalogue: vec![],
                positive_controls: vec![],
                runtime_rules: vec![],
            });
        let mut taxonomy =
            TaxonomyEnrichment::from_json_str(DEFAULT_TAXONOMY_JSON).unwrap_or_default();
        let mut rules_source = "embedded".to_string();
        let mut taxonomy_source = "embedded".to_string();

        for path in candidate_asset_paths("rules/runtime_rules.yaml") {
            if path.is_file() {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(parsed) = RulesBundle::from_yaml_str(&raw) {
                        rules.merge_overlay(parsed);
                        rules_source = format!("disk:{}", path.display());
                    }
                }
            }
        }
        for path in candidate_asset_paths("data/taxonomy_enrichment.json") {
            if path.is_file() {
                if let Ok(raw) = fs::read_to_string(&path) {
                    if let Ok(parsed) = TaxonomyEnrichment::from_json_str(&raw) {
                        taxonomy.merge_overlay(parsed);
                        taxonomy_source = format!("disk:{}", path.display());
                    }
                }
            }
        }
        Self::compile(rules, taxonomy, rules_source, taxonomy_source).unwrap_or_else(|_| Self {
            rules: RulesBundle {
                schema_version: "1.0".into(),
                catalogue: vec![],
                positive_controls: vec![],
                runtime_rules: vec![],
            },
            compiled_runtime_rules: vec![],
            taxonomy: TaxonomyEnrichment::default(),
            rules_source: "embedded".into(),
            taxonomy_source: "embedded".into(),
        })
    }

    pub fn catalog_spec(&self, rule_id: &str) -> Option<&CatalogRuleSpec> {
        self.rules.catalogue.iter().find(|r| r.id == rule_id)
    }

    pub fn matching_controls(&self, ev: &RuntimeEvent) -> Vec<(&PositiveControlRule, String)> {
        let mut out = Vec::new();
        for pc in &self.rules.positive_controls {
            if !pc.enabled {
                continue;
            }
            if pc.category == ev.category && pc.events.iter().any(|e| e == &ev.event) {
                let detail = render_template(&pc.detail_template, ev, "");
                out.push((pc, detail));
            }
        }
        out
    }

    pub fn matching_runtime_rules<'a>(
        &'a self,
        ev: &RuntimeEvent,
        target_package: &str,
        ignore_debuggable: bool,
    ) -> Vec<RenderedRuleMatch<'a>> {
        let mut out = Vec::new();
        let ev_origin = ev.origin.as_str();
        for cr in &self.compiled_runtime_rules {
            let r = &cr.rule;
            if r.skip_when_ignore_debuggable && ignore_debuggable {
                continue;
            }
            if r.match_category != ev.category
                || !r.match_events.iter().any(|name| name == &ev.event)
            {
                continue;
            }
            if !r.origins.is_empty() && !r.origins.iter().any(|o| o.eq_ignore_ascii_case(ev_origin))
            {
                continue;
            }
            if r.exclude_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(ev_origin))
            {
                continue;
            }
            if !evaluate_conditions(&cr.compiled_conditions, ev) {
                continue;
            }
            out.push(RenderedRuleMatch {
                rule: r,
                dedupe_key: render_template(&r.dedupe_key_template, ev, target_package),
                proof: render_template(&r.proof_template, ev, target_package),
                evidence_summary: render_template(&r.evidence_summary_template, ev, target_package),
            });
        }
        out
    }
}

pub struct RenderedRuleMatch<'a> {
    pub rule: &'a DeclarativeRuntimeRule,
    pub dedupe_key: String,
    pub proof: String,
    pub evidence_summary: String,
}

static ACTIVE_RULE_REGISTRY: OnceLock<RwLock<Option<Arc<ActiveRuleRegistry>>>> = OnceLock::new();

fn registry_store() -> &'static RwLock<Option<Arc<ActiveRuleRegistry>>> {
    ACTIVE_RULE_REGISTRY.get_or_init(|| RwLock::new(None))
}

pub fn active_rule_registry() -> Arc<ActiveRuleRegistry> {
    if let Ok(guard) = registry_store().read() {
        if let Some(ref reg) = *guard {
            return Arc::clone(reg);
        }
    }
    let loaded = Arc::new(ActiveRuleRegistry::load_default());
    if let Ok(mut guard) = registry_store().write() {
        return Arc::clone(guard.get_or_insert_with(|| loaded));
    }
    loaded
}

pub fn set_active_rule_registry(reg: ActiveRuleRegistry) {
    if let Ok(mut guard) = registry_store().write() {
        *guard = Some(Arc::new(reg));
    }
}

fn candidate_asset_paths(rel: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            paths.push(parent.join(rel));
        }
    }
    paths.push(Path::new(rel).to_path_buf());
    paths
}

pub fn render_template(tpl: &str, ev: &RuntimeEvent, target_package: &str) -> String {
    let mut out = String::with_capacity(tpl.len() + 32);
    let mut rest = tpl;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let expr = &after_open[..close];
            let (key, fallback) = match expr.split_once('|') {
                Some((k, fb)) => (k.trim(), fb),
                None => (expr.trim(), ""),
            };
            if key == "$target_package" {
                out.push_str(if target_package.is_empty() {
                    fallback
                } else {
                    target_package
                });
            } else if let Some(val) = field_as_string(ev, key) {
                out.push_str(&val);
            } else {
                out.push_str(fallback);
            }
            rest = &after_open[close + 1..];
        } else {
            out.push('{');
            out.push_str(after_open);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn field_as_string(ev: &RuntimeEvent, field: &str) -> Option<String> {
    let v = ev.fields.get(field)?;
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    }
}

fn value_as_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn json_eq(actual: &serde_json::Value, expected: &serde_json::Value) -> bool {
    if actual == expected {
        return true;
    }
    if let (Some(a), Some(b)) = (actual.as_f64(), expected.as_f64()) {
        return (a - b).abs() < f64::EPSILON;
    }
    value_as_string(actual) == value_as_string(expected)
}

fn evaluate_conditions(conds: &[(FieldCondition, Option<Regex>)], ev: &RuntimeEvent) -> bool {
    for (c, re_opt) in conds {
        let val = ev.fields.get(&c.field);
        let ok = match c.op {
            ConditionOp::Exists => val.is_some_and(|v| !v.is_null()),
            ConditionOp::Eq => val.is_some_and(|v| json_eq(v, &c.value)),
            ConditionOp::Ne => !val.is_some_and(|v| json_eq(v, &c.value)),
            ConditionOp::In => val.is_some_and(|v| {
                c.value
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|item| json_eq(v, item)))
            }),
            ConditionOp::Contains => {
                let needle = value_as_string(&c.value);
                val.is_some_and(|v| value_as_string(v).contains(&needle))
            }
            ConditionOp::NotContains => {
                let needle = value_as_string(&c.value);
                !val.is_some_and(|v| value_as_string(v).contains(&needle))
            }
            ConditionOp::StartsWith => {
                let prefix = value_as_string(&c.value);
                val.is_some_and(|v| value_as_string(v).starts_with(&prefix))
            }
            ConditionOp::NotStartsWith => {
                let prefix = value_as_string(&c.value);
                val.is_some_and(|v| !value_as_string(v).starts_with(&prefix))
            }
            ConditionOp::Regex => {
                let s = val.map(value_as_string).unwrap_or_default();
                re_opt.as_ref().is_some_and(|re| re.is_match(&s))
            }
            ConditionOp::BitmaskAny => {
                let mask = c.value.as_u64().unwrap_or(0);
                let actual = val.and_then(|v| v.as_u64()).unwrap_or(0);
                (actual & mask) != 0
            }
            ConditionOp::Gt => {
                let bound = c.value.as_f64();
                let actual = val.and_then(|v| v.as_f64());
                matches!((actual, bound), (Some(a), Some(b)) if a > b)
            }
            ConditionOp::Lt => {
                let bound = c.value.as_f64();
                let actual = val.and_then(|v| v.as_f64());
                matches!((actual, bound), (Some(a), Some(b)) if a < b)
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone)]
pub struct FeedEndpoints {
    pub rules_url: String,
    pub signatures_url: String,
    pub masvs_url: String,
    pub cwe_api_base_url: String,
}

impl Default for FeedEndpoints {
    fn default() -> Self {
        Self::from_env()
    }
}

impl FeedEndpoints {
    pub fn from_env() -> Self {
        Self {
            rules_url: std::env::var("ADA_RULES_FEED_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_RULES_FEED_URL.to_string()),
            signatures_url: std::env::var("ADA_SIGNATURES_FEED_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SIGNATURES_FEED_URL.to_string()),
            masvs_url: std::env::var("ADA_MASVS_FEED_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_MASVS_FEED_URL.to_string()),
            cwe_api_base_url: std::env::var("ADA_CWE_API_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_CWE_API_BASE_URL.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FeedItemMeta {
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    synced_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RulesFeedMeta {
    #[serde(default)]
    rules: FeedItemMeta,
    #[serde(default)]
    signatures: FeedItemMeta,
    #[serde(default)]
    masvs: FeedItemMeta,
    #[serde(default)]
    cwe: FeedItemMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeedSyncReport {
    pub rules_source: String,
    pub signatures_source: String,
    pub taxonomy_source: String,
    pub rules_synced_online: bool,
    pub signatures_synced_online: bool,
    pub masvs_synced_online: bool,
    pub cwe_synced_online: bool,
    pub catalogue_count: usize,
    pub runtime_rules_count: usize,
    pub sdk_count: usize,
    pub masvs_controls_count: usize,
    pub cwe_count: usize,
    pub warnings: Vec<String>,
}

pub struct RuleFeedManager {
    pub cache_dir: PathBuf,
    pub offline: bool,
    pub allow_unverified_feeds: bool,
    pub ttl_hours: i64,
    pub endpoints: FeedEndpoints,
}

impl RuleFeedManager {
    pub fn new(cache_dir: PathBuf, offline: bool) -> Self {
        Self {
            cache_dir,
            offline,
            allow_unverified_feeds: false,
            ttl_hours: DEFAULT_TTL_HOURS,
            endpoints: FeedEndpoints::from_env(),
        }
    }

    pub fn with_allow_unverified_feeds(mut self, allow: bool) -> Self {
        self.allow_unverified_feeds = allow;
        self
    }

    pub fn with_endpoints(mut self, endpoints: FeedEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    pub fn ensure_loaded_and_synced(&self, force_online: bool) -> Result<FeedSyncReport> {
        let mut reg = ActiveRuleRegistry::load_default();
        let mut sdk_db = (*default_sdk_db()).clone();
        let mut sdk_source = "embedded/disk".to_string();
        let mut report = FeedSyncReport::default();

        let meta_path = self.cache_dir.join("rules_feed_meta.json");
        let rules_cache = self.cache_dir.join("runtime_rules.cached.yaml");
        let sigs_cache = self.cache_dir.join("sdk_signatures.cached.yaml");
        let tax_cache = self.cache_dir.join("taxonomy_enrichment.cached.json");

        let mut meta: RulesFeedMeta = fs::read_to_string(&meta_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        // Layer cached feeds when present and SHA-256 valid
        if let Some(raw) = read_verified_cached_text(&rules_cache, meta.rules.sha256.as_deref()) {
            if let Ok(parsed) = RulesBundle::from_yaml_str(&raw) {
                reg.rules.merge_overlay(parsed);
                reg.rules_source = format!("cache:{}", rules_cache.display());
            }
        }
        if let Some(raw) = read_verified_cached_text(&sigs_cache, meta.signatures.sha256.as_deref())
        {
            if let Ok(parsed) = SdkDatabase::from_yaml_str(&raw) {
                sdk_db.merge_overlay(parsed);
                sdk_source = format!("cache:{}", sigs_cache.display());
            }
        }
        if let Some(raw) = read_verified_cached_text(
            &tax_cache,
            meta.masvs.sha256.as_deref().or(meta.cwe.sha256.as_deref()),
        ) {
            if let Ok(parsed) = TaxonomyEnrichment::from_json_str(&raw) {
                reg.taxonomy.merge_overlay(parsed);
                reg.taxonomy_source = format!("cache:{}", tax_cache.display());
            }
        }

        if !self.offline && force_online {
            if !self.allow_unverified_feeds {
                report.warnings.push(
                    "remote rule/signature feeds have no pinned SHA-256 signature; skipping online feed fetch (pass --allow-unverified-feeds to override)".to_string(),
                );
            } else {
                let now = Utc::now();
                let agent = build_http_agent(10);
                let _ = fs::create_dir_all(&self.cache_dir);
                let mut tax_dirty = false;

                if is_stale(meta.rules.synced_at, self.ttl_hours, now) || force_online {
                    match fetch_with_etag(
                        &agent,
                        &self.endpoints.rules_url,
                        meta.rules.etag.as_deref(),
                        self.allow_unverified_feeds,
                    ) {
                        Ok(FetchResult::Updated { body, etag }) => {
                            match RulesBundle::from_yaml_str(&body) {
                                Ok(parsed) => {
                                    let sum = sha256_hex(&body);
                                    let _ = atomic_write_str(&rules_cache, &body);
                                    meta.rules = FeedItemMeta {
                                        etag: etag.or(meta.rules.etag),
                                        sha256: Some(sum),
                                        synced_at: Some(now),
                                    };
                                    reg.rules.merge_overlay(parsed);
                                    reg.rules_source =
                                        format!("online:{}", self.endpoints.rules_url);
                                    report.rules_synced_online = true;
                                }
                                Err(e) => report
                                    .warnings
                                    .push(format!("remote rules validation failed: {e}")),
                            }
                        }
                        Ok(FetchResult::NotModified) => {
                            meta.rules.synced_at = Some(now);
                            report.rules_synced_online = true;
                        }
                        Err(w) => report.warnings.push(format!("rules feed sync: {w}")),
                    }
                }

                if is_stale(meta.signatures.synced_at, self.ttl_hours, now) || force_online {
                    match fetch_with_etag(
                        &agent,
                        &self.endpoints.signatures_url,
                        meta.signatures.etag.as_deref(),
                        self.allow_unverified_feeds,
                    ) {
                        Ok(FetchResult::Updated { body, etag }) => {
                            match SdkDatabase::from_yaml_str(&body) {
                                Ok(parsed) => {
                                    let sum = sha256_hex(&body);
                                    let _ = atomic_write_str(&sigs_cache, &body);
                                    meta.signatures = FeedItemMeta {
                                        etag: etag.or(meta.signatures.etag),
                                        sha256: Some(sum),
                                        synced_at: Some(now),
                                    };
                                    sdk_db.merge_overlay(parsed);
                                    sdk_source =
                                        format!("online:{}", self.endpoints.signatures_url);
                                    report.signatures_synced_online = true;
                                }
                                Err(e) => report
                                    .warnings
                                    .push(format!("remote SDK signatures validation failed: {e}")),
                            }
                        }
                        Ok(FetchResult::NotModified) => {
                            meta.signatures.synced_at = Some(now);
                            report.signatures_synced_online = true;
                        }
                        Err(w) => report.warnings.push(format!("SDK signatures sync: {w}")),
                    }
                }

                if is_stale(meta.masvs.synced_at, self.ttl_hours, now) || force_online {
                    match fetch_with_etag(
                        &agent,
                        &self.endpoints.masvs_url,
                        meta.masvs.etag.as_deref(),
                        self.allow_unverified_feeds,
                    ) {
                        Ok(FetchResult::Updated { body, etag }) => {
                            match parse_owasp_masvs_yaml(&body) {
                                Ok(parsed) => {
                                    meta.masvs.etag = etag.or(meta.masvs.etag);
                                    meta.masvs.synced_at = Some(now);
                                    reg.taxonomy.merge_overlay(parsed);
                                    reg.taxonomy_source =
                                        format!("online:{}", self.endpoints.masvs_url);
                                    report.masvs_synced_online = true;
                                    tax_dirty = true;
                                }
                                Err(e) => report
                                    .warnings
                                    .push(format!("OWASP MASVS parse failed: {e}")),
                            }
                        }
                        Ok(FetchResult::NotModified) => {
                            meta.masvs.synced_at = Some(now);
                            report.masvs_synced_online = true;
                        }
                        Err(w) => report.warnings.push(format!("OWASP MASVS sync: {w}")),
                    }
                }

                if is_stale(meta.cwe.synced_at, self.ttl_hours, now) || force_online {
                    let ids = referenced_cwe_numeric_ids(&reg.rules);
                    if !ids.is_empty() {
                        let mut synced_any = false;
                        for chunk in ids.chunks(25) {
                            let base = self.endpoints.cwe_api_base_url.trim_end_matches('/');
                            let url = format!("{base}/{}", chunk.join(","));
                            match fetch_with_etag(&agent, &url, None, self.allow_unverified_feeds) {
                                Ok(FetchResult::Updated { body, .. }) => {
                                    match parse_cwe_api_json(&body) {
                                        Ok(parsed) => {
                                            reg.taxonomy.merge_overlay(parsed);
                                            synced_any = true;
                                            tax_dirty = true;
                                        }
                                        Err(e) => report
                                            .warnings
                                            .push(format!("MITRE CWE parse failed: {e}")),
                                    }
                                }
                                Ok(FetchResult::NotModified) => synced_any = true,
                                Err(w) => report.warnings.push(format!("MITRE CWE sync: {w}")),
                            }
                        }
                        if synced_any {
                            meta.cwe.synced_at = Some(now);
                            report.cwe_synced_online = true;
                            if reg.taxonomy_source == "embedded"
                                || reg.taxonomy_source.starts_with("disk:")
                            {
                                reg.taxonomy_source =
                                    format!("online:{}", self.endpoints.cwe_api_base_url);
                            }
                        }
                    }
                }

                if tax_dirty {
                    if let Ok(tax_json) = serde_json::to_string_pretty(&reg.taxonomy) {
                        let sum = sha256_hex(&tax_json);
                        let _ = atomic_write_str(&tax_cache, &tax_json);
                        meta.masvs.sha256 = Some(sum.clone());
                        meta.cwe.sha256 = Some(sum);
                    }
                }
                if let Ok(meta_json) = serde_json::to_string_pretty(&meta) {
                    let _ = atomic_write_str(&meta_path, &meta_json);
                }
            }
        }

        let compiled = ActiveRuleRegistry::compile(
            reg.rules.clone(),
            reg.taxonomy.clone(),
            reg.rules_source.clone(),
            reg.taxonomy_source.clone(),
        )?;
        report.rules_source = compiled.rules_source.clone();
        report.signatures_source = sdk_source;
        report.taxonomy_source = compiled.taxonomy_source.clone();
        report.catalogue_count = compiled.rules.catalogue.len();
        report.runtime_rules_count = compiled.compiled_runtime_rules.len();
        report.sdk_count = sdk_db.sdks.len();
        report.masvs_controls_count = compiled.taxonomy.masvs_controls.len();
        report.cwe_count = compiled.taxonomy.cwe_weaknesses.len();

        set_active_rule_registry(compiled);
        set_active_sdk_db(sdk_db);
        Ok(report)
    }

    pub fn probe_connectivity(&self) -> (bool, bool, bool) {
        if self.offline {
            return (false, false, false);
        }
        let agent = build_http_agent(6);
        let rules_ok = fetch_with_etag(&agent, &self.endpoints.rules_url, None, false).is_ok();
        let masvs_ok = fetch_with_etag(&agent, &self.endpoints.masvs_url, None, false).is_ok();
        let cwe_url = format!(
            "{}/295",
            self.endpoints.cwe_api_base_url.trim_end_matches('/')
        );
        let cwe_ok = fetch_with_etag(&agent, &cwe_url, None, false).is_ok();
        (rules_ok, masvs_ok, cwe_ok)
    }
}

enum FetchResult {
    Updated { body: String, etag: Option<String> },
    NotModified,
}

fn fetch_with_etag(
    agent: &ureq::Agent,
    url: &str,
    etag: Option<&str>,
    allow_unverified_loopback: bool,
) -> std::result::Result<FetchResult, String> {
    let lower = url.trim_start().to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    let is_allowed_loopback = allow_unverified_loopback
        && (lower.starts_with("http://127.0.0.1:") || lower.starts_with("http://localhost:"));
    if !is_https && !is_allowed_loopback {
        return Err(format!("refusing non-HTTPS feed URL: {url}"));
    }
    let mut req = agent.get(url);
    if let Some(tag) = etag {
        req = req.header("If-None-Match", tag);
    }
    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(304)) => return Ok(FetchResult::NotModified),
        Err(e) => return Err(format!("{url}: {e}")),
    };
    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(FetchResult::NotModified);
    }
    if !(200..300).contains(&status) {
        return Err(format!("{url}: HTTP {status}"));
    }
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp
        .into_body()
        .read_to_string()
        .map_err(|e| format!("{url}: read error: {e}"))?;
    Ok(FetchResult::Updated {
        body,
        etag: new_etag,
    })
}

fn is_stale(synced_at: Option<DateTime<Utc>>, ttl_hours: i64, now: DateTime<Utc>) -> bool {
    match synced_at {
        None => true,
        Some(ts) => now - ts >= Duration::hours(ttl_hours),
    }
}

fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

fn read_verified_cached_text(path: &Path, expected_sha256: Option<&str>) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let exp = expected_sha256?;
    if exp.trim().is_empty() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if sha256_hex(&text) != exp {
        return None;
    }
    Some(text)
}

#[derive(Debug, Deserialize)]
struct OwaspMasvsDoc {
    #[serde(default)]
    metadata: Option<OwaspMasvsMeta>,
    #[serde(default)]
    groups: Vec<OwaspMasvsGroup>,
}

#[derive(Debug, Deserialize)]
struct OwaspMasvsMeta {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OwaspMasvsGroup {
    #[serde(default)]
    title: String,
    #[serde(default)]
    controls: Vec<OwaspMasvsControl>,
}

#[derive(Debug, Deserialize)]
struct OwaspMasvsControl {
    id: String,
    #[serde(default)]
    statement: String,
}

pub fn parse_owasp_masvs_yaml(raw: &str) -> Result<TaxonomyEnrichment> {
    let doc: OwaspMasvsDoc = serde_yaml_ng::from_str(raw)
        .map_err(|e| AnalyzerError::Config(format!("invalid OWASP_MASVS.yaml: {e}")))?;
    let mut out = TaxonomyEnrichment::default();
    if let Some(meta) = doc.metadata {
        if let Some(v) = meta.version {
            out.masvs_version = v;
        }
    }
    for grp in doc.groups {
        for ctrl in grp.controls {
            let id = ctrl.id.trim().to_string();
            if id.is_empty() {
                continue;
            }
            out.masvs_controls.insert(
                id.clone(),
                MasvsControlInfo {
                    id: id.clone(),
                    group: grp.title.clone(),
                    statement: ctrl.statement.trim().to_string(),
                    url: format!("https://mas.owasp.org/MASVS/controls/{id}/"),
                },
            );
        }
    }
    if out.masvs_controls.is_empty() {
        return Err(AnalyzerError::Config(
            "OWASP_MASVS.yaml contained zero controls".into(),
        ));
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct CweApiResponse {
    #[serde(rename = "Weaknesses", default)]
    weaknesses: Vec<CweApiWeakness>,
}

#[derive(Debug, Deserialize)]
struct CweApiWeakness {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Description", default)]
    description: String,
}

pub fn parse_cwe_api_json(raw: &str) -> Result<TaxonomyEnrichment> {
    let doc: CweApiResponse = serde_json::from_str(raw)
        .map_err(|e| AnalyzerError::Config(format!("invalid MITRE CWE API JSON: {e}")))?;
    let mut out = TaxonomyEnrichment::default();
    for w in doc.weaknesses {
        let num = w.id.trim().trim_start_matches("CWE-");
        if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let full_id = format!("CWE-{num}");
        out.cwe_weaknesses.insert(
            full_id.clone(),
            CweWeaknessInfo {
                id: full_id,
                name: w.name.trim().to_string(),
                description: w.description.trim().to_string(),
                url: format!("https://cwe.mitre.org/data/definitions/{num}.html"),
            },
        );
    }
    Ok(out)
}

pub fn referenced_cwe_numeric_ids(rules: &RulesBundle) -> Vec<String> {
    let mut nums = BTreeSet::new();
    for c in &rules.catalogue {
        if let Some(n) = extract_cwe_digits(&c.cwe) {
            nums.insert(n);
        }
    }
    for r in &rules.runtime_rules {
        for c in &r.cwe_ids {
            if let Some(n) = extract_cwe_digits(c) {
                nums.insert(n);
            }
        }
    }
    nums.into_iter().collect()
}

fn extract_cwe_digits(raw: &str) -> Option<String> {
    let digits = raw.trim().strip_prefix("CWE-").unwrap_or(raw.trim());
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(digits.to_string())
    } else {
        None
    }
}
