use crate::types::{AdvisoryMatch, AnalyzerError, DetectedDependency, Result, Severity};
use crate::version::{calculate_cvss_v31, version_in_range};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL: &str = "https://api.osv.dev/v1/vulns";
const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_API_URL: &str = "https://api.first.org/data/v1/epss";
const NVD_CVE_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CachedRecord {
    ecosystem: String,
    package_name: String,
    advisory_id: String,
    source: String,
    severity: Severity,
    #[serde(default)]
    cvss_score: Option<f32>,
    #[serde(default)]
    epss_score: Option<f32>,
    #[serde(default)]
    aliases: Vec<String>,
    affected_versions: String,
    #[serde(default)]
    cwe_ids: Vec<String>,
    cisa_kev: bool,
    summary: String,
    #[serde(default)]
    references: Vec<String>,
    cached_at: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct IntelDiskCache {
    #[serde(default)]
    kev_etag: Option<String>,
    #[serde(default)]
    kev_synced_at: Option<DateTime<Utc>>,
    #[serde(default)]
    kev_cves: HashSet<String>,
    #[serde(default)]
    package_fetched_at: HashMap<String, DateTime<Utc>>,
    #[serde(default)]
    advisories: Vec<CachedRecord>,
}

#[derive(Serialize)]
struct OsvBatchReq<'a> {
    queries: Vec<OsvQuery<'a>>,
}

#[derive(Serialize)]
struct OsvQuery<'a> {
    package: OsvPkg<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct OsvPkg<'a> {
    ecosystem: &'a str,
    name: &'a str,
}

#[derive(Deserialize)]
struct OsvBatchResp {
    #[serde(default)]
    results: Vec<OsvBatchRes>,
}

#[derive(Deserialize)]
struct OsvBatchRes {
    #[serde(default)]
    vulns: Vec<OsvStub>,
}

#[derive(Deserialize)]
struct OsvStub {
    id: String,
}

#[derive(Deserialize)]
struct OsvDetail {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSev>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
    #[serde(default)]
    references: Vec<OsvRef>,
}

#[derive(Deserialize)]
struct OsvSev {
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct OsvAffected {
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(default, rename = "type")]
    range_type: String,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Deserialize)]
struct OsvEvent {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
}

#[derive(Deserialize)]
struct OsvRef {
    url: String,
}

#[derive(Deserialize)]
struct KevFeed {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
}

#[derive(Deserialize)]
struct EpssResp {
    #[serde(default)]
    data: Vec<EpssRec>,
}

#[derive(Deserialize)]
struct EpssRec {
    cve: String,
    epss: String,
}

#[derive(Deserialize)]
struct NvdResp {
    #[serde(default)]
    vulnerabilities: Vec<NvdItemWrap>,
}

#[derive(Deserialize)]
struct NvdItemWrap {
    cve: NvdItem,
}

#[derive(Deserialize)]
struct NvdItem {
    #[serde(default)]
    metrics: Option<serde_json::Value>,
    #[serde(default)]
    weaknesses: Vec<NvdWeakness>,
}

#[derive(Deserialize)]
struct NvdWeakness {
    #[serde(default)]
    description: Vec<NvdDesc>,
}

#[derive(Deserialize)]
struct NvdDesc {
    #[serde(default)]
    value: String,
}

pub struct LiveVulnIntel {
    cache_path: PathBuf,
    offline: bool,
    ttl_hours: i64,
    agent: ureq::Agent,
}

impl LiveVulnIntel {
    pub fn new(cache_path: PathBuf, offline: bool) -> Self {
        Self {
            cache_path,
            offline,
            ttl_hours: 12,
            agent: build_http_agent(12),
        }
    }

    fn load_cache(&self) -> IntelDiskCache {
        if let Ok(raw) = fs::read_to_string(&self.cache_path) {
            if let Ok(c) = serde_json::from_str::<IntelDiskCache>(&raw) {
                return c;
            }
        }
        IntelDiskCache::default()
    }

    fn save_cache(&self, cache: &IntelDiskCache) -> Result<()> {
        if let Some(p) = self.cache_path.parent() {
            fs::create_dir_all(p)?;
        }
        let body = serde_json::to_string_pretty(cache)?;
        crate::types::atomic_write_str(&self.cache_path, &body)
    }

    pub fn sync_kev(&self) -> Result<(usize, Vec<String>)> {
        let mut cache = self.load_cache();
        let mut warnings = Vec::new();
        if self.offline {
            return Ok((cache.kev_cves.len(), warnings));
        }

        let mut req = self.agent.get(CISA_KEV_URL);
        if let Some(ref etag) = cache.kev_etag {
            req = req.header("If-None-Match", etag);
        }
        match req.call() {
            Ok(resp) => {
                if resp.status() == 304 {
                    cache.kev_synced_at = Some(Utc::now());
                    let _ = self.save_cache(&cache);
                    return Ok((cache.kev_cves.len(), warnings));
                }
                if let Some(tag) = resp.headers().get("ETag").and_then(|v| v.to_str().ok()) {
                    cache.kev_etag = Some(tag.to_string());
                }
                if let Ok(feed) = resp.into_body().read_json::<KevFeed>() {
                    cache.kev_cves = feed.vulnerabilities.into_iter().map(|v| v.cve_id).collect();
                    cache.kev_synced_at = Some(Utc::now());
                    self.save_cache(&cache)?;
                }
            }
            Err(ureq::Error::StatusCode(304)) => {
                cache.kev_synced_at = Some(Utc::now());
                let _ = self.save_cache(&cache);
            }
            Err(e) => {
                warnings.push(format!("CISA KEV sync warning: {e}"));
            }
        }
        Ok((cache.kev_cves.len(), warnings))
    }

    pub fn match_dependencies(
        &self,
        deps: &[DetectedDependency],
    ) -> Result<(Vec<AdvisoryMatch>, Vec<String>)> {
        let mut cache = self.load_cache();
        let mut warnings = Vec::new();
        let now = Utc::now();
        let ttl = Duration::hours(self.ttl_hours);

        if !self.offline {
            if cache
                .kev_synced_at
                .is_none_or(|ts| now - ts > Duration::hours(24))
            {
                let _ = self.sync_kev().map(|(_, w)| warnings.extend(w));
                cache = self.load_cache();
            }

            let queryable: Vec<&DetectedDependency> = deps
                .iter()
                .filter(|d| {
                    matches!(d.ecosystem.as_str(), "Maven" | "OSS-Fuzz")
                        && d.version.as_deref().is_some_and(|v| {
                            !v.trim().is_empty() && !v.eq_ignore_ascii_case("unknown")
                        })
                })
                .collect();

            let stale: Vec<&DetectedDependency> = queryable
                .into_iter()
                .filter(|d| {
                    let key = format!(
                        "{}:{}@{}",
                        d.ecosystem,
                        d.name,
                        d.version.as_deref().unwrap_or("")
                    );
                    cache
                        .package_fetched_at
                        .get(&key)
                        .is_none_or(|ts| now - *ts > ttl)
                })
                .collect();

            for chunk in stale.chunks(80) {
                let batch = OsvBatchReq {
                    queries: chunk
                        .iter()
                        .filter_map(|d| {
                            d.version.as_deref().map(|v| OsvQuery {
                                package: OsvPkg {
                                    ecosystem: &d.ecosystem,
                                    name: &d.name,
                                },
                                version: v,
                            })
                        })
                        .collect(),
                };
                match self
                    .agent
                    .post(OSV_BATCH_URL)
                    .send_json(serde_json::json!(&batch))
                {
                    Ok(resp) => {
                        if let Ok(parsed) = resp.into_body().read_json::<OsvBatchResp>() {
                            let mut fetched = 0usize;
                            for (dep, res) in chunk.iter().zip(parsed.results) {
                                let pkg_key = format!(
                                    "{}:{}@{}",
                                    dep.ecosystem,
                                    dep.name,
                                    dep.version.as_deref().unwrap_or("")
                                );
                                cache.package_fetched_at.insert(pkg_key, now);

                                if res.vulns.len() > 20 {
                                    warnings.push(format!(
                                        "OSV returned {} advisories for {}; capped at 20 (increase or query directly for full set)",
                                        res.vulns.len(),
                                        dep.name
                                    ));
                                }
                                for stub in res.vulns.into_iter().take(20) {
                                    if fetched >= 30 {
                                        warnings.push(
                                            "OSV advisory detail fetch cap (30/chunk) reached; remaining advisories deferred to next run".to_string(),
                                        );
                                        break;
                                    }
                                    if cache.advisories.iter().any(|a| {
                                        a.advisory_id == stub.id && now - a.cached_at < ttl
                                    }) {
                                        continue;
                                    }
                                    fetched += 1;
                                    let url = format!("{OSV_VULN_URL}/{}", stub.id);
                                    if let Ok(dresp) = self.agent.get(&url).call() {
                                        if let Ok(detail) =
                                            dresp.into_body().read_json::<OsvDetail>()
                                        {
                                            let rec =
                                                detail_to_record(dep, detail, &cache.kev_cves, now);
                                            cache.advisories.retain(|a| {
                                                !(a.package_name == rec.package_name
                                                    && a.advisory_id == rec.advisory_id)
                                            });
                                            cache.advisories.push(rec);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => warnings.push(format!("OSV batch lookup skipped: {e}")),
                }
            }
            let _ = self.save_cache(&cache);
        }

        // Exact version range matching only — never match unknown versions
        let mut raw_matches = Vec::new();
        for dep in deps {
            let Some(ver) = dep
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty() && !v.eq_ignore_ascii_case("unknown"))
            else {
                continue;
            };
            for rec in cache
                .advisories
                .iter()
                .filter(|a| a.ecosystem == dep.ecosystem && a.package_name == dep.name)
            {
                if !version_in_range(ver, &rec.affected_versions) {
                    continue;
                }
                let in_kev = rec.cisa_kev
                    || cache.kev_cves.contains(&rec.advisory_id)
                    || rec.aliases.iter().any(|a| cache.kev_cves.contains(a));
                let priority = compute_priority(
                    rec.cvss_score,
                    rec.severity,
                    rec.epss_score,
                    in_kev,
                    dep.exercised,
                );
                let (vex_status, vex_justification) = if dep.exercised {
                    (
                        "in_triage".to_string(),
                        format!(
                            "Observed runtime version {ver} matches affected range {} and component classes were exercised; exploitability requires manual verification.",
                            rec.affected_versions
                        ),
                    )
                } else {
                    (
                        "in_triage".to_string(),
                        format!(
                            "Packaged dependency version {ver} was not observed executing during this dynamic session; reachability is unconfirmed."
                        ),
                    )
                };
                raw_matches.push(AdvisoryMatch {
                    dependency_name: dep.name.clone(),
                    dependency_version: ver.to_string(),
                    advisory_id: rec.advisory_id.clone(),
                    source: rec.source.clone(),
                    severity: rec.severity,
                    cvss_score: rec.cvss_score,
                    epss_score: rec.epss_score,
                    priority_score: priority,
                    aliases: rec.aliases.clone(),
                    cwe_ids: rec.cwe_ids.clone(),
                    cisa_kev: in_kev,
                    affected_range: rec.affected_versions.clone(),
                    vex_status,
                    vex_justification,
                    summary: rec.summary.clone(),
                    references: rec.references.clone(),
                });
            }
        }

        if !self.offline && !raw_matches.is_empty() {
            let cves: Vec<String> = raw_matches
                .iter()
                .flat_map(|m| {
                    std::iter::once(m.advisory_id.clone()).chain(m.aliases.iter().cloned())
                })
                .filter(|id| id.starts_with("CVE-"))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(40)
                .collect();

            if !cves.is_empty() {
                let epss_map = self.fetch_epss(&cves);
                if !epss_map.is_empty() {
                    for rec in &mut cache.advisories {
                        if let Some(s) = epss_map
                            .get(&rec.advisory_id)
                            .or_else(|| rec.aliases.iter().find_map(|a| epss_map.get(a)))
                        {
                            rec.epss_score = Some(*s);
                        }
                    }
                    for m in &mut raw_matches {
                        if let Some(s) = epss_map
                            .get(&m.advisory_id)
                            .or_else(|| m.aliases.iter().find_map(|a| epss_map.get(a)))
                        {
                            m.epss_score = Some(*s);
                            let exercised = deps
                                .iter()
                                .find(|d| d.name == m.dependency_name)
                                .map(|d| d.exercised)
                                .unwrap_or(true);
                            m.priority_score = compute_priority(
                                m.cvss_score,
                                m.severity,
                                m.epss_score,
                                m.cisa_kev,
                                exercised,
                            );
                        }
                    }
                }

                // Live NVD enrichment for matched CVEs missing CVSS/CWE metadata (throttled + cache writeback)
                let nvd_key = std::env::var("NVD_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
                let throttle = if nvd_key.is_some() {
                    std::time::Duration::from_millis(650)
                } else {
                    std::time::Duration::from_millis(1200)
                };
                for (idx, cve) in cves.iter().take(8).enumerate() {
                    let missing = raw_matches.iter().any(|m| {
                        (m.advisory_id == *cve || m.aliases.contains(cve))
                            && (m.cvss_score.is_none() || m.cwe_ids.is_empty())
                    });
                    if !missing {
                        continue;
                    }
                    if idx > 0 {
                        std::thread::sleep(throttle);
                    }
                    if let Some((cvss, sev, cwes)) = self.fetch_nvd(cve, nvd_key.as_deref()) {
                        for m in &mut raw_matches {
                            if m.advisory_id == *cve || m.aliases.contains(cve) {
                                if m.cvss_score.is_none() {
                                    m.cvss_score = cvss;
                                }
                                if let Some(s) = sev {
                                    m.severity = s;
                                }
                                if m.cwe_ids.is_empty() {
                                    m.cwe_ids = cwes.clone();
                                }
                            }
                        }
                        // Persist NVD enrichment back into intel_cache.json
                        for rec in &mut cache.advisories {
                            if rec.advisory_id == *cve || rec.aliases.contains(cve) {
                                if rec.cvss_score.is_none() {
                                    rec.cvss_score = cvss;
                                }
                                if let Some(s) = sev {
                                    rec.severity = s;
                                }
                                if rec.cwe_ids.is_empty() {
                                    rec.cwe_ids = cwes.clone();
                                }
                            }
                        }
                    }
                }
                let _ = self.save_cache(&cache);
            }
        }

        Ok((deduplicate_matches(raw_matches), warnings))
    }

    pub fn probe_connectivity(&self) -> (bool, bool) {
        if self.offline {
            return (false, false);
        }
        let osv_ok = self
            .agent
            .post(OSV_BATCH_URL)
            .send_json(serde_json::json!({"queries": []}))
            .is_ok();
        let kev_ok = self
            .agent
            .get(CISA_KEV_URL)
            .header("Range", "bytes=0-255")
            .call()
            .is_ok();
        (osv_ok, kev_ok)
    }

    fn fetch_epss(&self, cves: &[String]) -> HashMap<String, f32> {
        let mut out = HashMap::new();
        for chunk in cves.chunks(20) {
            let url = format!("{EPSS_API_URL}?cve={}", chunk.join(","));
            if let Ok(resp) = self.agent.get(&url).call() {
                if let Ok(parsed) = resp.into_body().read_json::<EpssResp>() {
                    for rec in parsed.data {
                        if let Ok(val) = rec.epss.parse::<f32>() {
                            out.insert(rec.cve, val);
                        }
                    }
                }
            }
        }
        out
    }

    fn fetch_nvd(
        &self,
        cve_id: &str,
        api_key: Option<&str>,
    ) -> Option<(Option<f32>, Option<Severity>, Vec<String>)> {
        let url = format!("{NVD_CVE_URL}?cveId={cve_id}");
        let mut resp_opt = None;
        for attempt in 0..3u64 {
            let mut req = self.agent.get(&url);
            if let Some(k) = api_key {
                req = req.header("apiKey", k.trim());
            }
            match req.call() {
                Ok(r) => {
                    resp_opt = Some(r);
                    break;
                }
                Err(ureq::Error::StatusCode(429)) if attempt < 2 => {
                    std::thread::sleep(std::time::Duration::from_millis(1500 * (attempt + 1)));
                }
                Err(_) => return None,
            }
        }
        let resp = resp_opt?;
        let body: NvdResp = resp.into_body().read_json().ok()?;
        let item = body.vulnerabilities.into_iter().next()?.cve;
        let mut score = None;
        if let Some(metrics) = item.metrics {
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
                if let Some(base) = metrics
                    .get(key)
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|m| m.get("cvssData"))
                    .and_then(|d| d.get("baseScore"))
                    .and_then(|s| s.as_f64())
                {
                    score = Some(base as f32);
                    break;
                }
            }
        }
        let sev = score.map(cvss_to_sev);
        let cwes = item
            .weaknesses
            .into_iter()
            .flat_map(|w| w.description.into_iter().map(|d| d.value))
            .filter(|v| v.starts_with("CWE-") && v != "CWE-noinfo" && v != "CWE-Other")
            .collect();
        Some((score, sev, cwes))
    }
}

pub fn build_http_agent(timeout_secs: u64) -> ureq::Agent {
    let mut custom_certs = Vec::new();
    for var in ["SSL_CERT_FILE", "CARGO_HTTP_CAINFO", "REQUESTS_CA_BUNDLE"] {
        if let Ok(ca_path) = std::env::var(var) {
            if let Ok(pem_bytes) = fs::read(ca_path.trim()) {
                for item in ureq::tls::parse_pem(&pem_bytes).flatten() {
                    if let ureq::tls::PemItem::Certificate(cert) = item {
                        custom_certs.push(cert);
                    }
                }
                if !custom_certs.is_empty() {
                    break;
                }
            }
        }
    }

    let mut tls_builder = ureq::tls::TlsConfig::builder();
    if !custom_certs.is_empty() {
        tls_builder = tls_builder.root_certs(ureq::tls::RootCerts::Specific(custom_certs.into()));
    }

    let mut cfg = ureq::config::Config::builder()
        .timeout_global(Some(std::time::Duration::from_secs(timeout_secs.max(2))))
        .user_agent("android-dynamic-analyzer/1.0")
        .tls_config(tls_builder.build());

    if let Some(proxy) = ureq::Proxy::try_from_env() {
        cfg = cfg.proxy(Some(proxy));
    }

    cfg.build().new_agent()
}

pub fn check_url_reachable(url: &str) -> Result<String> {
    let agent = build_http_agent(10);
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| AnalyzerError::Http(format!("GET {url} failed: {e}")))?;
    resp.into_body()
        .read_to_string()
        .map_err(|e| AnalyzerError::Http(format!("read response from {url}: {e}")))
}

fn detail_to_record(
    dep: &DetectedDependency,
    detail: OsvDetail,
    kev: &HashSet<String>,
    now: DateTime<Utc>,
) -> CachedRecord {
    let range_spec = format_osv_ranges(&detail.affected)
        .or_else(|| dep.version.as_deref().map(|v| format!("={v}")))
        .unwrap_or_default();

    let mut cvss_score = None;
    for s in &detail.severity {
        if let Ok((score, _)) = calculate_cvss_v31(&s.score) {
            cvss_score = Some(score);
            break;
        }
        if let Ok(num) = s.score.trim().parse::<f32>() {
            cvss_score = Some(num);
            break;
        }
    }

    let sev = detail
        .database_specific
        .as_ref()
        .and_then(|d| d.get("severity"))
        .and_then(|v| v.as_str())
        .map(|s| match s.to_ascii_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MODERATE" | "MEDIUM" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::Info,
        })
        .or_else(|| cvss_score.map(cvss_to_sev))
        .unwrap_or(Severity::Medium);

    let cwe_ids: Vec<String> = detail
        .database_specific
        .as_ref()
        .and_then(|d| d.get("cwe_ids"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let in_kev = kev.contains(&detail.id) || detail.aliases.iter().any(|a| kev.contains(a));
    CachedRecord {
        ecosystem: dep.ecosystem.clone(),
        package_name: dep.name.clone(),
        advisory_id: detail.id,
        source: "OSV".to_string(),
        severity: sev,
        cvss_score,
        epss_score: None,
        aliases: detail.aliases,
        affected_versions: range_spec,
        cwe_ids,
        cisa_kev: in_kev,
        summary: detail
            .summary
            .or(detail.details)
            .unwrap_or_else(|| "OSV vulnerability advisory".to_string()),
        references: detail.references.into_iter().map(|r| r.url).collect(),
        cached_at: now,
    }
}

fn format_osv_ranges(affected: &[OsvAffected]) -> Option<String> {
    let mut branches = Vec::new();
    for aff in affected {
        for range in &aff.ranges {
            if range.range_type.eq_ignore_ascii_case("GIT") {
                continue;
            }
            let mut intro: Option<String> = None;
            let mut had_bound_for_intro = false;
            for ev in &range.events {
                if let Some(i) = &ev.introduced {
                    if let Some(prev) = intro.take() {
                        if !had_bound_for_intro {
                            branches.push(format!(">={prev}"));
                        }
                    }
                    intro = if i == "0" { None } else { Some(i.clone()) };
                    had_bound_for_intro = false;
                    if i == "0" && range.events.len() == 1 {
                        branches.push("*".to_string());
                    }
                }
                if let Some(fixed) = &ev.fixed {
                    had_bound_for_intro = true;
                    if let Some(lo) = intro.take() {
                        branches.push(format!(">={lo},<{fixed}"));
                    } else {
                        branches.push(format!("<{fixed}"));
                    }
                } else if let Some(last) = &ev.last_affected {
                    had_bound_for_intro = true;
                    if let Some(lo) = intro.take() {
                        branches.push(format!(">={lo},<={last}"));
                    } else {
                        branches.push(format!("<={last}"));
                    }
                }
            }
            if let Some(lo) = intro {
                if !had_bound_for_intro {
                    branches.push(format!(">={lo}"));
                }
            }
        }
        for ver in &aff.versions {
            branches.push(format!("={ver}"));
        }
    }
    if branches.is_empty() {
        None
    } else {
        Some(branches.join(" || "))
    }
}

fn compute_priority(
    cvss: Option<f32>,
    sev: Severity,
    epss: Option<f32>,
    kev: bool,
    exercised: bool,
) -> f32 {
    let base = cvss.unwrap_or(match sev {
        Severity::Critical => 9.0,
        Severity::High => 7.5,
        Severity::Medium => 5.0,
        Severity::Low => 3.0,
        Severity::Info => 1.0,
    });
    let epss_boost = epss.unwrap_or(0.0).clamp(0.0, 1.0) * 5.0;
    let kev_boost = if kev { 5.0 } else { 0.0 };
    let reach = if exercised { 1.0 } else { 0.5 };
    ((base + epss_boost + kev_boost) * reach * 100.0).round() / 100.0
}

fn cvss_to_sev(score: f32) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn deduplicate_matches(raw: Vec<AdvisoryMatch>) -> Vec<AdvisoryMatch> {
    let mut by_key: HashMap<String, AdvisoryMatch> = HashMap::new();
    for m in raw {
        let canonical = m
            .aliases
            .iter()
            .find(|a| a.starts_with("CVE-"))
            .unwrap_or(&m.advisory_id)
            .clone();
        let key = format!("{}:{canonical}", m.dependency_name);
        if let Some(ex) = by_key.get_mut(&key) {
            let mut set: HashSet<String> = ex.aliases.iter().cloned().collect();
            if m.advisory_id != ex.advisory_id {
                set.insert(m.advisory_id.clone());
            }
            set.extend(m.aliases);
            ex.aliases = set.into_iter().collect();
            ex.aliases.sort();
            ex.cisa_kev |= m.cisa_kev;
            if m.priority_score > ex.priority_score {
                ex.priority_score = m.priority_score;
                ex.cvss_score = m.cvss_score.or(ex.cvss_score);
                ex.epss_score = m.epss_score.or(ex.epss_score);
                ex.severity = m.severity;
                ex.vex_status = m.vex_status;
                ex.vex_justification = m.vex_justification;
            }
        } else {
            by_key.insert(key, m);
        }
    }
    let mut out: Vec<AdvisoryMatch> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.priority_score
            .total_cmp(&a.priority_score)
            .then_with(|| a.advisory_id.cmp(&b.advisory_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn offline_matching_ignores_unknown_versions_and_enforces_range() {
        let dir = TempDir::new().unwrap();
        let cache_file = dir.path().join("intel.json");
        let cache = IntelDiskCache {
            advisories: vec![CachedRecord {
                ecosystem: "Maven".into(),
                package_name: "com.squareup.okhttp3:okhttp".into(),
                advisory_id: "CVE-2023-3635".into(),
                source: "OSV".into(),
                severity: Severity::High,
                cvss_score: Some(7.5),
                epss_score: Some(0.25),
                aliases: vec!["GHSA-w33c-445m-f8w7".into()],
                affected_versions: "<4.9.2".into(),
                cwe_ids: vec!["CWE-200".into()],
                cisa_kev: false,
                summary: "OkHttp GzipSource buffer leak".into(),
                references: vec![],
                cached_at: Utc::now(),
            }],
            ..Default::default()
        };
        fs::write(&cache_file, serde_json::to_string(&cache).unwrap()).unwrap();

        let intel = LiveVulnIntel::new(cache_file, true);
        let deps = vec![
            DetectedDependency {
                ecosystem: "Maven".into(),
                name: "com.squareup.okhttp3:okhttp".into(),
                version: Some("4.9.0".into()),
                detection_source: "META-INF".into(),
                purl: "pkg:maven/com.squareup.okhttp3/okhttp@4.9.0".into(),
                exercised: true,
            },
            DetectedDependency {
                ecosystem: "Maven".into(),
                name: "com.squareup.okhttp3:okhttp".into(),
                version: None,
                detection_source: "stack".into(),
                purl: "pkg:maven/com.squareup.okhttp3/okhttp".into(),
                exercised: true,
            },
        ];
        let (matches, _) = intel.match_dependencies(&deps).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].dependency_version, "4.9.0");
        assert_eq!(matches[0].vex_status, "in_triage");
    }

    #[test]
    fn format_osv_ranges_skips_git_and_keeps_unfixed_introduced() {
        let affected = vec![OsvAffected {
            ranges: vec![
                OsvRange {
                    range_type: "GIT".into(),
                    events: vec![OsvEvent {
                        introduced: Some("deadbeef".into()),
                        fixed: Some("cafebabe".into()),
                        last_affected: None,
                    }],
                },
                OsvRange {
                    range_type: "ECOSYSTEM".into(),
                    events: vec![OsvEvent {
                        introduced: Some("2.0.0".into()),
                        fixed: None,
                        last_affected: None,
                    }],
                },
            ],
            versions: vec![],
        }];
        let out = format_osv_ranges(&affected).unwrap();
        assert_eq!(out, ">=2.0.0");
    }
}
