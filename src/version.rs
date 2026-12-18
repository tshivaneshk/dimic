use crate::types::{AnalyzerError, Result, Severity};
use std::cmp::Ordering;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ComparableVersion {
    items: Vec<VersionItem>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum VersionItem {
    Num(u64),
    Qualifier(i32, String),
}

impl ComparableVersion {
    pub fn parse(raw: &str) -> Self {
        let cleaned = raw
            .trim()
            .trim_start_matches('v')
            .trim_start_matches('V')
            .split('+')
            .next()
            .unwrap_or("")
            .trim();
        let mut items = Vec::new();
        let mut buf = String::new();
        let mut in_digits: Option<bool> = None;

        let flush = |buf: &mut String, items: &mut Vec<VersionItem>| {
            if buf.is_empty() {
                return;
            }
            if let Ok(n) = buf.parse::<u64>() {
                items.push(VersionItem::Num(n));
            } else {
                let q = buf.to_ascii_lowercase();
                let rank = match q.as_str() {
                    "alpha" | "a" => 1,
                    "beta" | "b" => 2,
                    "milestone" | "m" => 3,
                    "rc" | "cr" => 4,
                    "snapshot" | "dev" => 5,
                    "" | "ga" | "final" | "release" => 6,
                    "sp" => 7,
                    _ => 0,
                };
                items.push(VersionItem::Qualifier(rank, q));
            }
            buf.clear();
        };

        for ch in cleaned.chars() {
            if matches!(ch, '.' | '-' | '_') {
                flush(&mut buf, &mut items);
                in_digits = None;
            } else if ch.is_ascii_digit() {
                if in_digits == Some(false) {
                    flush(&mut buf, &mut items);
                }
                in_digits = Some(true);
                buf.push(ch);
            } else if ch.is_ascii_alphanumeric() {
                if in_digits == Some(true) {
                    flush(&mut buf, &mut items);
                }
                in_digits = Some(false);
                buf.push(ch.to_ascii_lowercase());
            }
        }
        flush(&mut buf, &mut items);
        while matches!(items.last(), Some(VersionItem::Num(0))) {
            items.pop();
        }
        Self { items }
    }
}

impl Ord for ComparableVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.items.len().max(other.items.len());
        for idx in 0..len {
            let ord = match (self.items.get(idx), other.items.get(idx)) {
                (None, None) => Ordering::Equal,
                (Some(VersionItem::Num(n)), None) => n.cmp(&0),
                (None, Some(VersionItem::Num(n))) => 0.cmp(n),
                (Some(VersionItem::Qualifier(r, _)), None) => r.cmp(&6),
                (None, Some(VersionItem::Qualifier(r, _))) => 6.cmp(r),
                (Some(VersionItem::Num(x)), Some(VersionItem::Num(y))) => x.cmp(y),
                (Some(VersionItem::Num(_)), Some(VersionItem::Qualifier(r, _))) => {
                    if *r >= 7 {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    }
                }
                (Some(VersionItem::Qualifier(r, _)), Some(VersionItem::Num(_))) => {
                    if *r >= 7 {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    }
                }
                (Some(VersionItem::Qualifier(r1, s1)), Some(VersionItem::Qualifier(r2, s2))) => {
                    r1.cmp(r2).then_with(|| s1.cmp(s2))
                }
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for ComparableVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn version_in_range(observed: &str, range_spec: &str) -> bool {
    let spec = range_spec.trim();
    if spec.is_empty() || observed.trim().is_empty() {
        return false;
    }
    if spec == "*" {
        return true;
    }
    let obs = ComparableVersion::parse(observed);
    spec.split("||")
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .any(|branch| {
            if !branch.contains(',')
                && branch.contains("..")
                && !branch.starts_with('<')
                && !branch.starts_with('>')
            {
                if let Some((lo, hi)) = branch.split_once("..") {
                    return obs >= ComparableVersion::parse(lo)
                        && obs <= ComparableVersion::parse(hi);
                }
            }
            branch
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .all(|c| {
                    if c == "*" {
                        true
                    } else if let Some((lo, hi)) = c.split_once("..") {
                        obs >= ComparableVersion::parse(lo) && obs <= ComparableVersion::parse(hi)
                    } else if let Some(v) = c.strip_prefix("<=") {
                        obs <= ComparableVersion::parse(v)
                    } else if let Some(v) = c.strip_prefix(">=") {
                        obs >= ComparableVersion::parse(v)
                    } else if let Some(v) = c.strip_prefix('<') {
                        obs < ComparableVersion::parse(v)
                    } else if let Some(v) = c.strip_prefix('>') {
                        obs > ComparableVersion::parse(v)
                    } else if let Some(v) = c.strip_prefix("==").or_else(|| c.strip_prefix('=')) {
                        obs == ComparableVersion::parse(v)
                    } else {
                        obs == ComparableVersion::parse(c)
                    }
                })
        })
}

pub fn calculate_cvss_v31(vector: &str) -> Result<(f32, Severity)> {
    let trimmed = vector.trim();
    if !trimmed.starts_with("CVSS:3.1/") && !trimmed.starts_with("CVSS:3.0/") {
        return Err(AnalyzerError::Validation(format!(
            "bad CVSS prefix: {vector}"
        )));
    }
    let (mut av, mut ac, mut pr, mut ui, mut s, mut c, mut i, mut a) =
        (None, None, None, None, None, None, None, None);
    for seg in trimmed.split('/').skip(1) {
        if let Some((k, v)) = seg.split_once(':') {
            match k {
                "AV" => av = Some(v),
                "AC" => ac = Some(v),
                "PR" => pr = Some(v),
                "UI" => ui = Some(v),
                "S" => s = Some(v),
                "C" => c = Some(v),
                "I" => i = Some(v),
                "A" => a = Some(v),
                _ => {}
            }
        }
    }
    let av_w = match av {
        Some("N") => 0.85,
        Some("A") => 0.62,
        Some("L") => 0.55,
        Some("P") => 0.20,
        _ => return Err(AnalyzerError::Validation("invalid CVSS AV".into())),
    };
    let ac_w = match ac {
        Some("L") => 0.77,
        Some("H") => 0.44,
        _ => return Err(AnalyzerError::Validation("invalid CVSS AC".into())),
    };
    let changed = match s {
        Some("U") => false,
        Some("C") => true,
        _ => return Err(AnalyzerError::Validation("invalid CVSS S".into())),
    };
    let pr_w = match (pr, changed) {
        (Some("N"), _) => 0.85,
        (Some("L"), false) => 0.62,
        (Some("L"), true) => 0.68,
        (Some("H"), false) => 0.27,
        (Some("H"), true) => 0.50,
        _ => return Err(AnalyzerError::Validation("invalid CVSS PR".into())),
    };
    let ui_w = match ui {
        Some("N") => 0.85,
        Some("R") => 0.62,
        _ => return Err(AnalyzerError::Validation("invalid CVSS UI".into())),
    };
    let cia = |v| match v {
        Some("N") => Ok(0.0),
        Some("L") => Ok(0.22),
        Some("H") => Ok(0.56),
        _ => Err(AnalyzerError::Validation("invalid CVSS CIA".into())),
    };
    let iss: f64 = 1.0 - ((1.0 - cia(c)?) * (1.0 - cia(i)?) * (1.0 - cia(a)?));
    let impact: f64 = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let base = if impact <= 0.0 {
        0.0
    } else {
        let exp: f64 = 8.22 * av_w * ac_w * pr_w * ui_w;
        let raw: f64 = if changed {
            1.08 * (impact + exp)
        } else {
            impact + exp
        };
        ((raw.min(10.0) * 10.0).ceil() / 10.0) as f32
    };
    let sev = if base >= 9.0 {
        Severity::Critical
    } else if base >= 7.0 {
        Severity::High
    } else if base >= 4.0 {
        Severity::Medium
    } else if base > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    };
    Ok((base, sev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_maven_versions_and_ranges() {
        assert!(ComparableVersion::parse("1.10.0") > ComparableVersion::parse("1.2.0"));
        assert!(ComparableVersion::parse("18.0.0-beta.1") < ComparableVersion::parse("18.0.0"));
        assert!(version_in_range("4.9.1", "<4.9.2"));
        assert!(!version_in_range("4.12.0", "<4.9.2"));
        assert!(version_in_range("4.10.0", ">=4.9.0,<4.12.0"));
    }

    #[test]
    fn computes_cvss_scores() {
        let (s, sev) = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert!((s - 9.8).abs() < 0.05);
        assert_eq!(sev, Severity::Critical);
    }
}
