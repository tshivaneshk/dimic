use crate::types::{AnalyzerError, Result};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
struct MethodMapping {
    obf_name: String,
    orig_name: String,
    line_start: Option<u32>,
    line_end: Option<u32>,
}

/// R8 / ProGuard `mapping.txt` retracer for stack frames and class names.
#[derive(Debug, Clone, Default)]
pub struct Retracer {
    class_map: HashMap<String, String>,
    method_map: HashMap<String, Vec<MethodMapping>>,
}

impl Retracer {
    pub fn from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            AnalyzerError::Config(format!("failed reading R8 mapping {}: {e}", path.display()))
        })?;
        Ok(Self::from_str_content(&raw))
    }

    pub fn from_str_content(raw: &str) -> Self {
        let mut out = Self::default();
        let mut current_obf_class: Option<String> = None;

        for raw_line in raw.lines() {
            if raw_line.trim().is_empty() || raw_line.trim_start().starts_with('#') {
                continue;
            }
            if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') {
                let line = raw_line.trim().trim_end_matches(':');
                if let Some((orig, obf)) = line.split_once("->") {
                    let orig_c = orig.trim().to_string();
                    let obf_c = obf.trim().to_string();
                    out.class_map.insert(obf_c.clone(), orig_c);
                    current_obf_class = Some(obf_c);
                }
                continue;
            }

            let Some(ref obf_c) = current_obf_class else {
                continue;
            };
            let trimmed = raw_line.trim();
            let Some((left, obf_member)) = trimmed.split_once("->") else {
                continue;
            };
            let obf_name = obf_member.trim().to_string();
            let left_trim = left.trim();
            if !left_trim.contains('(') {
                continue;
            }

            let (line_start, line_end, sig_part) = parse_line_prefix(left_trim);
            let before_paren = sig_part.split('(').next().unwrap_or("");
            let orig_token = before_paren.split_whitespace().last().unwrap_or("");
            if orig_token.is_empty() {
                continue;
            }
            let orig_name = orig_token
                .rsplit('.')
                .next()
                .unwrap_or(orig_token)
                .to_string();

            out.method_map
                .entry(obf_c.clone())
                .or_default()
                .push(MethodMapping {
                    obf_name,
                    orig_name,
                    line_start,
                    line_end,
                });
        }
        out
    }

    pub fn class_count(&self) -> usize {
        self.class_map.len()
    }

    pub fn retrace_frame(&self, frame: &str) -> (String, bool) {
        let trimmed = frame.trim();
        let (head, tail) = match trimmed.find('(') {
            Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
            None => (trimmed, ""),
        };
        let Some((cls, method)) = head.rsplit_once('.') else {
            return (trimmed.to_string(), false);
        };
        let line_num = extract_line_number(tail);

        let Some(orig_cls) = self.class_map.get(cls).map(String::as_str) else {
            return (trimmed.to_string(), false);
        };

        let mut orig_method = method;
        if let Some(methods) = self.method_map.get(cls) {
            if let Some(ln) = line_num {
                if let Some(m) = methods.iter().find(|m| {
                    m.obf_name == method
                        && match (m.line_start, m.line_end) {
                            (Some(s), Some(e)) => ln >= s && ln <= e,
                            (Some(s), None) => ln == s,
                            _ => false,
                        }
                }) {
                    orig_method = m.orig_name.as_str();
                } else if let Some(m) = methods.iter().find(|m| m.obf_name == method) {
                    orig_method = m.orig_name.as_str();
                }
            } else if let Some(m) = methods.iter().find(|m| m.obf_name == method) {
                orig_method = m.orig_name.as_str();
            }
        }

        (format!("{orig_cls}.{orig_method}{tail}"), true)
    }

    pub fn retrace_stack(&self, stack: &str) -> (String, usize) {
        if self.class_map.is_empty() {
            return (stack.to_string(), 0);
        }
        let mut count = 0usize;
        let frames: Vec<String> = stack
            .split('|')
            .map(|part| {
                let (out, changed) = self.retrace_frame(part);
                if changed {
                    count += 1;
                }
                out
            })
            .collect();
        (frames.join(" | "), count)
    }
}

fn parse_line_prefix(s: &str) -> (Option<u32>, Option<u32>, &str) {
    let parts: Vec<&str> = s.splitn(3, ':').collect();
    if parts.len() == 3 {
        if let (Ok(a), Ok(b)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
            let sig = parts[2].split(':').next().unwrap_or(parts[2]);
            return (Some(a), Some(b), sig);
        }
    }
    let parts2: Vec<&str> = s.splitn(2, ':').collect();
    if parts2.len() == 2 {
        if let Ok(a) = parts2[0].parse::<u32>() {
            return (Some(a), Some(a), parts2[1]);
        }
    }
    (None, None, s)
}

fn extract_line_number(tail: &str) -> Option<u32> {
    static LINE_RE: OnceLock<Regex> = OnceLock::new();
    let re = LINE_RE.get_or_init(|| Regex::new(r":(\d+)\)").expect("line regex"));
    re.captures(tail).and_then(|c| c[1].parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retraces_obfuscated_class_and_method() {
        let mapping = "\
com.example.NetHelper -> a.b.c:
    10:25:void sendSecret(java.lang.String) -> a
";
        let retracer = Retracer::from_str_content(mapping);
        let (out, n) = retracer.retrace_stack("a.b.c.a(SourceFile:15) | android.os.Handler.run");
        assert_eq!(n, 1);
        assert!(out.starts_with("com.example.NetHelper.sendSecret(SourceFile:15)"));
    }
}
