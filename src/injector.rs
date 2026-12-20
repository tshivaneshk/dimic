use crate::adb::{sh_quote, AdbClient, RootMode};
use crate::types::{AnalyzerError, Result};
use crate::vuln_intel::build_http_agent;
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

const EMBEDDED_JAVA_BRIDGE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/java.js.gz"));
const EMBEDDED_OBSERVE_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/observe.js.gz"));
const FALLBACK_FRIDA_VERSION: &str = "17.27.4";
const MAX_EVENT_LINE_BYTES: usize = 1024 * 1024;
const MAX_DECOMPRESSED_INJECT_BYTES: u64 = 250 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum StreamMsg {
    EventJson(String),
    LogLine(String),
    ProcessExited,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
}

pub fn build_agent_script(session_id: &str, lab_unpin: bool, stack_traces: bool) -> Result<String> {
    let java_src = decompress_gz_to_string(EMBEDDED_JAVA_BRIDGE_GZ)?;
    let observe_src = decompress_gz_to_string(EMBEDDED_OBSERVE_JS_GZ)?;
    let cfg = serde_json::json!({
        "sessionId": session_id,
        "labUnpin": lab_unpin,
        "stackTraces": stack_traces,
        "outputMode": "jsonl",
    });
    Ok(format!(
        "if (typeof globalThis.Java === 'undefined') {{\n{java_src}\nif (typeof bridge !== 'undefined') {{ globalThis.Java = bridge; }}\n}}\nglobalThis.__ADA_CONFIG__ = {cfg};\n{observe_src}\n"
    ))
}

fn decompress_gz_to_string(bytes: &[u8]) -> Result<String> {
    let mut dec = GzDecoder::new(bytes);
    let mut out = String::new();
    dec.read_to_string(&mut out)?;
    Ok(out)
}

pub fn is_valid_frida_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

pub fn resolve_frida_version(explicit: Option<&str>) -> String {
    if let Some(v) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = v.trim_start_matches('v');
        if is_valid_frida_version(clean) {
            return clean.to_string();
        }
        eprintln!("[WARN] Ignoring invalid explicit frida version '{v}'; using pinned {FALLBACK_FRIDA_VERSION}");
        return FALLBACK_FRIDA_VERSION.to_string();
    }
    if let Ok(out) = Command::new("frida")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
    {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let clean = v.trim_start_matches('v');
            if is_valid_frida_version(clean) {
                return clean.to_string();
            }
        }
    }
    FALLBACK_FRIDA_VERSION.to_string()
}

pub fn resolve_frida_version_allow_latest(explicit: Option<&str>, allow_latest: bool) -> String {
    if !allow_latest || explicit.is_some() {
        return resolve_frida_version(explicit);
    }
    if let Ok(resp) = build_http_agent(8)
        .get("https://api.github.com/repos/frida/frida/releases/latest")
        .call()
    {
        if let Ok(rel) = resp.into_body().read_json::<GhRelease>() {
            let v = rel.tag_name.trim().trim_start_matches('v');
            if is_valid_frida_version(v) {
                return v.to_string();
            }
        }
    }
    FALLBACK_FRIDA_VERSION.to_string()
}

pub fn ensure_frida_inject_on_device(
    adb: &AdbClient,
    serial: &str,
    root: RootMode,
    arch: &str,
    cache_dir: &Path,
    frida_version: &str,
) -> Result<String> {
    if !is_valid_frida_version(frida_version) {
        return Err(AnalyzerError::Validation(format!(
            "invalid frida version '{frida_version}'"
        )));
    }
    if !matches!(arch, "arm" | "arm64" | "x86" | "x86_64") {
        return Err(AnalyzerError::Validation(format!(
            "unsupported frida architecture '{arch}'"
        )));
    }
    fs::create_dir_all(cache_dir)?;
    let bin_name = format!("frida-inject-{frida_version}-android-{arch}");
    let local_bin = cache_dir.join(&bin_name);
    if !local_bin.exists() {
        download_and_extract_frida_inject(frida_version, arch, &local_bin)?;
    }
    let expected_sha = crate::storage::sha256_file(&local_bin)?;

    let remote_path = format!("/data/local/tmp/ada-inject-{frida_version}-{arch}");
    let remote_q = sh_quote(&remote_path);
    let ver_check = adb
        .run_root(
            serial,
            root,
            &format!("test -x {remote_q} && sha256sum {remote_q} 2>/dev/null || true"),
        )
        .unwrap_or_default();
    let remote_sha = ver_check.split_whitespace().next().unwrap_or("");
    if remote_sha != expected_sha {
        let local_str = local_bin.to_string_lossy().to_string();
        adb.run(Some(serial), &["push", &local_str, &remote_path])?;
        adb.run_root(serial, root, &format!("chmod 700 {remote_q}"))?;
    }
    Ok(remote_path)
}

fn download_and_extract_frida_inject(version: &str, arch: &str, dst: &Path) -> Result<()> {
    let url = format!(
        "https://github.com/frida/frida/releases/download/{version}/frida-inject-{version}-android-{arch}.xz"
    );
    eprintln!("[INFO] Downloading {url} ...");
    let agent = build_http_agent(90);
    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| AnalyzerError::Http(format!("failed downloading {url}: {e}")))?;

    let mut xz_bytes = Vec::new();
    resp.into_body()
        .into_reader()
        .take(80 * 1024 * 1024)
        .read_to_end(&mut xz_bytes)?;

    let mut cursor = Cursor::new(&xz_bytes);
    let mut raw_elf = Vec::new();
    struct LimitedWriter<'a> {
        inner: &'a mut Vec<u8>,
        max: u64,
    }
    impl Write for LimitedWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.inner.len() as u64 + buf.len() as u64 > self.max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "decompressed frida-inject exceeds safety limit",
                ));
            }
            self.inner.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    lzma_rs::xz_decompress(
        &mut cursor,
        &mut LimitedWriter {
            inner: &mut raw_elf,
            max: MAX_DECOMPRESSED_INJECT_BYTES,
        },
    )
    .map_err(|e| AnalyzerError::Config(format!("failed decompressing {url}: {e}")))?;
    if !raw_elf.starts_with(b"\x7fELF") {
        return Err(AnalyzerError::Integrity(format!(
            "downloaded frida-inject asset for {arch} is not a valid ELF executable"
        )));
    }

    let tmp = dst.with_extension("tmp");
    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(&raw_elf)?;
        f.sync_all()?;
        fs::rename(&tmp, dst)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    eprintln!(
        "[OK] Cached frida-inject ({} bytes) -> {}",
        raw_elf.len(),
        dst.display()
    );
    Ok(())
}

pub struct ActiveInjection {
    adb: AdbClient,
    serial: String,
    root: RootMode,
    remote_script: String,
    remote_inject: String,
    stop: Arc<AtomicBool>,
    cleaned: bool,
    dropped: Arc<AtomicU64>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
}

impl ActiveInjection {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        adb: AdbClient,
        serial: String,
        root: RootMode,
        remote_inject: String,
        pid: u32,
        session_id: &str,
        script_source: &str,
        tx: SyncSender<StreamMsg>,
    ) -> Result<Self> {
        let local_script = std::env::temp_dir().join(format!("ada-agent-{session_id}.js"));
        fs::write(&local_script, script_source.as_bytes())?;
        let remote_script = format!("/data/local/tmp/ada-agent-{session_id}.js");
        let local_str = local_script.to_string_lossy().to_string();
        let push_res = adb.run(Some(&serial), &["push", &local_str, &remote_script]);
        let _ = fs::remove_file(&local_script);
        push_res?;
        let _ = adb.run_root(
            &serial,
            root,
            &format!("chmod 600 {}", sh_quote(&remote_script)),
        );

        let inner_cmd = format!(
            "{} -p {pid} -s {}",
            sh_quote(&remote_inject),
            sh_quote(&remote_script)
        );
        let shell_cmd = root.wrap(&inner_cmd);

        let mut child = adb.spawn_shell(&serial, &shell_cmd)?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AnalyzerError::Adb("missing stdout from frida-inject child".into()))?;
        let stderr = child.stderr.take();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_err = Arc::clone(&dropped);
        let dropped_out = Arc::clone(&dropped);
        let tx_err = tx.clone();

        let stderr_thread = stderr.map(|err_pipe| {
            std::thread::spawn(move || {
                let mut reader = BufReader::new(err_pipe);
                let mut buf = Vec::new();
                while let Ok(n) = read_line_capped(&mut reader, &mut buf, MAX_EVENT_LINE_BYTES) {
                    if n == 0 {
                        break;
                    }
                    let line = String::from_utf8_lossy(&buf);
                    let trimmed = line.trim();
                    if !trimmed.is_empty()
                        && tx_err
                            .try_send(StreamMsg::LogLine(format!("[frida-inject] {trimmed}")))
                            .is_err()
                    {
                        dropped_err.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        });

        let reader_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            while let Ok(n) = read_line_capped(&mut reader, &mut buf, MAX_EVENT_LINE_BYTES) {
                if n == 0 || stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                let line = line.trim_end_matches(&['\r', '\n'][..]);
                if let Some(json_part) = line.strip_prefix("@@ADA@@") {
                    if tx
                        .try_send(StreamMsg::EventJson(json_part.to_string()))
                        .is_err()
                    {
                        dropped_out.fetch_add(1, Ordering::Relaxed);
                    }
                } else if !line.trim().is_empty()
                    && tx.try_send(StreamMsg::LogLine(line.to_string())).is_err()
                {
                    dropped_out.fetch_add(1, Ordering::Relaxed);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = tx.try_send(StreamMsg::ProcessExited);
        });

        Ok(Self {
            adb,
            serial,
            root,
            remote_script,
            remote_inject,
            stop,
            cleaned: false,
            dropped,
            reader_thread: Some(reader_thread),
            stderr_thread,
        })
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn cleanup_inner(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        self.stop.store(true, Ordering::Relaxed);
        let script_q = sh_quote(&self.remote_script);
        let bin_base = Path::new(&self.remote_inject)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ada-inject");
        let pattern_q = sh_quote(&format!("{bin_base}.*{}", self.remote_script));
        let _ = self.adb.run_root(
            &self.serial,
            self.root,
            &format!("pkill -f {pattern_q} 2>/dev/null || true; rm -f {script_q}"),
        );
        if let Some(h) = self.reader_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_thread.take() {
            let _ = h.join();
        }
    }

    pub fn stop_and_cleanup(mut self) -> u64 {
        self.cleanup_inner();
        self.dropped.load(Ordering::Relaxed)
    }
}

fn read_line_capped<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            let keep = take.min(cap.saturating_sub(buf.len()));
            buf.extend_from_slice(&available[..keep]);
            reader.consume(take);
            total += take;
            return Ok(total);
        } else {
            let len = available.len();
            let keep = len.min(cap.saturating_sub(buf.len()));
            buf.extend_from_slice(&available[..keep]);
            reader.consume(len);
            total += len;
        }
    }
}

impl Drop for ActiveInjection {
    fn drop(&mut self) {
        self.cleanup_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_frida_version_strictly() {
        assert!(is_valid_frida_version("17.27.4"));
        assert!(!is_valid_frida_version("17.27"));
        assert!(!is_valid_frida_version("17.27.4;id"));
        assert!(!is_valid_frida_version("../17.27.4"));
        assert!(!is_valid_frida_version("latest"));
    }

    #[test]
    fn read_line_capped_limits_buffer_size() {
        let long = format!("{}\nnext\n", "a".repeat(200));
        let mut reader = BufReader::new(long.as_bytes());
        let mut buf = Vec::new();
        let n = read_line_capped(&mut reader, &mut buf, 64).unwrap();
        assert_eq!(n, 201);
        assert_eq!(buf.len(), 64);
        let n2 = read_line_capped(&mut reader, &mut buf, 64).unwrap();
        assert_eq!(n2, 5);
        assert_eq!(&buf, b"next\n");
    }
}
