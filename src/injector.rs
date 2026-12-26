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

const EMBEDDED_OBSERVE_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/observe.js.gz"));
const FALLBACK_FRIDA_VERSION: &str = "17.27.4";
const MAX_EVENT_LINE_BYTES: usize = 1024 * 1024;
const MAX_DECOMPRESSED_INJECT_BYTES: u64 = 250 * 1024 * 1024;

/// Pinned official GitHub release SHA-256 digests for `frida-inject-<version>-android-<arch>.xz`.
fn pinned_frida_inject_xz_sha256(version: &str, arch: &str) -> Option<&'static str> {
    match (version, arch) {
        ("17.27.4", "arm") => {
            Some("d554e94518ff208c070de923f8c0d6c60f838ec5c9f10b0eed85593f4accc3f3")
        }
        ("17.27.4", "arm64") => {
            Some("2eab2e85e5634398e71e2d9c8d80228a96f638115e5f8ed83e6a77ec2b8379ad")
        }
        ("17.27.4", "x86") => {
            Some("bad70e3575addb91b23188a381ff8c5cfc16e5351c5892e1ab54854588709404")
        }
        ("17.27.4", "x86_64") => {
            Some("8ec9a766436d8f0140d7c4d74114274fce4c43aa99b679bfb1a9d84cf1a909f6")
        }
        _ => None,
    }
}

/// Pinned decompressed ELF SHA-256 digests for `frida-inject-<version>-android-<arch>`.
fn pinned_frida_inject_elf_sha256(version: &str, arch: &str) -> Option<&'static str> {
    match (version, arch) {
        ("17.27.4", "x86_64") => {
            Some("2391704c03508d82704afa0a1cd874baf3b08bc98dd7448034af3c11c7f564fa")
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub enum StreamMsg {
    EventJson(String),
    LogLine(String),
    ProcessExited { pid: u32 },
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
}

pub fn build_agent_script(session_id: &str, lab_unpin: bool, stack_traces: bool) -> Result<String> {
    let observe_src = decompress_gz_to_string(EMBEDDED_OBSERVE_JS_GZ)?;
    // New observe.js bundles frida-java-bridge internally and consumes these config keys.
    let cfg = serde_json::json!({
        "sessionId": session_id,
        "outputMode": "jsonl",
        "activeProbes": true,
        "nativeHooks": true,
        "hookLibcWrite": true,
        "logAll": false,
        "maxStackDepth": if stack_traces { 24 } else { 0 },
        "dedupeFirstN": 5,
        "dedupeCooldownMs": 3000,
        "flushIntervalMs": 5000,
        "labUnpin": lab_unpin,
    });
    Ok(format!(
        "globalThis.__ADA_CONFIG__ = {cfg};\n{observe_src}\n"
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
    let sidecar_sha = cache_dir.join(format!("{bin_name}.sha256"));
    let pinned_xz = pinned_frida_inject_xz_sha256(frida_version, arch);
    let pinned_elf = pinned_frida_inject_elf_sha256(frida_version, arch);

    if pinned_xz.is_none() && pinned_elf.is_none() {
        return Err(AnalyzerError::Integrity(format!(
            "refusing unpinned frida-inject version '{frida_version}' for arch '{arch}' (pinned: {FALLBACK_FRIDA_VERSION})"
        )));
    }

    if !local_bin.exists() {
        download_and_extract_frida_inject(frida_version, arch, &local_bin, pinned_xz, pinned_elf)?;
    }
    let expected_sha = crate::storage::sha256_file(&local_bin)?;
    if let Some(pinned) = pinned_elf {
        if expected_sha != pinned {
            return Err(AnalyzerError::Integrity(format!(
                "cached frida-inject ELF SHA-256 mismatch for {bin_name}: expected {pinned}, got {expected_sha}"
            )));
        }
    } else if sidecar_sha.is_file() {
        let recorded = fs::read_to_string(&sidecar_sha)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if recorded.len() == 64 && recorded != expected_sha {
            return Err(AnalyzerError::Integrity(format!(
                "cached frida-inject SHA-256 mismatch against verified sidecar for {bin_name}: expected {recorded}, got {expected_sha}"
            )));
        }
    } else {
        // Record sidecar only after verifying ELF magic when no embedded ELF digest exists yet.
        let mut header = [0u8; 4];
        let ok_elf = File::open(&local_bin)
            .and_then(|mut f| f.read_exact(&mut header))
            .is_ok()
            && header == *b"\x7fELF";
        if !ok_elf {
            return Err(AnalyzerError::Integrity(format!(
                "cached frida-inject {bin_name} is not a valid ELF executable"
            )));
        }
        let _ = fs::write(&sidecar_sha, format!("{expected_sha}\n"));
    }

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

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn download_and_extract_frida_inject(
    version: &str,
    arch: &str,
    dst: &Path,
    expected_xz_sha256: Option<&str>,
    expected_elf_sha256: Option<&str>,
) -> Result<()> {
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

    if let Some(exp_xz) = expected_xz_sha256 {
        let actual_xz = sha256_bytes_hex(&xz_bytes);
        if actual_xz != exp_xz {
            return Err(AnalyzerError::Integrity(format!(
                "downloaded frida-inject archive SHA-256 mismatch for {arch}: expected {exp_xz}, got {actual_xz}"
            )));
        }
    }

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
    let elf_sha = sha256_bytes_hex(&raw_elf);
    if let Some(exp_elf) = expected_elf_sha256 {
        if elf_sha != exp_elf {
            return Err(AnalyzerError::Integrity(format!(
                "decompressed frida-inject ELF SHA-256 mismatch for {arch}: expected {exp_elf}, got {elf_sha}"
            )));
        }
    }

    let tmp = dst.with_extension("tmp");
    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(&raw_elf)?;
        f.sync_all()?;
        fs::rename(&tmp, dst)?;
        let sidecar = dst.with_file_name(format!(
            "{}.sha256",
            dst.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("frida-inject")
        ));
        let _ = fs::write(sidecar, format!("{elf_sha}\n"));
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    eprintln!(
        "[OK] Cached verified frida-inject ({} bytes, sha256={}) -> {}",
        raw_elf.len(),
        elf_sha,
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
    exited: Arc<AtomicBool>,
    cleaned: bool,
    dropped_events: Arc<AtomicU64>,
    dropped_logs: Arc<AtomicU64>,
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
        let inner_cmd = format!("{} -p {pid} -s", sh_quote(&remote_inject),);
        Self::start_with_mode(
            adb,
            serial,
            root,
            remote_inject,
            pid,
            session_id,
            script_source,
            tx,
            Some(inner_cmd),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_spawn(
        adb: AdbClient,
        serial: String,
        root: RootMode,
        remote_inject: String,
        package: &str,
        session_id: &str,
        script_source: &str,
        tx: SyncSender<StreamMsg>,
    ) -> Result<Self> {
        crate::adb::validate_package(package)?;
        let inner_cmd = format!("{} -f {} -s", sh_quote(&remote_inject), sh_quote(package),);
        Self::start_with_mode(
            adb,
            serial,
            root,
            remote_inject,
            0,
            session_id,
            script_source,
            tx,
            Some(inner_cmd),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_mode(
        adb: AdbClient,
        serial: String,
        root: RootMode,
        remote_inject: String,
        pid: u32,
        session_id: &str,
        script_source: &str,
        tx: SyncSender<StreamMsg>,
        cmd_prefix: Option<String>,
    ) -> Result<Self> {
        let local_script = std::env::temp_dir().join(format!("ada-agent-{session_id}-{pid}.js"));
        fs::write(&local_script, script_source.as_bytes())?;
        let remote_script = format!("/data/local/tmp/ada-agent-{session_id}-{pid}.js");
        let local_str = local_script.to_string_lossy().to_string();
        let push_res = adb.run(Some(&serial), &["push", &local_str, &remote_script]);
        let _ = fs::remove_file(&local_script);
        push_res?;
        let _ = adb.run_root(
            &serial,
            root,
            &format!("chmod 600 {}", sh_quote(&remote_script)),
        );

        let prefix =
            cmd_prefix.unwrap_or_else(|| format!("{} -p {pid} -s", sh_quote(&remote_inject)));
        let inner_cmd = format!("{prefix} {}", sh_quote(&remote_script));
        let shell_cmd = root.wrap(&inner_cmd);

        let mut child = match adb.spawn_shell(&serial, &shell_cmd) {
            Ok(c) => c,
            Err(e) => {
                let _ = adb.run_root(
                    &serial,
                    root,
                    &format!("rm -f {}", sh_quote(&remote_script)),
                );
                return Err(e);
            }
        };
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = adb.run_root(
                    &serial,
                    root,
                    &format!("rm -f {}", sh_quote(&remote_script)),
                );
                return Err(AnalyzerError::Adb(
                    "missing stdout from frida-inject child".into(),
                ));
            }
        };
        let stderr = child.stderr.take();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let exited = Arc::new(AtomicBool::new(false));
        let exited_clone = Arc::clone(&exited);
        let dropped_events = Arc::new(AtomicU64::new(0));
        let dropped_logs = Arc::new(AtomicU64::new(0));
        let dropped_err = Arc::clone(&dropped_logs);
        let dropped_out_ev = Arc::clone(&dropped_events);
        let dropped_out_log = Arc::clone(&dropped_logs);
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
                        dropped_out_ev.fetch_add(1, Ordering::Relaxed);
                    }
                } else if !line.trim().is_empty()
                    && tx.try_send(StreamMsg::LogLine(line.to_string())).is_err()
                {
                    dropped_out_log.fetch_add(1, Ordering::Relaxed);
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            exited_clone.store(true, Ordering::Relaxed);
            // Retry briefly so ProcessExited is not silently lost on a full channel.
            let msg = StreamMsg::ProcessExited { pid };
            if tx.try_send(msg.clone()).is_err() {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let _ = tx.try_send(msg);
            }
        });

        Ok(Self {
            adb,
            serial,
            root,
            remote_script,
            remote_inject,
            stop,
            exited,
            cleaned: false,
            dropped_events,
            dropped_logs,
            reader_thread: Some(reader_thread),
            stderr_thread,
        })
    }

    pub fn has_exited(&self) -> bool {
        self.exited.load(Ordering::Relaxed)
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    pub fn dropped_logs_count(&self) -> u64 {
        self.dropped_logs.load(Ordering::Relaxed)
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
        // Use bracket trick `[a]da-inject` so pkill -f never matches its own `sh -c` parent.
        let bracketed = if let Some(first) = bin_base.chars().next() {
            format!("[{first}]{}", &bin_base[first.len_utf8()..])
        } else {
            "[a]da-inject".to_string()
        };
        let pattern_q = sh_quote(&format!("{bracketed}.*{}", self.remote_script));
        let _ = self.adb.run_root(
            &self.serial,
            self.root,
            &format!("rm -f {script_q}; pkill -f {pattern_q} 2>/dev/null || true"),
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
        self.dropped_events.load(Ordering::Relaxed)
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

    #[test]
    fn build_agent_script_uses_observe_config_without_double_bridge() {
        let script = build_agent_script("sess-test-1", false, true).unwrap();
        assert!(script.starts_with("globalThis.__ADA_CONFIG__ = {"));
        assert!(script.contains("\"sessionId\":\"sess-test-1\""));
        assert!(script.contains("\"outputMode\":\"jsonl\""));
        assert!(script.contains("\"maxStackDepth\":24"));
        assert!(script.contains("\"activeProbes\":true"));
        assert!(script.contains("\"nativeHooks\":true"));
        assert!(!script.contains("if (typeof globalThis.Java === 'undefined')"));

        let no_stack = build_agent_script("sess-test-2", false, false).unwrap();
        assert!(no_stack.contains("\"maxStackDepth\":0"));
    }
}
