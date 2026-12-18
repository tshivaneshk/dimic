use crate::adb::{AdbClient, RootMode};
use crate::types::{AnalyzerError, Result};
use crate::vuln_intel::build_http_agent;
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

const EMBEDDED_JAVA_BRIDGE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/java.js.gz"));
const EMBEDDED_OBSERVE_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/observe.js.gz"));
const FALLBACK_FRIDA_VERSION: &str = "17.27.4";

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

pub fn resolve_frida_version(explicit: Option<&str>) -> String {
    if let Some(v) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return v.trim_start_matches('v').to_string();
    }
    if let Ok(out) = Command::new("frida")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
    {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    if let Ok(resp) = build_http_agent(8)
        .get("https://api.github.com/repos/frida/frida/releases/latest")
        .call()
    {
        if let Ok(rel) = resp.into_body().read_json::<GhRelease>() {
            let v = rel.tag_name.trim().trim_start_matches('v').to_string();
            if !v.is_empty() {
                return v;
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
    fs::create_dir_all(cache_dir)?;
    let bin_name = format!("frida-inject-{frida_version}-android-{arch}");
    let local_bin = cache_dir.join(&bin_name);
    if !local_bin.exists() {
        download_and_extract_frida_inject(frida_version, arch, &local_bin)?;
    }

    let remote_path = format!("/data/local/tmp/ada-inject-{frida_version}-{arch}");
    let ver_check = adb
        .run_root(serial, root, &format!("test -x {remote_path} && echo OK"))
        .unwrap_or_default();
    if !ver_check.contains("OK") {
        let local_str = local_bin.to_string_lossy().to_string();
        adb.run(Some(serial), &["push", &local_str, &remote_path])?;
        adb.run_root(serial, root, &format!("chmod 755 {remote_path}"))?;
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
    lzma_rs::xz_decompress(&mut cursor, &mut raw_elf)
        .map_err(|e| AnalyzerError::Config(format!("failed decompressing {url}: {e}")))?;
    if !raw_elf.starts_with(b"\x7fELF") {
        return Err(AnalyzerError::Integrity(format!(
            "downloaded frida-inject asset for {arch} is not a valid ELF executable"
        )));
    }

    let tmp = dst.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&raw_elf)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dst)?;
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
    reader_thread: Option<std::thread::JoinHandle<()>>,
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
        adb.run(Some(&serial), &["push", &local_str, &remote_script])?;
        let _ = fs::remove_file(&local_script);

        let inner_cmd = format!("{remote_inject} -p {pid} -s {remote_script}");
        let escaped = inner_cmd.replace('\'', "'\\''");
        let shell_cmd = match root {
            RootMode::DirectRoot => inner_cmd,
            RootMode::SuZero => format!("su 0 sh -c '{escaped}'"),
            RootMode::SuDashC => format!("su -c '{escaped}'"),
        };

        let mut child = adb.spawn_shell(&serial, &shell_cmd)?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AnalyzerError::Adb("missing stdout from frida-inject child".into()))?;
        let stderr = child.stderr.take();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let tx_err = tx.clone();

        if let Some(err_pipe) = stderr {
            std::thread::spawn(move || {
                let reader = BufReader::new(err_pipe);
                for line in reader.lines().map_while(|r| r.ok()) {
                    if !line.trim().is_empty() {
                        let _ =
                            tx_err.try_send(StreamMsg::LogLine(format!("[frida-inject] {line}")));
                    }
                }
            });
        }

        let reader_thread = std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(|r| r.ok()) {
                if stop_clone.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(json_part) = line.strip_prefix("@@ADA@@") {
                    let _ = tx.send(StreamMsg::EventJson(json_part.to_string()));
                } else if !line.trim().is_empty() {
                    let _ = tx.try_send(StreamMsg::LogLine(line));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = tx.send(StreamMsg::ProcessExited);
        });

        Ok(Self {
            adb,
            serial,
            root,
            remote_script,
            remote_inject,
            stop,
            reader_thread: Some(reader_thread),
        })
    }

    pub fn stop_and_cleanup(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let bin_base = Path::new(&self.remote_inject)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ada-inject");
        let _ = self.adb.run_root(
            &self.serial,
            self.root,
            &format!("pkill -f {bin_base}; rm -f {}", self.remote_script),
        );
        if let Some(h) = self.reader_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ActiveInjection {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.adb.run_root(
            &self.serial,
            self.root,
            &format!("rm -f {}", self.remote_script),
        );
    }
}
