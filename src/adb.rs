use crate::types::{AnalyzerError, DeviceInfo, Result};
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMode {
    DirectRoot,
    SuZero,
    SuDashC,
}

impl RootMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectRoot => "uid=0(shell)",
            Self::SuZero => "su-0",
            Self::SuDashC => "su-c",
        }
    }

    pub fn wrap(&self, shell_cmd: &str) -> String {
        let escaped = shell_cmd.replace('\'', "'\\''");
        match self {
            Self::DirectRoot => shell_cmd.to_string(),
            Self::SuZero => format!("su 0 sh -c '{escaped}'"),
            Self::SuDashC => format!("su -c '{escaped}'"),
        }
    }
}

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[derive(Debug, Clone)]
pub struct AdbClient {
    bin: String,
}

impl Default for AdbClient {
    fn default() -> Self {
        Self {
            bin: "adb".to_string(),
        }
    }
}

impl AdbClient {
    pub fn run(&self, serial: Option<&str>, args: &[&str]) -> Result<String> {
        let out = self.run_bytes(serial, args)?;
        Ok(String::from_utf8_lossy(&out).to_string())
    }

    pub fn run_bytes(&self, serial: Option<&str>, args: &[&str]) -> Result<Vec<u8>> {
        let mut cmd = Command::new(&self.bin);
        cmd.stdin(Stdio::null());
        if let Some(s) = serial {
            validate_serial(s)?;
            cmd.arg("-s").arg(s);
        }
        cmd.args(args);
        let output = cmd
            .output()
            .map_err(|e| AnalyzerError::Adb(format!("failed to execute {}: {e}", self.bin)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AnalyzerError::Adb(format!(
                "adb {:?} exited {}: {}",
                args,
                output.status,
                stderr.trim()
            )));
        }
        Ok(output.stdout)
    }

    pub fn spawn_shell(&self, serial: &str, shell_cmd: &str) -> Result<Child> {
        validate_serial(serial)?;
        Command::new(&self.bin)
            .args(["-s", serial, "shell", "-T", shell_cmd])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AnalyzerError::Adb(format!("failed spawning adb shell: {e}")))
    }

    pub fn list_devices(&self) -> Result<Vec<(String, String)>> {
        let raw = self.run(None, &["devices"])?;
        let mut out = Vec::new();
        for line in raw.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[1] == "device" {
                let model = self
                    .run(Some(parts[0]), &["shell", "getprop", "ro.product.model"])
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                out.push((parts[0].to_string(), model));
            }
        }
        Ok(out)
    }

    pub fn is_online(&self, serial: &str) -> bool {
        self.run(Some(serial), &["get-state"])
            .map(|s| s.trim() == "device")
            .unwrap_or(false)
    }

    pub fn negotiate_root(&self, serial: &str) -> Result<RootMode> {
        if let Ok(id_out) = self.run(Some(serial), &["shell", "id"]) {
            if id_out.contains("uid=0") {
                return Ok(RootMode::DirectRoot);
            }
        }
        if let Ok(su0) = self.run(Some(serial), &["shell", "su", "0", "id"]) {
            if su0.contains("uid=0") {
                return Ok(RootMode::SuZero);
            }
        }
        if let Ok(suc) = self.run(Some(serial), &["shell", "su", "-c", "id"]) {
            if suc.contains("uid=0") {
                return Ok(RootMode::SuDashC);
            }
        }
        let _ = self.run(Some(serial), &["root"]);
        std::thread::sleep(std::time::Duration::from_millis(900));
        if let Ok(id_out) = self.run(Some(serial), &["shell", "id"]) {
            if id_out.contains("uid=0") {
                return Ok(RootMode::DirectRoot);
            }
        }
        Err(AnalyzerError::Adb(format!(
            "Device '{serial}' is unrooted (neither uid=0 nor su available). Use a rooted device (Magisk/KernelSU/APatch) or an Android emulator AVD."
        )))
    }

    pub fn run_root(&self, serial: &str, mode: RootMode, shell_cmd: &str) -> Result<String> {
        let wrapped = mode.wrap(shell_cmd);
        self.run(Some(serial), &["shell", &wrapped])
    }

    pub fn run_root_bytes(&self, serial: &str, mode: RootMode, shell_cmd: &str) -> Result<Vec<u8>> {
        let wrapped = mode.wrap(shell_cmd);
        self.run_bytes(Some(serial), &["shell", &wrapped])
    }

    pub fn pidof(&self, serial: &str, package: &str) -> Result<Option<u32>> {
        Ok(self.list_package_pids(serial, package)?.into_iter().next())
    }

    /// Returns main and child process PIDs (e.g. `pkg`, `pkg:remote`, `pkg:webview`).
    pub fn list_package_pids(&self, serial: &str, package: &str) -> Result<Vec<u32>> {
        validate_package(package)?;
        let out = self
            .run(Some(serial), &["shell", "ps", "-A", "-o", "PID,NAME"])
            .unwrap_or_default();
        let mut pids = Vec::new();
        let prefix = format!("{package}:");
        for line in out.lines() {
            let mut parts = line.split_whitespace();
            let Some(pid_str) = parts.next() else {
                continue;
            };
            let Some(name) = parts.next() else {
                continue;
            };
            if name == package || name.starts_with(&prefix) {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
        if pids.is_empty() {
            let raw = self
                .run(Some(serial), &["shell", "pidof", package])
                .unwrap_or_default();
            for tok in raw.split_whitespace() {
                if let Ok(pid) = tok.parse::<u32>() {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
        Ok(pids)
    }

    pub fn capture_crash_logcat(&self, serial: &str, package: &str) -> Vec<String> {
        let out = self
            .run(Some(serial), &["logcat", "-d", "-b", "crash", "-t", "80"])
            .unwrap_or_default();
        let needle = package;
        let lines: Vec<String> = out
            .lines()
            .filter(|l| {
                l.contains(needle) || l.contains("FATAL EXCEPTION") || l.contains("Fatal signal")
            })
            .take(30)
            .map(str::to_string)
            .collect();
        lines
    }

    pub fn detect_process_frida_arch(
        &self,
        serial: &str,
        mode: RootMode,
        pid: u32,
        device_abi: &str,
    ) -> &'static str {
        let cmd = format!("readlink /proc/{pid}/exe");
        let exe = self.run_root(serial, mode, &cmd).unwrap_or_default();
        let is_64 = exe.trim().ends_with("64");
        let is_32 = exe.trim().contains("app_process32");
        if device_abi.starts_with("x86") {
            if is_32 || (!is_64 && device_abi == "x86") {
                "x86"
            } else {
                "x86_64"
            }
        } else if is_32 || (!is_64 && !device_abi.starts_with("arm64")) {
            "arm"
        } else {
            "arm64"
        }
    }

    pub fn device_info(&self, serial: &str, root: RootMode, proc_arch: &str) -> DeviceInfo {
        let prop = |name: &str| -> String {
            self.run(Some(serial), &["shell", "getprop", name])
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        let model = prop("ro.product.model");
        let abi = prop("ro.product.cpu.abi");
        let rel = prop("ro.build.version.release");
        let sdk = prop("ro.build.version.sdk").parse::<u32>().unwrap_or(0);
        let qemu = prop("ro.kernel.qemu") == "1";
        DeviceInfo {
            serial: serial.to_string(),
            model: if model.is_empty() {
                serial.to_string()
            } else {
                model
            },
            abi,
            process_arch: proc_arch.to_string(),
            android_release: rel,
            sdk_int: sdk,
            is_emulator: serial.starts_with("emulator-") || qemu,
            root_mode: root.as_str().to_string(),
        }
    }

    pub fn list_third_party_packages(&self, serial: &str) -> Result<Vec<String>> {
        let raw = self.run(Some(serial), &["shell", "pm", "list", "packages", "-3"])?;
        let mut pkgs: Vec<String> = raw
            .lines()
            .filter_map(|l| l.trim().strip_prefix("package:"))
            .map(str::to_string)
            .collect();
        pkgs.sort();
        Ok(pkgs)
    }

    pub fn launch_app(&self, serial: &str, package: &str) -> Result<u32> {
        validate_package(package)?;
        let _ = self.run(
            Some(serial),
            &[
                "shell",
                "monkey",
                "-p",
                package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ],
        );
        for _ in 0..30 {
            if let Some(pid) = self.pidof(serial, package)? {
                return Ok(pid);
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        Err(AnalyzerError::Adb(format!(
            "timed out waiting for '{package}' to launch"
        )))
    }
}

pub fn validate_serial(serial: &str) -> Result<()> {
    if serial.is_empty()
        || !serial
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(AnalyzerError::Validation(format!(
            "invalid device serial '{serial}'"
        )));
    }
    Ok(())
}

pub fn validate_package(pkg: &str) -> Result<()> {
    let mut parts = pkg.split('.');
    let valid = !pkg.is_empty()
        && pkg.starts_with(|c: char| c.is_ascii_alphabetic())
        && parts.all(|seg| {
            !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if !valid {
        return Err(AnalyzerError::Validation(format!(
            "invalid package identifier '{pkg}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_package_rejects_option_injection_and_bad_chars() {
        assert!(validate_package("com.example.app").is_ok());
        assert!(validate_package("com.example.app_v2").is_ok());
        assert!(validate_package("-p").is_err());
        assert!(validate_package("-foo.bar").is_err());
        assert!(validate_package("com..app").is_err());
        assert!(validate_package("com.example;id").is_err());
        assert!(validate_package("").is_err());
    }

    #[test]
    fn sh_quote_escapes_single_quotes() {
        assert_eq!(sh_quote("abc"), "'abc'");
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
    }
}
