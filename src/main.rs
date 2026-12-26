#![forbid(unsafe_code)]

use android_dynamic_analyzer::adb::AdbClient;
use android_dynamic_analyzer::diff::diff_sessions;
use android_dynamic_analyzer::injector::resolve_frida_version;
use android_dynamic_analyzer::report::{render_session_deliverables, ReportOptions};
use android_dynamic_analyzer::report_model::ReportProfile;
use android_dynamic_analyzer::rules_feed::{FeedEndpoints, RuleFeedManager};
use android_dynamic_analyzer::storage::verify_manifest;
use android_dynamic_analyzer::types::{AnalyzerError, AttachMode, DetectedDependency, Result};
use android_dynamic_analyzer::vuln_intel::LiveVulnIntel;
use android_dynamic_analyzer::{run_analyze, AnalyzeConfig};
use clap::{Parser, Subcommand, ValueEnum};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "android-dynamic-analyzer",
    version,
    about = "Minimal, runtime-verified Android dynamic security analyzer"
)]
struct Cli {
    /// Print version and protocol capability JSON and exit
    #[arg(long)]
    version_json: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Attach,
    Spawn,
}

#[derive(clap::Args)]
struct AnalyzeArgs {
    #[arg(long)]
    serial: Option<String>,
    #[arg(long)]
    package: String,
    #[arg(long)]
    pid: Option<u32>,
    #[arg(long, value_enum, default_value_t = ModeArg::Attach)]
    mode: ModeArg,
    /// Session duration in seconds (0 = interactive manual session until Ctrl+C)
    #[arg(long, default_value_t = 0)]
    duration: u64,
    #[arg(long)]
    no_at_rest: bool,
    #[arg(long)]
    ignore_debuggable: bool,
    #[arg(long)]
    lab_unpin: bool,
    /// Disable capturing Java stack traces (sets maxStackDepth=0 in agent)
    #[arg(long)]
    no_stack: bool,
    #[arg(long)]
    offline: bool,
    #[arg(long)]
    frida_version: Option<String>,
    #[arg(long)]
    mapping: Option<PathBuf>,
    #[arg(long, default_value = "reports")]
    output_dir: PathBuf,
    #[arg(long, default_value = "databases")]
    cache_dir: PathBuf,
    #[arg(long)]
    open_report: bool,
    /// Disable the live terminal console monitor and use plain log output
    #[arg(long)]
    no_tui: bool,
    /// Optional hints JSON from Starcy/Combined enabling automated unprivileged IPC probes
    #[arg(long)]
    hints: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze an Android application dynamically with on-device frida-inject during manual interaction
    Analyze(Box<AnalyzeArgs>),
    /// Query live OSV/NVD/KEV/EPSS databases or update CISA KEV cache
    Vulnintel {
        #[command(subcommand)]
        action: VulnintelAction,
    },
    /// Sync runtime rules, SDK signatures, OWASP MASVS controls, and MITRE CWE metadata
    UpdateRules {
        #[arg(long, default_value = "databases")]
        cache_dir: PathBuf,
        #[arg(long)]
        rules_url: Option<String>,
        #[arg(long)]
        signatures_url: Option<String>,
        /// Allow fetching remote feeds without a pinned SHA-256 signature
        #[arg(long)]
        allow_unverified_feeds: bool,
    },
    /// Verify SHA-256 manifest integrity for a completed session
    Verify {
        #[arg(long)]
        session_dir: PathBuf,
    },
    /// Render standalone HTML, evidence viewers, SARIF, CSV, and model JSON from a session directory
    Report {
        #[arg(long)]
        session_dir: PathBuf,
        #[arg(long, default_value = "developer")]
        profile: String,
        #[arg(long)]
        baseline: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        unsafe_include_secrets: bool,
        #[arg(long, default_value = "databases")]
        cache_dir: PathBuf,
        #[arg(long)]
        sync_rules: bool,
        #[arg(long)]
        allow_unverified_feeds: bool,
        #[arg(long)]
        offline: bool,
    },
    /// Compare two session directories
    Diff {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        target: PathBuf,
    },
    /// List attached Android devices
    Devices,
    /// List installed third-party packages on a device
    Apps {
        #[arg(long)]
        serial: Option<String>,
    },
    /// Check host, device root, ABI, Frida release, and live OSV/KEV connectivity
    Doctor {
        #[arg(long)]
        serial: Option<String>,
        #[arg(long, default_value = "databases")]
        cache_dir: PathBuf,
        /// Emit machine-readable JSON capability report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum VulnintelAction {
    Update {
        #[arg(long, default_value = "databases")]
        cache_dir: PathBuf,
    },
    Scan {
        #[arg(long)]
        session_dir: PathBuf,
        #[arg(long, default_value = "databases")]
        cache_dir: PathBuf,
        #[arg(long)]
        offline: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    if cli.version_json {
        println!(
            "{{\"name\":\"android-dynamic-analyzer\",\"version\":\"{}\",\"protocol_version\":1}}",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    if let Err(e) = dispatch(cli) {
        eprintln!("[ERROR] {e}");
        std::process::exit(1);
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    let Some(command) = cli.command else {
        eprintln!("[ERROR] a subcommand is required (try --help)");
        std::process::exit(2);
    };
    match command {
        Commands::Analyze(args) => {
            let a = *args;
            let res = run_analyze(AnalyzeConfig {
                serial: a.serial,
                package: a.package,
                pid: a.pid,
                mode: match a.mode {
                    ModeArg::Attach => AttachMode::Attach,
                    ModeArg::Spawn => AttachMode::Spawn,
                },
                duration_secs: a.duration,
                no_at_rest: a.no_at_rest,
                ignore_debuggable: a.ignore_debuggable,
                lab_unpin: a.lab_unpin,
                no_stack: a.no_stack,
                offline: a.offline,
                frida_version: a.frida_version,
                mapping_path: a.mapping,
                output_dir: a.output_dir,
                cache_dir: a.cache_dir,
                open_report: a.open_report,
                no_tui: a.no_tui,
                hints_path: a.hints,
            })?;
            println!(
                "Session {} finished ({}) | Events: {} recv, {} persisted, {} throttled | Proven Findings: {} | Positive Controls: {} | Deps: {} | Live CVEs: {}",
                res.session_id,
                res.summary.termination_reason,
                res.summary.total_events_received,
                res.summary.total_events_persisted,
                res.summary.total_events_throttled,
                res.summary.proven_findings_count,
                res.summary.positive_controls_count,
                res.summary.dependencies_count,
                res.summary.advisories_count
            );
            println!(
                "Report: {}",
                res.session_dir.join("report/index.html").display()
            );
            Ok(())
        }
        Commands::Vulnintel { action } => match action {
            VulnintelAction::Update { cache_dir } => {
                let intel = LiveVulnIntel::new(cache_dir.join("intel_cache.json"), false);
                let (cnt, warnings) = intel.sync_kev()?;
                println!(
                    "CISA KEV synced: {cnt} entries | warnings={}",
                    warnings.len()
                );
                Ok(())
            }
            VulnintelAction::Scan {
                session_dir,
                cache_dir,
                offline,
            } => {
                let deps: Vec<DetectedDependency> = serde_json::from_str(&fs::read_to_string(
                    session_dir.join("dependencies.json"),
                )?)?;
                let intel = LiveVulnIntel::new(cache_dir.join("intel_cache.json"), offline);
                let (advs, warnings) = intel.match_dependencies(&deps)?;
                println!(
                    "Deps: {} | Matched CVEs: {} | Warnings: {}",
                    deps.len(),
                    advs.len(),
                    warnings.len()
                );
                for m in advs {
                    println!(
                        "  [{:.2}] {} ({}@{}): {}",
                        m.priority_score,
                        m.advisory_id,
                        m.dependency_name,
                        m.dependency_version,
                        m.vex_status
                    );
                }
                Ok(())
            }
        },
        Commands::UpdateRules {
            cache_dir,
            rules_url,
            signatures_url,
            allow_unverified_feeds,
        } => {
            let mut endpoints = FeedEndpoints::from_env();
            if let Some(u) = rules_url {
                endpoints.rules_url = u;
            }
            if let Some(u) = signatures_url {
                endpoints.signatures_url = u;
            }
            let sync = RuleFeedManager::new(cache_dir, false)
                .with_allow_unverified_feeds(allow_unverified_feeds)
                .with_endpoints(endpoints)
                .ensure_loaded_and_synced(true)?;
            println!(
                "Rules synced: {} catalogue, {} runtime | SDK signatures: {} | MASVS controls: {} | CWE definitions: {}",
                sync.catalogue_count,
                sync.runtime_rules_count,
                sync.sdk_count,
                sync.masvs_controls_count,
                sync.cwe_count
            );
            println!(
                "Sources: rules={} | signatures={} | taxonomy={}",
                sync.rules_source, sync.signatures_source, sync.taxonomy_source
            );
            for w in sync.warnings {
                eprintln!("[WARN] {w}");
            }
            Ok(())
        }
        Commands::Verify { session_dir } => {
            let (sid, count) = verify_manifest(&session_dir)?;
            println!("[OK] Manifest verified for {sid} ({count} artifacts intact)");
            Ok(())
        }
        Commands::Report {
            session_dir,
            profile,
            baseline,
            config,
            unsafe_include_secrets,
            cache_dir,
            sync_rules,
            allow_unverified_feeds,
            offline,
        } => {
            if let Ok(sync) = RuleFeedManager::new(cache_dir, offline || !sync_rules)
                .with_allow_unverified_feeds(allow_unverified_feeds)
                .ensure_loaded_and_synced(sync_rules)
            {
                for w in sync.warnings {
                    eprintln!("[WARN] {w}");
                }
            }
            let prof: ReportProfile = profile.parse()?;
            render_session_deliverables(
                &session_dir,
                &ReportOptions {
                    profile: prof,
                    baseline,
                    config_path: config,
                    include_secrets: unsafe_include_secrets,
                },
            )?;
            println!(
                "[OK] Report rendered at {}",
                session_dir.join("report/index.html").display()
            );
            Ok(())
        }
        Commands::Diff { base, target } => {
            let d = diff_sessions(&base, &target)?;
            println!("{}", serde_json::to_string_pretty(&d)?);
            Ok(())
        }
        Commands::Devices => {
            for (serial, model) in AdbClient::default().list_devices()? {
                println!("{serial} | {model}");
            }
            Ok(())
        }
        Commands::Apps { serial } => {
            let adb = AdbClient::default();
            let target = resolve_serial(&adb, serial)?;
            for pkg in adb.list_third_party_packages(&target)? {
                println!("{pkg}");
            }
            Ok(())
        }
        Commands::Doctor {
            serial,
            cache_dir,
            json,
        } => {
            let adb = AdbClient::default();
            let (adb_ok, adb_version) = match adb.run(None, &["version"]) {
                Ok(v) => (true, v.lines().next().unwrap_or("ok").trim().to_string()),
                Err(e) => (false, e.to_string()),
            };
            let devs = adb.list_devices().unwrap_or_default();
            let frida_ver = resolve_frida_version(None);
            let (osv_ok, kev_ok) =
                LiveVulnIntel::new(cache_dir.join("intel_cache.json"), false).probe_connectivity();

            if json {
                let device_json = if devs.is_empty() {
                    serde_json::Value::Null
                } else {
                    let target = serial.unwrap_or_else(|| devs[0].0.clone());
                    match adb.negotiate_root(&target) {
                        Ok(rm) => {
                            let info = adb.device_info(&target, rm, "auto");
                            serde_json::json!({
                                "serial": info.serial,
                                "model": info.model,
                                "abi": info.abi,
                                "android_release": info.android_release,
                                "sdk_int": info.sdk_int,
                                "root_ok": true,
                                "root_mode": info.root_mode,
                                "error": serde_json::Value::Null
                            })
                        }
                        Err(e) => {
                            let abi = adb
                                .run(Some(&target), &["shell", "getprop", "ro.product.cpu.abi"])
                                .unwrap_or_default();
                            let rel = adb
                                .run(
                                    Some(&target),
                                    &["shell", "getprop", "ro.build.version.release"],
                                )
                                .unwrap_or_default();
                            let sdk: u32 = adb
                                .run(Some(&target), &["shell", "getprop", "ro.build.version.sdk"])
                                .unwrap_or_default()
                                .trim()
                                .parse()
                                .unwrap_or(0);
                            serde_json::json!({
                                "serial": target,
                                "model": devs.iter().find(|(s, _)| s == &target).map(|(_, m)| m.as_str()).unwrap_or("Android"),
                                "abi": abi.trim(),
                                "android_release": rel.trim(),
                                "sdk_int": sdk,
                                "root_ok": false,
                                "root_mode": "none",
                                "error": e.to_string()
                            })
                        }
                    }
                };
                println!(
                    "{}",
                    serde_json::json!({
                        "tool_version": env!("CARGO_PKG_VERSION"),
                        "adb_ok": adb_ok,
                        "adb_version": adb_version,
                        "device": device_json,
                        "frida_version": frida_ver,
                        "osv_reachable": osv_ok,
                        "kev_reachable": kev_ok
                    })
                );
                return Ok(());
            }

            if adb_ok {
                println!("[OK] adb: {adb_version}");
            } else {
                println!("[FAIL] adb: {adb_version}");
            }
            if devs.is_empty() {
                println!("[WARN] No online Android devices.");
            } else {
                let target = serial.unwrap_or_else(|| devs[0].0.clone());
                match adb.negotiate_root(&target) {
                    Ok(rm) => {
                        let info = adb.device_info(&target, rm, "auto");
                        println!(
                            "[OK] Device {} ({}) | ABI={} | Android {} (API {}) | root={}",
                            info.serial,
                            info.model,
                            info.abi,
                            info.android_release,
                            info.sdk_int,
                            info.root_mode
                        );
                    }
                    Err(e) => println!("[FAIL] {e}"),
                }
            }
            println!("[OK] Resolved target Frida agent version: {frida_ver}");
            println!(
                "[{}] OSV.dev live API reachable: {osv_ok} | CISA KEV reachable: {kev_ok}",
                if osv_ok && kev_ok { "OK" } else { "WARN" }
            );
            let feed_mgr = RuleFeedManager::new(cache_dir, true);
            if let Ok(sync) = feed_mgr.ensure_loaded_and_synced(false) {
                println!(
                    "[OK] Rule feed: {} runtime rules, {} SDK signatures, {} MASVS controls, {} CWEs",
                    sync.runtime_rules_count,
                    sync.sdk_count,
                    sync.masvs_controls_count,
                    sync.cwe_count
                );
            }
            let (rules_ok, masvs_ok, cwe_ok) =
                RuleFeedManager::new(PathBuf::from("databases"), false).probe_connectivity();
            println!(
                "[{}] Online feeds reachable: rules={rules_ok} | OWASP MASVS={masvs_ok} | MITRE CWE={cwe_ok}",
                if rules_ok && masvs_ok && cwe_ok { "OK" } else { "WARN" }
            );
            Ok(())
        }
    }
}

fn resolve_serial(adb: &AdbClient, serial: Option<String>) -> Result<String> {
    match serial {
        Some(s) => Ok(s),
        None => adb
            .list_devices()?
            .into_iter()
            .next()
            .map(|(s, _)| s)
            .ok_or_else(|| AnalyzerError::Adb("no online Android device found".into())),
    }
}
