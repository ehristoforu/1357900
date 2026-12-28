use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mimify_autopilot::{diagnose, AutopilotStore};
use mimify_core::{
    parse_strategy, PluginActionContext, PluginMatchContext, PluginRuntime, Proto, RuleMode,
    TransportKind,
};
use mimify_payloads::PayloadVars;
use mimify_wasm::{WasmLimits, WasmPluginHost};

use crate::setup;
#[cfg(target_os = "linux")]
use crate::NetRulesCmd;
use crate::{
    DiagnoseArgs, DoctorArgs, ExplainArgs, NetRulesArgs, PacksArgs, PacksCmd, PluginsCmdNew,
    ServiceArgs, ServiceCmd,
};

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

pub fn cmd_doctor(config_dir: Option<PathBuf>, args: DoctorArgs) -> Result<(), String> {
    let effective = setup::effective_config_dir(config_dir.as_deref());
    let engine = setup::build_engine(config_dir.clone(), None)?;
    let mut issues = Vec::new();
    let mut lines = Vec::new();
    if let Some(dir) = &effective {
        lines.push(format!(
            "config_dir: {} ({})",
            dir.display(),
            if dir.exists() {
                "exists"
            } else {
                "missing, built-ins only"
            }
        ));
        if let Some(parent) = dir.parent() {
            if !parent.exists() {
                issues.push(format!(
                    "config parent does not exist: {}",
                    parent.display()
                ));
            } else if !parent.is_dir() {
                issues.push(format!(
                    "config parent is not a directory: {}",
                    parent.display()
                ));
            }
        }
    } else {
        lines.push("config_dir: not resolved (built-ins only)".to_owned());
    }
    lines.push(format!("strategies: {}", engine.strategies().len()));
    lines.push(format!(
        "payloads: {}",
        mimify_payloads::PAYLOAD_NAMES.len()
    ));
    lines.push(format!("lists: {}", engine.resources().list_names().len()));
    let host = setup::load_plugin_host(effective.as_deref())?;
    lines.push(format!("plugins: {}", host.plugin_names().len()));
    lines.push(format!("admin: {}", setup::is_admin()));
    lines.push(format!("packet_support: {}", packet_support()));
    let state_path = setup::state_path(config_dir.as_deref());
    let store = AutopilotStore::load(state_path.clone());
    lines.push(format!("autopilot_state: {}", state_path.display()));
    let mut selected = None;
    if let Some(choice) = store.choose(&setup::default_profile(None, None, None)) {
        selected = Some(format!("{} (score {})", choice.strategy_id, choice.score));
        lines.push(format!(
            "autopilot_selected: {}",
            selected.as_deref().unwrap_or("")
        ));
    }
    if cfg!(target_os = "linux") {
        let available = nft_available();
        lines.push(format!(
            "nftables: {}",
            if available { "available" } else { "missing" }
        ));
        if !available {
            issues.push("nftables binary not found in PATH".to_owned());
        }
    }
    if cfg!(windows) {
        let found = windivert_found();
        lines.push(format!(
            "windivert: {}",
            if found { "found" } else { "missing" }
        ));
        if !found {
            issues.push("WinDivert.dll not found next to executable or in PATH".to_owned());
        }
    }
    let ok = issues.is_empty();
    if ok {
        lines.push("doctor: ok".to_owned());
    }
    if args.json {
        let report = serde_json::json!({
            "ok": ok,
            "config_dir": effective.as_ref().map(|d| d.display().to_string()),
            "strategies": engine.strategies().len(),
            "payloads": mimify_payloads::PAYLOAD_NAMES.len(),
            "lists": engine.resources().list_names().len(),
            "plugins": host.plugin_names().len(),
            "admin": setup::is_admin(),
            "packet_support": packet_support(),
            "autopilot_state": state_path.display().to_string(),
            "autopilot_selected": selected,
            "issues": issues,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        for line in lines {
            println!("{line}");
        }
        for issue in &issues {
            println!("warn: {issue}");
        }
    }
    if !issues.is_empty() {
        for issue in &issues {
            crate::logging::warn(issue);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn nft_available() -> bool {
    mimify_packet::nft_available()
}

#[cfg(not(target_os = "linux"))]
fn nft_available() -> bool {
    false
}

fn packet_support() -> &'static str {
    if cfg!(target_os = "linux") {
        "nfqueue+nftables"
    } else if cfg!(windows) {
        "windivert"
    } else {
        "unsupported (userspace only)"
    }
}

#[cfg(windows)]
fn windivert_found() -> bool {
    let next_to_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("WinDivert.dll")))
        .map(|p| p.is_file())
        .unwrap_or(false);
    next_to_exe
        || std::env::var_os("PATH")
            .map(|paths| {
                std::env::split_paths(&paths).any(|dir| dir.join("WinDivert.dll").is_file())
            })
            .unwrap_or(false)
}

#[cfg(not(windows))]
fn windivert_found() -> bool {
    false
}

fn parse_proto(value: &str) -> Result<(Proto, TransportKind, u16), String> {
    match value.to_ascii_lowercase().as_str() {
        "tls" | "https" => Ok((Proto::Tls, TransportKind::Tcp, 443)),
        "http" => Ok((Proto::Http, TransportKind::Tcp, 80)),
        "quic" => Ok((Proto::Quic, TransportKind::Udp, 443)),
        "dns" => Ok((Proto::Dns, TransportKind::Udp, 53)),
        "stun" => Ok((Proto::Stun, TransportKind::Udp, 3478)),
        "ssh" => Ok((Proto::Ssh, TransportKind::Tcp, 22)),
        "smtp" => Ok((Proto::Smtp, TransportKind::Tcp, 587)),
        "any" => Ok((Proto::Any, TransportKind::Tcp, 443)),
        other => Err(format!("unknown proto: {other}")),
    }
}

pub fn cmd_explain(config_dir: Option<PathBuf>, args: ExplainArgs) -> Result<(), String> {
    let engine = setup::build_engine(config_dir.clone(), None)?;
    let (proto, transport, default_port) = parse_proto(&args.proto)?;
    let port = args.port.unwrap_or(default_port);
    let server_ip = match &args.ip {
        Some(ip) => Some(ip.parse::<IpAddr>().map_err(|e| e.to_string())?),
        None => None,
    };
    for mode in [RuleMode::Userspace, RuleMode::Packet] {
        let decision = if let Some(strategy) = &args.strategy {
            if engine.strategy(strategy).is_none() {
                return Err(format!("strategy not found: {strategy}"));
            }
            engine.select_in_strategy(
                strategy,
                Some(&args.host),
                server_ip,
                transport,
                port,
                Some(proto),
                mode,
            )
        } else {
            engine.select(
                Some(&args.host),
                server_ip,
                transport,
                port,
                Some(proto),
                mode,
            )
        }
        .map_err(|e| e.to_string())?;
        match decision {
            Some(decision) => {
                println!("mode={mode:?} strategy={}", decision.strategy_id);
                println!(
                    "  host={:?} rule={} proto={:?} port={port}",
                    decision.host, decision.rule_index, decision.rule.proto
                );
                let steps: Vec<&str> = decision
                    .rule
                    .steps
                    .iter()
                    .map(|s| s.action_name())
                    .collect();
                println!("  rule_steps={}", steps.join(","));
                if let Some(chain) = &decision.chain {
                    println!(
                        "  chain={} groups={}",
                        chain.name.as_deref().unwrap_or("-"),
                        chain.groups.len()
                    );
                    for group in &chain.groups {
                        let gsteps: Vec<&str> =
                            group.steps.iter().map(|s| s.action_name()).collect();
                        println!(
                            "    group={} proto={:?} ports={:?} failover={:?} timeout_ms={:?} max_bytes={:?} steps={}",
                            group.name.as_deref().unwrap_or("-"),
                            group.proto,
                            group.ports,
                            group.failover,
                            group.timeout_ms,
                            group.max_bytes,
                            gsteps.join(",")
                        );
                    }
                }
            }
            None => println!("mode={mode:?} no matching rule"),
        }
    }
    Ok(())
}

pub fn cmd_diagnose(config_dir: Option<PathBuf>, args: DiagnoseArgs) -> Result<(), String> {
    let engine = setup::build_engine(config_dir.clone(), None)?;
    let timeout = Duration::from_millis(args.timeout_ms.clamp(200, 30_000));
    let diagnosis = runtime()?.block_on(diagnose(Arc::clone(&engine), timeout, None));
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&diagnosis).map_err(|e| e.to_string())?
        );
    } else {
        println!("condition: {:?}", diagnosis.condition);
        println!("detail: {}", diagnosis.detail);
        println!("primary_reachable: {}", diagnosis.primary_reachable);
        println!("secondary_reachable: {}", diagnosis.secondary_reachable);
        println!("sixteen_kb_shaper: {}", diagnosis.sixteen_kb_shaper);
        println!("dns_ok: {}", diagnosis.dns_ok);
        println!("http_unavailable: {}", diagnosis.http_unavailable);
        println!("quic_unavailable: {}", diagnosis.quic_unavailable);
        println!("sni_unresponsive: {}", diagnosis.sni_unresponsive);
        for canary in &diagnosis.canaries {
            println!(
                "canary {} {}:{} reachable={} latency={}ms",
                canary.name, canary.target, canary.port, canary.reachable, canary.latency_ms
            );
        }
    }
    Ok(())
}

pub fn cmd_service(config_dir: Option<PathBuf>, args: ServiceArgs) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let config_dir = setup::effective_config_dir(config_dir.as_deref());
    let mut command_line = vec![exe.to_string_lossy().into_owned(), "run".to_owned()];
    if let Some(dir) = &config_dir {
        command_line.push("--config-dir".to_owned());
        command_line.push(dir.to_string_lossy().into_owned());
    }
    if let Some(strategy) = &args.strategy {
        command_line.push("--strategy".to_owned());
        command_line.push(strategy.clone());
    }
    match args.command {
        ServiceCmd::Status => service_status(),
        ServiceCmd::Install => {
            if let Some(strategy) = &args.strategy {
                let engine = setup::build_engine(config_dir.clone(), None)?;
                if engine.strategy(strategy).is_none() {
                    return Err(format!("strategy not found: {strategy}"));
                }
            }
            service_install(&command_line)
        }
        ServiceCmd::Uninstall => service_uninstall(),
        ServiceCmd::Start => service_start(),
        ServiceCmd::Stop => service_stop(),
        ServiceCmd::Restart => service_restart(),
    }
}

#[cfg(target_os = "linux")]
fn service_unit_path() -> PathBuf {
    PathBuf::from("/etc/systemd/system/mimify.service")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_command(program: &str, args: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("{program} failed: {}", output.status)
        } else {
            err
        });
    }
    Ok(text)
}

#[cfg(target_os = "linux")]
fn service_install(command_line: &[String]) -> Result<(), String> {
    if !setup::is_admin() {
        return Err("service install requires root".to_owned());
    }
    let exec = command_line.join(" ");
    let unit = format!(
        "[Unit]\nDescription=mimify local traffic modification service\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nExecStart={exec}\nRestart=on-failure\nRestartSec=2\nLimitNOFILE=65535\n\n[Install]\nWantedBy=multi-user.target\n"
    );
    let path = service_unit_path();
    fs::write(&path, unit).map_err(|e| e.to_string())?;
    run_command("systemctl", &["daemon-reload"])?;
    run_command("systemctl", &["enable", "--now", "mimify.service"])?;
    println!("installed: {}", path.display());
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_uninstall() -> Result<(), String> {
    if !setup::is_admin() {
        return Err("service uninstall requires root".to_owned());
    }
    let _ = run_command("systemctl", &["disable", "--now", "mimify.service"]);
    let path = service_unit_path();
    if path.exists() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    let _ = run_command("systemctl", &["daemon-reload"]);
    println!("uninstalled");
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_status() -> Result<(), String> {
    let path = service_unit_path();
    println!(
        "unit: {} ({})",
        path.display(),
        if path.exists() { "present" } else { "absent" }
    );
    match run_command("systemctl", &["is-active", "mimify.service"]) {
        Ok(state) => println!("active: {state}"),
        Err(error) => println!("active: unknown ({error})"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_start() -> Result<(), String> {
    let _ = run_command("systemctl", &["start", "mimify.service"])?;
    println!("started: mimify.service");
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_stop() -> Result<(), String> {
    let _ = run_command("systemctl", &["stop", "mimify.service"])?;
    println!("stopped: mimify.service");
    Ok(())
}

#[cfg(target_os = "linux")]
fn service_restart() -> Result<(), String> {
    let _ = run_command("systemctl", &["restart", "mimify.service"])?;
    println!("restarted: mimify.service");
    Ok(())
}

#[cfg(windows)]
fn sc(args: &[&str]) -> Result<(), String> {
    let status = std::process::Command::new("sc.exe")
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("sc.exe {} failed: {status}", args.join(" ")));
    }
    Ok(())
}

#[cfg(windows)]
fn service_install(command_line: &[String]) -> Result<(), String> {
    let bin = format!("\"{}\"", command_line.join("\" \""));
    sc(&["create", "mimify", "binPath=", &bin, "start=", "auto"])?;
    println!("installed service: mimify");
    Ok(())
}

#[cfg(windows)]
fn service_uninstall() -> Result<(), String> {
    sc(&["delete", "mimify"])?;
    println!("uninstalled service: mimify");
    Ok(())
}

#[cfg(windows)]
fn service_status() -> Result<(), String> {
    sc(&["query", "mimify"])?;
    Ok(())
}

#[cfg(windows)]
fn service_start() -> Result<(), String> {
    sc(&["start", "mimify"])?;
    println!("started: mimify");
    Ok(())
}

#[cfg(windows)]
fn service_stop() -> Result<(), String> {
    sc(&["stop", "mimify"])?;
    println!("stopped: mimify");
    Ok(())
}

#[cfg(windows)]
fn service_restart() -> Result<(), String> {
    let _ = sc(&["stop", "mimify"]);
    sc(&["start", "mimify"])?;
    println!("restarted: mimify");
    Ok(())
}

#[cfg(target_os = "macos")]
fn plist_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join("Library/LaunchAgents/com.mimify.agent.plist"))
}

#[cfg(target_os = "macos")]
fn launch_domain() -> Result<String, String> {
    let uid = run_command("id", &["-u"])?;
    Ok(format!("gui/{uid}"))
}

#[cfg(target_os = "macos")]
fn launch_target() -> Result<String, String> {
    Ok(format!("{}/com.mimify.agent", launch_domain()?))
}

#[cfg(target_os = "macos")]
fn service_install(command_line: &[String]) -> Result<(), String> {
    let path = plist_path().ok_or_else(|| "HOME is not set".to_owned())?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let args: Vec<String> = command_line
        .iter()
        .map(|a| format!("    <string>{a}</string>"))
        .collect();
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>com.mimify.agent</string>\n  <key>ProgramArguments</key><array>\n{}\n  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict></plist>\n",
        args.join("\n")
    );
    fs::write(&path, plist).map_err(|e| e.to_string())?;
    let domain = launch_domain()?;
    let path_text = path.to_string_lossy().into_owned();
    let target = format!("{domain}/com.mimify.agent");
    let _ = run_command("launchctl", &["bootout", target.as_str()]);
    run_command(
        "launchctl",
        &["bootstrap", domain.as_str(), path_text.as_str()],
    )?;
    println!("installed: {}", path.display());
    Ok(())
}

#[cfg(target_os = "macos")]
fn service_uninstall() -> Result<(), String> {
    let Some(path) = plist_path() else {
        return Err("HOME is not set".to_owned());
    };
    if let Ok(target) = launch_target() {
        let _ = run_command("launchctl", &["bootout", target.as_str()]);
    }
    if path.exists() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    println!("uninstalled");
    Ok(())
}

#[cfg(target_os = "macos")]
fn service_status() -> Result<(), String> {
    let path = plist_path();
    let present = path.as_ref().map(|p| p.exists()).unwrap_or(false);
    println!(
        "plist: {} ({})",
        path.map(|p| p.display().to_string()).unwrap_or_default(),
        if present { "present" } else { "absent" }
    );
    match launch_target() {
        Ok(target) => match run_command("launchctl", &["print", target.as_str()]) {
            Ok(_) => println!("launchd: loaded"),
            Err(_) => println!("launchd: not loaded"),
        },
        Err(error) => println!("launchd: unknown ({error})"),
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn service_start() -> Result<(), String> {
    let path = plist_path().ok_or_else(|| "HOME is not set".to_owned())?;
    let domain = launch_domain()?;
    let target = format!("{domain}/com.mimify.agent");
    let path_text = path.to_string_lossy().into_owned();
    let _ = run_command("launchctl", &["bootout", target.as_str()]);
    let _ = run_command("launchctl", &["enable", target.as_str()]);
    run_command(
        "launchctl",
        &["bootstrap", domain.as_str(), path_text.as_str()],
    )?;
    println!("started: com.mimify.agent");
    Ok(())
}

#[cfg(target_os = "macos")]
fn service_stop() -> Result<(), String> {
    let target = launch_target()?;
    let _ = run_command("launchctl", &["bootout", target.as_str()])?;
    println!("stopped: com.mimify.agent");
    Ok(())
}

#[cfg(target_os = "macos")]
fn service_restart() -> Result<(), String> {
    let target = launch_target()?;
    if run_command("launchctl", &["kickstart", "-k", target.as_str()]).is_err() {
        return service_start();
    }
    println!("restarted: com.mimify.agent");
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_install(_command_line: &[String]) -> Result<(), String> {
    Err("service install is not supported on this platform".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_uninstall() -> Result<(), String> {
    Err("service uninstall is not supported on this platform".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_status() -> Result<(), String> {
    Err("service status is not supported on this platform".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_start() -> Result<(), String> {
    Err("service start is not supported on this platform".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_stop() -> Result<(), String> {
    Err("service stop is not supported on this platform".to_owned())
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
fn service_restart() -> Result<(), String> {
    Err("service restart is not supported on this platform".to_owned())
}

fn packs_root(config_dir: Option<&Path>) -> Result<PathBuf, String> {
    let dir = setup::effective_config_dir(config_dir)
        .ok_or_else(|| "config dir is not resolved".to_owned())?;
    Ok(dir.join("packs"))
}

pub fn cmd_packs(config_dir: Option<PathBuf>, args: PacksArgs) -> Result<(), String> {
    let root = packs_root(config_dir.as_deref())?;
    match args.command {
        PacksCmd::List => {
            if root.is_dir() {
                let mut names: Vec<String> = fs::read_dir(&root)
                    .map_err(|e| e.to_string())?
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect();
                names.sort();
                for name in names {
                    println!("{name}");
                }
            }
            Ok(())
        }
        PacksCmd::Install { path, name } => {
            if !path.is_dir() {
                return Err(format!(
                    "pack source must be a directory: {}",
                    path.display()
                ));
            }
            let pack_name = name.unwrap_or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("pack")
                    .to_owned()
            });
            validate_pack_name(&pack_name)?;
            let destination = root.join(&pack_name);
            if destination.exists() {
                return Err(format!("pack already installed: {pack_name}"));
            }
            copy_dir(&path, &destination)?;
            if let Err(error) = validate_pack_manifest(&destination, Some(&pack_name)) {
                let _ = fs::remove_dir_all(&destination);
                return Err(error);
            }
            println!("installed pack {pack_name} into {}", destination.display());
            Ok(())
        }
        PacksCmd::Remove { name } => {
            validate_pack_name(&name)?;
            let destination = root.join(&name);
            if !destination.is_dir() {
                return Err(format!("pack not found: {name}"));
            }
            fs::remove_dir_all(&destination).map_err(|e| e.to_string())?;
            println!("removed pack {name}");
            Ok(())
        }
        PacksCmd::Validate { name } => {
            validate_pack_name(&name)?;
            validate_pack_manifest(&root.join(&name), Some(&name))?;
            let dir = root.join(&name).join("strategies");
            let mut files = Vec::new();
            collect_toml(&dir, &mut files);
            let mut failures = 0usize;
            for file in &files {
                let text = fs::read_to_string(file).map_err(|e| e.to_string())?;
                match parse_strategy(&text) {
                    Ok(strategy) => println!("ok: {} -> {}", file.display(), strategy.meta.id),
                    Err(error) => {
                        failures += 1;
                        println!("error: {}: {error}", file.display());
                    }
                }
            }
            if failures > 0 {
                Err(format!("{failures} pack strategies failed validation"))
            } else {
                println!("pack {name}: {} strategies valid", files.len());
                Ok(())
            }
        }
    }
}

fn parse_version(value: &str) -> (u32, u32, u32) {
    let mut parts = value.trim().split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

fn validate_pack_manifest(dir: &Path, expected_name: Option<&str>) -> Result<(), String> {
    let manifest_path = dir.join("manifest.toml");
    if !manifest_path.is_file() {
        return Ok(());
    }
    let text = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let value: toml::Value = toml::from_str(&text).map_err(|e| format!("manifest.toml: {e}"))?;
    let table = value
        .as_table()
        .ok_or_else(|| "manifest.toml must be a table".to_owned())?;
    if let Some(name) = table.get("name").and_then(toml::Value::as_str) {
        if let Some(expected) = expected_name {
            if name != expected {
                return Err(format!(
                    "manifest name {name:?} does not match pack {expected:?}"
                ));
            }
        }
    }
    let core = env!("CARGO_PKG_VERSION");
    if let Some(min_core) = table.get("min_core_version").and_then(toml::Value::as_str) {
        if parse_version(min_core) > parse_version(core) {
            return Err(format!(
                "pack requires core >= {min_core}, current is {core}"
            ));
        }
    }
    if let Some(abi) = table.get("abi").and_then(toml::Value::as_integer) {
        if !(1..=2).contains(&abi) {
            return Err(format!("pack requires unsupported plugin ABI {abi}"));
        }
    }
    println!("manifest ok: {}", manifest_path.display());
    Ok(())
}

fn validate_pack_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(format!("invalid pack name: {name}"));
    }
    Ok(())
}

fn copy_dir(source: &Path, destination: &Path) -> Result<(), String> {
    fs::create_dir_all(destination).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(source).map_err(|e| e.to_string())?.flatten() {
        let path = entry.path();
        let target = destination.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &target)?;
        } else {
            fs::copy(&path, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn collect_toml(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_toml(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            out.push(path);
        }
    }
}

pub fn cmd_plugin_new(config_dir: Option<PathBuf>, args: PluginsCmdNew) -> Result<(), String> {
    let plugins_root = setup::effective_config_dir(config_dir.as_deref())
        .ok_or_else(|| "config dir is not resolved".to_owned())?
        .join("plugins");
    fs::create_dir_all(&plugins_root).map_err(|e| e.to_string())?;
    let name = args.name;
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("invalid plugin name: {name}"));
    }
    let kind = match args.kind.as_str() {
        "payload" | "action" | "matcher" => args.kind.as_str(),
        other => return Err(format!("unsupported plugin kind: {other}")),
    };
    match args.lang.as_str() {
        "wat" => create_wat_plugin(&plugins_root, &name, kind),
        "rust" => create_rust_plugin(&plugins_root, &name, kind),
        other => Err(format!("unsupported plugin language: {other}")),
    }
}

fn plugin_response(kind: &str) -> Vec<u8> {
    let meta: &[u8] = if kind == "matcher" {
        b"{\"matched\":true}"
    } else {
        b"{}"
    };
    let mut response = Vec::new();
    response.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    response.extend_from_slice(meta);
    if kind == "payload" {
        response.extend_from_slice(b"ok");
    }
    response
}

fn create_wat_plugin(plugins_root: &Path, name: &str, kind: &str) -> Result<(), String> {
    let path = plugins_root.join(format!("{name}.wat"));
    if path.exists() {
        return Err(format!("file already exists: {}", path.display()));
    }
    let manifest = format!(
        "{{\"name\":\"{name}\",\"kind\":\"{kind}\",\"description\":\"generated {kind} plugin\",\"abi\":2}}"
    );
    let response = plugin_response(kind);
    let wat = render_plugin_wat(&manifest, &response);
    fs::write(&path, wat).map_err(|e| e.to_string())?;
    println!(
        "created {} (build with wat2wasm or wasm-tools parse)",
        path.display()
    );
    Ok(())
}

fn create_rust_plugin(plugins_root: &Path, name: &str, kind: &str) -> Result<(), String> {
    let dir = plugins_root.join(name);
    if dir.exists() {
        return Err(format!("directory already exists: {}", dir.display()));
    }
    fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
    let crate_name = name.replace('-', "_");
    let cargo = format!(
        "[package]\nname = \"mimify-plugin-{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n[profile.release]\npanic = \"abort\"\nopt-level = \"s\"\nlto = true\n\n[workspace]\n"
    );
    let op = match kind {
        "payload" => 1,
        "action" => 2,
        _ => 3,
    };
    let payload_meta: &str = if kind == "matcher" {
        "{\"matched\":true}"
    } else {
        "{}"
    };
    let raw_tail: &str = if kind == "payload" { "ok" } else { "" };
    let meta_escaped: String = payload_meta
        .bytes()
        .map(|b| format!("\\x{b:02x}"))
        .collect();
    let tail_escaped: String = raw_tail.bytes().map(|b| format!("\\x{b:02x}")).collect();
    let response_body = format!(
        "\\x{:02x}\\x00\\x00\\x00{}{}",
        payload_meta.len(),
        meta_escaped,
        tail_escaped
    );
    let manifest = format!("{{\"name\":\"{name}\",\"kind\":\"{kind}\",\"description\":\"generated {kind} plugin\",\"abi\":2}}");
    let manifest_body: String = manifest.bytes().map(|b| format!("\\x{b:02x}")).collect();
    let lib = format!(
        "#![no_std]\n\nconst REQUEST: [u8; 4096] = [0; 4096];\nconst RESPONSE: &[u8] = b\"{response_body}\";\nconst MANIFEST: &[u8] = b\"{manifest_body}\";\n\n#[panic_handler]\nfn panic(_: &core::panic::PanicInfo) -> ! {{\n    loop {{}}\n}}\n\n#[no_mangle]\npub extern \"C\" fn mimify_abi_version() -> i32 {{\n    2\n}}\n\n#[no_mangle]\npub extern \"C\" fn mimify_manifest() -> i64 {{\n    pack(MANIFEST.as_ptr(), MANIFEST.len())\n}}\n\n#[no_mangle]\npub extern \"C\" fn mimify_alloc(_size: i32) -> i32 {{\n    REQUEST.as_ptr() as i32\n}}\n\n#[no_mangle]\npub extern \"C\" fn mimify_invoke(_op: i32, _ptr: i32, _len: i32) -> i64 {{\n    let _ = {op};\n    pack(RESPONSE.as_ptr(), RESPONSE.len())\n}}\n\nfn pack(ptr: *const u8, len: usize) -> i64 {{\n    (((ptr as usize as u32 as u64) << 32) | (len as u32 as u64)) as i64\n}}\n"
    );
    fs::write(dir.join("Cargo.toml"), cargo).map_err(|e| e.to_string())?;
    fs::write(dir.join("src").join("lib.rs"), lib).map_err(|e| e.to_string())?;
    println!("created {} (crate {crate_name})", dir.display());
    println!(
        "build with: cargo build --release --target wasm32-unknown-unknown --manifest-path {}",
        dir.join("Cargo.toml").display()
    );
    Ok(())
}

fn wat_escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        match byte {
            b'"' => out.push_str("\\22"),
            b'\\' => out.push_str("\\5c"),
            0x20..=0x7e => out.push(*byte as char),
            other => out.push_str(&format!("\\{other:02x}")),
        }
    }
    out
}

fn render_plugin_wat(manifest: &str, response: &[u8]) -> String {
    let manifest_bytes = manifest.as_bytes();
    let manifest_pack = ((1024u64) << 32) | manifest_bytes.len() as u64;
    let response_pack = ((2048u64) << 32) | response.len() as u64;
    format!(
        concat!(
            "(module\n  (memory (export \"memory\") 2)\n  (data (i32.const 1024) \"{}\")",
            "\n  (data (i32.const 2048) \"{}\")",
            "\n  (func (export \"mimify_abi_version\") (result i32) (i32.const 2))",
            "\n  (func (export \"mimify_manifest\") (result i64) (i64.const {}))",
            "\n  (func (export \"mimify_alloc\") (param i32) (result i32) (i32.const 4096))",
            "\n  (func (export \"mimify_invoke\") (param i32 i32 i32) (result i64) (i64.const {}))\n)\n"
        ),
        wat_escape(manifest_bytes),
        wat_escape(response),
        manifest_pack,
        response_pack
    )
}

pub fn cmd_plugin_test(config_dir: Option<PathBuf>, path: PathBuf) -> Result<(), String> {
    let resolved = if path.exists() {
        path.clone()
    } else {
        let dir = setup::effective_config_dir(config_dir.as_deref())
            .ok_or_else(|| format!("plugin not found: {}", path.display()))?
            .join("plugins");
        let direct = dir.join(path.file_name().unwrap_or_default());
        let with_ext = dir.join(format!("{}.wasm", path.display()));
        if direct.is_file() {
            direct
        } else if with_ext.is_file() {
            with_ext
        } else {
            return Err(format!("plugin not found: {}", path.display()));
        }
    };
    let bytes = fs::read(&resolved).map_err(|e| e.to_string())?;
    let mut host = WasmPluginHost::new(WasmLimits::default());
    let manifest = host.add_plugin(bytes).map_err(|e| e.to_string())?;
    println!(
        "manifest: name={} kind={} description={}",
        manifest.name, manifest.kind, manifest.description
    );
    match manifest.kind.as_str() {
        "payload" => {
            let plugin_name = manifest.name.clone();
            let engine = setup::build_engine(config_dir, Some(host))?;
            let vars = PayloadVars {
                host: Some("example.com".to_owned()),
                sni: Some("example.com".to_owned()),
                len: None,
            };
            let bytes = engine
                .payloads()
                .resolve(&format!("plugin:{plugin_name}"), &vars, &toml::Table::new())
                .map_err(|e| e.to_string())?;
            println!("payload output: {} bytes", bytes.len());
        }
        "action" => {
            let ctx = PluginActionContext {
                mode: RuleMode::Userspace,
                host: Some("example.com".to_owned()),
                port: 443,
                proto: "tls".to_owned(),
                payload: vec![0x16, 0x03, 0x01, 0x00, 0x00],
                raw_packet: None,
                params: toml::Table::new(),
            };
            let output = host
                .execute_action(&manifest.name, &ctx)
                .map_err(|e| e.to_string())?;
            println!(
                "action output: chunks={} drop={} delay_ms={} low_ttl={}",
                output.chunks.len(),
                output.drop_original,
                output.delay_ms,
                output.low_ttl_first
            );
            crate::logging::debug("action plugin test completed");
        }
        "matcher" => {
            let ctx = PluginMatchContext {
                host: Some("example.com".to_owned()),
                port: 443,
                proto: "tcp".to_owned(),
                payload: vec![0x16, 0x03, 0x01, 0x00, 0x00],
            };
            let matched = host
                .matches(&manifest.name, &ctx, &toml::Table::new())
                .map_err(|e| e.to_string())?;
            println!("matcher output: matched={matched}");
        }
        other => return Err(format!("unsupported plugin kind: {other}")),
    }
    println!("plugin test: ok");
    Ok(())
}

pub fn cmd_net_rules(args: NetRulesArgs) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let action: &[&str] = match &args.command {
            NetRulesCmd::Status => &["list", "table", "inet", "mimify"],
            NetRulesCmd::Clean => &["delete", "table", "inet", "mimify"],
        };
        let output = std::process::Command::new("nft")
            .args(action)
            .output()
            .map_err(|e| format!("nft: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if matches!(&args.command, NetRulesCmd::Status) {
            if !stdout.trim().is_empty() {
                println!("{}", stdout.trim());
            }
            if !output.status.success() {
                println!("mimify nft table: absent ({})", stderr.trim());
            }
            return Ok(());
        }
        if output.status.success() {
            println!("mimify nft table removed");
            Ok(())
        } else {
            Err(stderr.trim().to_owned())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        Err("nftables table control is only supported on Linux".to_owned())
    }
}
