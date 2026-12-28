use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use mimify_core::Stats;
use mimify_packet::{run_packet_engine, PacketConfig};
use mimify_userspace::{run_socks5, Socks5Config};
use tokio::sync::watch;

use crate::setup;
use crate::{ModeArg, RunArgs};

fn validate_forced(
    engine: &mimify_core::Engine,
    strategy: Option<String>,
) -> Result<Option<String>, String> {
    if let Some(id) = &strategy {
        let base = id.split('#').next().unwrap_or(id);
        if engine.strategy(base).is_none() {
            return Err(format!("strategy not found: {base}"));
        }
    }
    Ok(strategy)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

pub fn cmd_run(config_dir: Option<PathBuf>, args: RunArgs) -> Result<(), String> {
    let engine = setup::build_engine(config_dir, None)?;
    let forced = validate_forced(&engine, args.strategy)?;
    let use_packet = match args.mode {
        ModeArg::Packet => true,
        ModeArg::Userspace => false,
        ModeArg::Auto => cfg!(windows) || (cfg!(target_os = "linux") && setup::is_admin()),
    };
    if args.dry_run {
        let mode = if use_packet { "packet" } else { "userspace" };
        crate::logging::info(&format!(
            "dry-run run mode={mode} strategy={}",
            forced.as_deref().unwrap_or("auto")
        ));
        println!(
            "dry-run: mode={mode} listen={} queue={} game_filter={} gso={} strategy={}",
            args.listen,
            args.queue_num,
            args.game_filter,
            args.gso,
            forced.as_deref().unwrap_or("auto")
        );
        return Ok(());
    }
    crate::logging::info(&format!(
        "starting run mode={}",
        if use_packet { "packet" } else { "userspace" }
    ));
    if use_packet {
        let rt = runtime()?;
        rt.block_on(run_packet(
            engine,
            forced,
            args.queue_num,
            args.interface,
            args.game_filter,
            args.gso,
            args.exclude_cidr,
        ))
    } else {
        runtime()?.block_on(run_userspace(engine, args.listen, forced))
    }
}

async fn run_userspace(
    engine: Arc<mimify_core::Engine>,
    listen: std::net::SocketAddr,
    forced: Option<String>,
) -> Result<(), String> {
    let (tx, rx) = watch::channel(false);
    let mut config = Socks5Config::new(listen, engine);
    config.forced_strategy = forced;
    println!("mimify userspace SOCKS5 listening on {listen}");
    let mut task = tokio::spawn(async move { run_socks5(config, rx).await });
    tokio::select! {
        result = &mut task => {
            result.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
        }
        _ = tokio::signal::ctrl_c() => {
            let _ = tx.send(true);
            let _ = task.await;
        }
    }
    Ok(())
}

async fn run_packet(
    engine: Arc<mimify_core::Engine>,
    forced: Option<String>,
    queue_num: u16,
    interface: Option<String>,
    game_filter: bool,
    gso: bool,
    exclude_cidr: Vec<String>,
) -> Result<(), String> {
    let stats = Arc::new(Stats::default());
    let local_cidrs = engine
        .resources()
        .read_list("lists/ipset-local.txt")
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut config = PacketConfig::new(engine, stats);
    config.forced_strategy = forced;
    config.queue_num = queue_num;
    config.interface = interface;
    config.game_filter = game_filter;
    config.defrag_gso = gso;
    let mut cidrs: Vec<String> = exclude_cidr;
    cidrs.extend(local_cidrs);
    config.exclude_cidrs = cidrs;
    println!(
        "mimify packet mode queue={} tcp={:?} udp={:?}",
        config.queue_num, config.tcp_ports, config.udp_ports
    );
    if cfg!(target_os = "linux") {
        println!("requires root and nftables; run as root");
    }
    if cfg!(windows) {
        println!("requires administrator rights and WinDivert.dll next to mimify.exe");
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_task = Arc::clone(&shutdown);
    let mut task = tokio::task::spawn_blocking(move || run_packet_engine(config, shutdown_task));
    tokio::select! {
        result = &mut task => {
            result.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
        }
        _ = tokio::signal::ctrl_c() => {
            shutdown.store(true, Ordering::Relaxed);
            if let Ok(result) = task.await {
                result.map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}
