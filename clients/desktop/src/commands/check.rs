use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mimify_autopilot::{
    default_targets, diagnose, probe_strategy, tune, AutopilotStore, ProbeTarget, TuneConfig,
    TuneReport,
};

use crate::setup;
use crate::{TestArgs, TuneArgs};

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}

fn parse_target(value: &str) -> ProbeTarget {
    if let Some((host, port)) = value.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            if !host.is_empty() {
                return ProbeTarget::new(host, port);
            }
        }
    }
    ProbeTarget::new(value, 443)
}

fn print_report(report: &TuneReport) {
    println!("profile: {}", report.profile.key());
    for entry in report.entries.iter().take(12) {
        println!(
            "{:>8}  {}/{}  {:>4}ms  {}",
            entry.score,
            entry.success_count,
            entry.total_count,
            entry.avg_latency_ms,
            entry.strategy_id
        );
    }
    match &report.best {
        Some(best) => println!("best: {best}"),
        None => println!("best: none"),
    }
}

pub fn cmd_test(config_dir: Option<PathBuf>, args: TestArgs) -> Result<(), String> {
    let engine = setup::build_engine(config_dir, None)?;
    let timeout = Duration::from_millis(args.timeout_ms.clamp(200, 30_000));
    runtime()?.block_on(async {
        if args.diagnose || (args.strategy.is_none() && args.host.is_none()) {
            let diagnosis = diagnose(Arc::clone(&engine), timeout, None).await;
            println!("condition: {:?}", diagnosis.condition);
            println!("detail: {}", diagnosis.detail);
            println!(
                "primary_reachable={} secondary_reachable={}",
                diagnosis.primary_reachable, diagnosis.secondary_reachable
            );
        }
        let targets = match &args.host {
            Some(host) => vec![parse_target(host)],
            None => default_targets(&engine),
        };
        if let Some(strategy) = &args.strategy {
            if engine.strategy(strategy).is_none() {
                return Err(format!("strategy not found: {strategy}"));
            }
            for target in &targets {
                let result =
                    probe_strategy(Arc::clone(&engine), strategy, target, timeout, None).await;
                println!(
                    "{} {}:{} success={} latency={}ms failure={:?}",
                    result.strategy_id,
                    result.target,
                    result.port,
                    result.success,
                    result.latency_ms,
                    result.failure
                );
            }
        } else if args.host.is_some() {
            let profile = setup::default_profile(None, None, None);
            let mut config = TuneConfig::new(profile, targets);
            config.timeout = timeout;
            config.max_targets = 1;
            let report = tune(Arc::clone(&engine), config).await;
            print_report(&report);
        }
        Ok::<(), String>(())
    })
}

pub fn cmd_tune(config_dir: Option<PathBuf>, args: TuneArgs) -> Result<(), String> {
    let engine = setup::build_engine(config_dir.clone(), None)?;
    if let Some(strategy) = &args.strategy {
        if engine.strategy(strategy).is_none() {
            return Err(format!("strategy not found: {strategy}"));
        }
    }
    let mut profile = setup::default_profile(args.network_profile, args.interface, args.ssid);
    if args.asn.is_some() {
        profile.asn = args.asn.clone();
    }
    let targets = default_targets(&engine);
    let timeout = Duration::from_millis(args.timeout_ms.clamp(200, 30_000));
    let mut config = TuneConfig::new(profile.clone(), targets);
    config.timeout = timeout;
    config.max_targets = args.max_targets.clamp(1, 32);
    if let Some(strategy) = args.strategy.clone() {
        config.strategy_filter = Some(vec![strategy]);
    }
    let report = runtime()?.block_on(tune(Arc::clone(&engine), config));
    print_report(&report);
    if !args.no_save {
        let path = setup::state_path(config_dir.as_deref());
        let mut store = AutopilotStore::load(path.clone());
        store.record_report(&report);
        store.save().map_err(|e| e.to_string())?;
        println!("saved: {}", path.display());
        if let Some(choice) = store.choose_for_network(&profile) {
            println!("selected for profile: {}", choice.strategy_id);
        }
        if let Some(toml) = mimify_autopilot::synthesize_strategy_toml(&engine, &report, 3) {
            if let Some(dir) = setup::effective_config_dir(config_dir.as_deref()) {
                let strategies = dir.join("strategies");
                let write = std::fs::create_dir_all(&strategies)
                    .and_then(|_| std::fs::write(strategies.join("autopilot-synth.toml"), toml));
                if write.is_ok() {
                    println!(
                        "synthesized chain: {}",
                        strategies.join("autopilot-synth.toml").display()
                    );
                }
            }
        }
    }
    Ok(())
}
