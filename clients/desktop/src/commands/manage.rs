use std::fs;
use std::path::PathBuf;

use mimify_core::{parse_strategy, PluginRuntime, ResourceStore};
use mimify_payloads::PayloadVars;
use mimify_wasm::{WasmLimits, WasmPluginHost};

use crate::setup;
use crate::{
    ListsArgs, ListsCmd, ModeArg, PayloadsArgs, PayloadsCmd, PluginsArgs, PluginsCmd,
    StrategiesArgs, StrategiesCmd,
};

pub fn cmd_strategies(config_dir: Option<PathBuf>, args: StrategiesArgs) -> Result<(), String> {
    match args.command {
        StrategiesCmd::List => {
            let engine = setup::build_engine(config_dir, None)?;
            for strategy in engine.strategies() {
                let meta = &strategy.compiled.meta;
                println!(
                    "{:<28} {:<10} {}",
                    meta.id,
                    format!("{:?}", meta.mode).to_ascii_lowercase(),
                    meta.description
                );
            }
            Ok(())
        }
        StrategiesCmd::Show { id } => {
            let engine = setup::build_engine(config_dir, None)?;
            let strategy = engine
                .strategy(&id)
                .ok_or_else(|| format!("strategy not found: {id}"))?;
            println!("id: {}", strategy.compiled.meta.id);
            println!("mode: {:?}", strategy.compiled.meta.mode);
            println!("description: {}", strategy.compiled.meta.description);
            println!("source: {}", strategy.source);
            for (index, rule) in strategy.compiled.rules.iter().enumerate() {
                let proto = format!("{:?}", rule.proto).to_ascii_lowercase();
                let ports = rule
                    .ports
                    .as_ref()
                    .map(|ports| format!("{ports:?}"))
                    .unwrap_or_else(|| "any".to_owned());
                let steps: Vec<&str> = rule.steps.iter().map(|step| step.action_name()).collect();
                println!(
                    "rule {index}: proto={proto} port={ports} mode={:?} steps={}",
                    rule.mode,
                    steps.join(",")
                );
            }
            Ok(())
        }
        StrategiesCmd::Validate { path, all } => {
            if all {
                let resources = ResourceStore::new(config_dir);
                let mut failures = 0usize;
                let mut total = 0usize;
                for (name, text) in resources.strategy_texts() {
                    total += 1;
                    match parse_strategy(&text) {
                        Ok(strategy) => println!(
                            "ok: {name} -> {} ({} rules)",
                            strategy.meta.id,
                            strategy.rules.len()
                        ),
                        Err(error) => {
                            failures += 1;
                            println!("error: {name}: {error}");
                        }
                    }
                }
                if failures > 0 {
                    Err(format!("{failures}/{total} strategies failed validation"))
                } else {
                    println!("{total} strategies valid");
                    Ok(())
                }
            } else {
                let path = path.ok_or_else(|| "provide a path or --all".to_owned())?;
                let text = fs::read_to_string(&path).map_err(|e| e.to_string())?;
                parse_strategy(&text)
                    .map(|strategy| {
                        println!(
                            "ok: {} ({} rules, {} chains)",
                            strategy.meta.id,
                            strategy.rules.len(),
                            strategy.chains.len()
                        );
                    })
                    .map_err(|e| e.to_string())
            }
        }
        StrategiesCmd::Init { name, mode } => {
            let dir = setup::effective_config_dir(config_dir.as_deref())
                .unwrap_or_else(|| PathBuf::from("."));
            let target_dir = dir.join("strategies");
            fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
            let path = target_dir.join(format!("{name}.toml"));
            if path.exists() {
                return Err(format!("file already exists: {}", path.display()));
            }
            let template = match mode {
                ModeArg::Userspace => userspace_template(&name),
                _ => packet_template(&name),
            };
            fs::write(&path, template).map_err(|e| e.to_string())?;
            println!("created {}", path.display());
            Ok(())
        }
    }
}

fn packet_template(name: &str) -> String {
    format!(
        r#"[meta]
id = "{name}"
description = "custom packet strategy"
mode = "packet"

[match]
exclude_hostlist = ["lists/list-direct.txt"]

[[rule]]
proto = "tls"
port = 443
mode = "packet"
steps = [
  {{ action = "fake", payload = "tls_clienthello_cdn_static", fake_sni = "static.example.net", fooling = ["badseq", "md5sig"], ttl = 5, repeats = 2 }},
  {{ action = "multidisorder", pos = ["1", "sni", "midsld"], seqovl = 1 }},
]
"#
    )
}

fn userspace_template(name: &str) -> String {
    format!(
        r#"[meta]
id = "{name}"
description = "custom userspace strategy"
mode = "userspace"

[match]
exclude_hostlist = ["lists/list-direct.txt"]

[[rule]]
proto = "tls"
port = [443, 8443]
mode = "userspace"
steps = [
  {{ action = "split", pos = ["sni", "midsld", "sniext"], delay_ms = 3 }},
  {{ action = "oob", pos = "2", byte = "0x00" }},
]

[[rule]]
proto = "http"
port = 80
mode = "userspace"
steps = [
  {{ action = "http_mix", host_case = true, space_after_colon = true }},
  {{ action = "split", pos = ["host", "midsld"], delay_ms = 3 }},
]
"#
    )
}

pub fn cmd_payloads(config_dir: Option<PathBuf>, args: PayloadsArgs) -> Result<(), String> {
    match args.command {
        PayloadsCmd::List => {
            for name in mimify_payloads::PAYLOAD_NAMES {
                println!("{name}");
            }
            Ok(())
        }
        PayloadsCmd::Show {
            name,
            host,
            sni,
            len,
        } => {
            let engine = setup::build_engine(config_dir, None)?;
            let vars = PayloadVars { host, sni, len };
            let bytes = engine
                .payloads()
                .resolve(&name, &vars, &toml::Table::new())
                .map_err(|e| e.to_string())?;
            println!("payload {name}: {} bytes", bytes.len());
            match std::str::from_utf8(&bytes) {
                Ok(text) if text.chars().all(|c| !c.is_control() || c.is_whitespace()) => {
                    print!("{text}");
                    if !text.ends_with('\n') {
                        println!();
                    }
                }
                _ => {
                    let limit = bytes.len().min(256);
                    let hex: Vec<String> =
                        bytes[..limit].iter().map(|b| format!("{b:02x}")).collect();
                    println!("{}", hex.join(" "));
                }
            }
            Ok(())
        }
    }
}

pub fn cmd_plugins(config_dir: Option<PathBuf>, args: PluginsArgs) -> Result<(), String> {
    let effective = setup::effective_config_dir(config_dir.as_deref());
    match args.command {
        PluginsCmd::List => {
            let host = setup::load_plugin_host(effective.as_deref())?;
            for manifest in host.manifests() {
                println!(
                    "{:<24} {:<8} {}",
                    manifest.name, manifest.kind, manifest.description
                );
            }
            Ok(())
        }
        PluginsCmd::Check { path } => {
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            let mut host = WasmPluginHost::new(WasmLimits::default());
            let manifest = host.add_plugin(bytes).map_err(|e| e.to_string())?;
            println!(
                "ok: {} kind={} description={}",
                manifest.name, manifest.kind, manifest.description
            );
            Ok(())
        }
        PluginsCmd::New(args) => crate::commands::extras::cmd_plugin_new(config_dir, args),
        PluginsCmd::Test { path } => crate::commands::extras::cmd_plugin_test(config_dir, path),
    }
}

pub fn cmd_lists(config_dir: Option<PathBuf>, args: ListsArgs) -> Result<(), String> {
    let resources = ResourceStore::new(config_dir);
    match args.command {
        ListsCmd::List => {
            for name in resources.list_names() {
                println!("{name}");
            }
            Ok(())
        }
        ListsCmd::Show { name } => {
            let text = resources
                .read_list(&name)
                .ok_or_else(|| format!("list not found: {name}"))?;
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            Ok(())
        }
    }
}
