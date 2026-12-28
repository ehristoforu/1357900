mod commands;
mod logging;
mod menu;
mod setup;

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "mimify",
    version,
    about = "Local cross-platform network traffic modification toolkit"
)]
pub struct Cli {
    #[arg(long, global = true, env = "MIMIFY_CONFIG_DIR")]
    pub config_dir: Option<PathBuf>,
    #[arg(long, global = true, default_value = "info")]
    pub log_level: String,
    #[arg(long, global = true)]
    pub log_json: bool,
    #[arg(long, global = true)]
    pub log_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    #[command(about = "Интерактивное меню (режим по умолчанию)")]
    Menu,
    Run(RunArgs),
    Test(TestArgs),
    Tune(TuneArgs),
    Service(ServiceArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ModeArg {
    Auto,
    Userspace,
    Packet,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(short, long)]
    pub strategy: Option<String>,
    #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
    pub mode: ModeArg,
    #[arg(long, default_value = "127.0.0.1:1080")]
    pub listen: SocketAddr,
    #[arg(short = 'i', long)]
    pub interface: Option<String>,
    #[arg(long, default_value_t = 200)]
    pub queue_num: u16,
    #[arg(long)]
    pub game_filter: bool,
    #[arg(long)]
    pub gso: bool,
    #[arg(long = "exclude-cidr")]
    pub exclude_cidr: Vec<String>,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct StrategiesArgs {
    #[command(subcommand)]
    pub command: StrategiesCmd,
}

#[derive(Debug, Subcommand)]
pub enum StrategiesCmd {
    List,
    Show {
        id: String,
    },
    Validate {
        path: Option<PathBuf>,
        #[arg(long)]
        all: bool,
    },
    Init {
        name: String,
        #[arg(long, value_enum, default_value_t = ModeArg::Packet)]
        mode: ModeArg,
    },
}

#[derive(Debug, Args)]
pub struct PayloadsArgs {
    #[command(subcommand)]
    pub command: PayloadsCmd,
}

#[derive(Debug, Subcommand)]
pub enum PayloadsCmd {
    List,
    Show {
        name: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        sni: Option<String>,
        #[arg(long)]
        len: Option<usize>,
    },
}

#[derive(Debug, Args)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: PluginsCmd,
}

#[derive(Debug, Subcommand)]
pub enum PluginsCmd {
    List,
    Check { path: PathBuf },
    New(PluginsCmdNew),
    Test { path: PathBuf },
}

#[derive(Debug, Args)]
pub struct PluginsCmdNew {
    pub name: String,
    #[arg(long, default_value = "payload")]
    pub kind: String,
    #[arg(long, default_value = "wat")]
    pub lang: String,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    pub host: String,
    #[arg(long, default_value = "tls")]
    pub proto: String,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub ip: Option<String>,
    #[arg(short, long)]
    pub strategy: Option<String>,
}

#[derive(Debug, Args)]
pub struct DiagnoseArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long, default_value_t = 3000)]
    pub timeout_ms: u64,
}

#[derive(Debug, Args)]
pub struct ServiceArgs {
    #[arg(short, long, global = true)]
    pub strategy: Option<String>,
    #[command(subcommand)]
    pub command: ServiceCmd,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCmd {
    Install,
    Uninstall,
    Status,
    Start,
    Stop,
    Restart,
}

#[derive(Debug, Args)]
pub struct PacksArgs {
    #[command(subcommand)]
    pub command: PacksCmd,
}

#[derive(Debug, Subcommand)]
pub enum PacksCmd {
    List,
    #[command(alias = "add")]
    Install {
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    Remove {
        name: String,
    },
    Validate {
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct NetRulesArgs {
    #[command(subcommand)]
    pub command: NetRulesCmd,
}

#[derive(Debug, Subcommand)]
pub enum NetRulesCmd {
    Status,
    Clean,
}

#[derive(Debug, Args)]
pub struct ListsArgs {
    #[command(subcommand)]
    pub command: ListsCmd,
}

#[derive(Debug, Subcommand)]
pub enum ListsCmd {
    List,
    Show { name: String },
}

#[derive(Debug, Args)]
pub struct TestArgs {
    pub host: Option<String>,
    #[arg(short, long)]
    pub strategy: Option<String>,
    #[arg(long, default_value_t = 3000)]
    pub timeout_ms: u64,
    #[arg(long)]
    pub diagnose: bool,
}

#[derive(Debug, Args)]
pub struct TuneArgs {
    #[arg(short, long)]
    pub strategy: Option<String>,
    #[arg(long, default_value_t = 3000)]
    pub timeout_ms: u64,
    #[arg(long, default_value_t = 5)]
    pub max_targets: usize,
    #[arg(long = "profile")]
    pub network_profile: Option<String>,
    #[arg(long)]
    pub interface: Option<String>,
    #[arg(long)]
    pub ssid: Option<String>,
    #[arg(long)]
    pub asn: Option<String>,
    #[arg(long)]
    pub no_save: bool,
}

fn main() {
    let cli = Cli::parse();
    logging::init(&cli.log_level, cli.log_json, cli.log_file.clone());
    if let Err(error) = commands::dispatch(cli) {
        logging::error(&error);
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
