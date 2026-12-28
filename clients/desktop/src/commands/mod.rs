pub mod check;
pub mod extras;
pub mod manage;
pub mod run;

use crate::Cli;

pub fn dispatch(cli: Cli) -> Result<(), String> {
    let config_dir = cli.config_dir;
    match cli.command {
        None | Some(crate::Commands::Menu) => crate::menu::run(config_dir),
        Some(crate::Commands::Run(args)) => run::cmd_run(config_dir, args),
        Some(crate::Commands::Test(args)) => check::cmd_test(config_dir, args),
        Some(crate::Commands::Tune(args)) => check::cmd_tune(config_dir, args),
        Some(crate::Commands::Service(args)) => extras::cmd_service(config_dir, args),
    }
}
