//! CLI argument parsing and subcommands (`serve`, `check-config`, `verify-log`).

pub(crate) mod args;
pub(crate) mod check_config;
pub(crate) mod serve;
pub(crate) mod verify_log;

use std::process::ExitCode;

pub use args::{CliCommand, parse_cli_args, usage_text};

/// Runs the CLI command and returns the documented exit code (`0`, `1`, or `2`).
pub fn run_from_env() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&raw_args) {
        Ok(CliCommand::Help) => {
            println!("{}", usage_text());
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Version) => {
            println!(
                "veil-lure {} (commit {})",
                env!("CARGO_PKG_VERSION"),
                env!("VEIL_GIT_SHA")
            );
            ExitCode::SUCCESS
        }
        Ok(CliCommand::Serve {
            config_path,
            allow_non_local,
        }) => serve::execute(config_path.as_deref(), allow_non_local),
        Ok(CliCommand::CheckConfig {
            config_path,
            allow_non_local,
        }) => check_config::execute(config_path.as_deref(), allow_non_local),
        Ok(CliCommand::VerifyLog { log_path }) => verify_log::execute(&log_path),
        Err(msg) => {
            eprintln!("argument error: {msg}");
            eprintln!("Run 'veil-lure --help' for usage.");
            ExitCode::from(2)
        }
    }
}
