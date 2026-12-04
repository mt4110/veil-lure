//! Binary entry point delegating immediately to [`veil_lure::cli`].

use std::process::ExitCode;

fn main() -> ExitCode {
    veil_lure::cli::run_from_env()
}
