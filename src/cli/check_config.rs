//! `check-config` subcommand implementation (offline, zero network).

use std::path::Path;
use std::process::ExitCode;

use crate::config::{ConfigSource, TomlConfigLoader};
use crate::lure::load_lure_pack;

pub(crate) fn execute(config_path: Option<&Path>, allow_non_local: bool) -> ExitCode {
    let loader = TomlConfigLoader;
    let config = match loader.load(config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("config error: {err}");
            return ExitCode::from(1);
        }
    };

    if let Err(err) = config.validate(allow_non_local) {
        eprintln!("config validation failed: {err}");
        return ExitCode::from(1);
    }

    let mut total_warnings = 0usize;
    for dir in &config.pack_dirs {
        match load_lure_pack(dir) {
            Ok(pack) => {
                for warning in &pack.warnings {
                    total_warnings += 1;
                    eprintln!("pack warning ({}): {warning}", dir.display());
                }
                println!(
                    "pack ok: {} ({} pages, {})",
                    pack.manifest.name,
                    pack.manifest.pages.len(),
                    dir.display()
                );
            }
            Err(err) => {
                eprintln!("pack error ({}): {err}", dir.display());
                return ExitCode::from(1);
            }
        }
    }

    println!(
        "config ok (bind={}, port={}, packs={}, warnings={total_warnings})",
        config.bind_addr,
        config.port,
        config.pack_dirs.len()
    );
    ExitCode::SUCCESS
}
