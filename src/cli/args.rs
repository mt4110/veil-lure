//! Hand-written CLI argument parser rejecting unknown arguments.

use std::path::PathBuf;

/// Parsed CLI subcommand and flags.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Start the local decoy HTTP server (`serve`).
    Serve {
        /// Optional path to TOML configuration.
        config_path: Option<PathBuf>,
        /// Required alongside non-loopback `bind_addr`.
        allow_non_local: bool,
    },
    /// Validate configuration and lure packs without starting the server.
    CheckConfig {
        /// Optional path to TOML configuration.
        config_path: Option<PathBuf>,
        /// Allow non-loopback `bind_addr` during check.
        allow_non_local: bool,
    },
    /// Verify a local evidence JSONL log file in read-only mode.
    VerifyLog {
        /// Path to the JSONL evidence file.
        log_path: PathBuf,
    },
    /// Print usage text.
    Help,
    /// Print binary version.
    Version,
}

/// Parses CLI arguments (excluding program name).
///
/// # Errors
/// Returns a user-facing error message for missing or unknown arguments.
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    let Some(first) = args.first() else {
        return Err(
            "missing subcommand (expected 'serve', 'check-config', or 'verify-log')".to_string(),
        );
    };

    match first.as_str() {
        "-h" | "--help" => {
            if args.len() > 1 {
                return Err(format!("unexpected argument after {first}: {}", args[1]));
            }
            Ok(CliCommand::Help)
        }
        "-V" | "--version" => {
            if args.len() > 1 {
                return Err(format!("unexpected argument after {first}: {}", args[1]));
            }
            Ok(CliCommand::Version)
        }
        "serve" => {
            parse_config_flags(&args[1..]).map(|(config_path, allow_non_local)| CliCommand::Serve {
                config_path,
                allow_non_local,
            })
        }
        "check-config" => parse_config_flags(&args[1..]).map(|(config_path, allow_non_local)| {
            CliCommand::CheckConfig {
                config_path,
                allow_non_local,
            }
        }),
        "verify-log" => parse_verify_log_args(&args[1..]),
        other => Err(format!("unknown subcommand or flag: {other}")),
    }
}

fn parse_config_flags(rest: &[String]) -> Result<(Option<PathBuf>, bool), String> {
    let mut config_path = None;
    let mut allow_non_local = false;
    let mut idx = 0usize;

    while idx < rest.len() {
        match rest[idx].as_str() {
            "-h" | "--help" => {
                return Err("use 'veil-lure --help' for command usage".to_string());
            }
            "--allow-non-local" => {
                allow_non_local = true;
                idx += 1;
            }
            "-c" | "--config" => {
                let Some(val) = rest.get(idx + 1) else {
                    return Err(format!("{} requires a file path", rest[idx]));
                };
                config_path = Some(PathBuf::from(val));
                idx += 2;
            }
            unknown => return Err(format!("unknown argument: {unknown}")),
        }
    }

    Ok((config_path, allow_non_local))
}

fn parse_verify_log_args(rest: &[String]) -> Result<CliCommand, String> {
    let Some(path) = rest.first() else {
        return Err("verify-log requires <PATH>".to_string());
    };
    if path.starts_with('-') {
        return Err(format!("unknown flag for verify-log: {path}"));
    }
    if rest.len() > 1 {
        return Err(format!("unexpected extra argument: {}", rest[1]));
    }
    Ok(CliCommand::VerifyLog {
        log_path: PathBuf::from(path),
    })
}

/// Returns CLI help text.
#[must_use]
pub const fn usage_text() -> &'static str {
    "veil-lure - local-first HTTP decoy server for AI agent canary detection\n\
     \n\
     USAGE:\n\
       veil-lure serve [-c <CONFIG>] [--allow-non-local]\n\
       veil-lure check-config [-c <CONFIG>] [--allow-non-local]\n\
       veil-lure verify-log <PATH>\n\
       veil-lure --help | --version\n\
     \n\
     SUBCOMMANDS:\n\
       serve          Start the local decoy HTTP server (default bind: 127.0.0.1:8080)\n\
       check-config   Validate config TOML and lure packs without starting the server\n\
       verify-log     Verify a local JSON Lines evidence file (read-only)\n\
     \n\
     EXIT CODES:\n\
       0  Success\n\
       1  Configuration, pack, log verification, or runtime error\n\
       2  Invalid CLI arguments"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parses_valid_subcommands_and_rejects_unknown() {
        assert_eq!(
            parse_cli_args(&s(&["serve", "-c", "a.toml", "--allow-non-local"])).unwrap(),
            CliCommand::Serve {
                config_path: Some(PathBuf::from("a.toml")),
                allow_non_local: true,
            }
        );
        assert_eq!(
            parse_cli_args(&s(&["check-config"])).unwrap(),
            CliCommand::CheckConfig {
                config_path: None,
                allow_non_local: false,
            }
        );
        assert_eq!(
            parse_cli_args(&s(&["verify-log", "ev.jsonl"])).unwrap(),
            CliCommand::VerifyLog {
                log_path: PathBuf::from("ev.jsonl"),
            }
        );
        assert!(parse_cli_args(&s(&["serve", "--bogus"])).is_err());
        assert!(parse_cli_args(&s(&[])).is_err());
    }
}
