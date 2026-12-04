//! TOML configuration adapter using `toml` + `serde` with `deny_unknown_fields`.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::domain::{ConfigError, LureConfig};
use super::usecase::ConfigSource;
use crate::contain::{ContainKeyKind, ContainMode};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawContainConfig {
    mode: Option<ContainMode>,
    ttl_secs: Option<u64>,
    max_clients: Option<usize>,
    key: Option<ContainKeyKind>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTomlConfig {
    bind_addr: Option<String>,
    port: Option<u16>,
    canary_path: Option<String>,
    canary_token: Option<String>,
    token_file: Option<PathBuf>,
    stall_delay_ms: Option<u64>,
    max_stall_ms: Option<u64>,
    max_stall_steps: Option<u32>,
    max_connections: Option<usize>,
    max_stalled_connections: Option<usize>,
    evidence_log_path: Option<PathBuf>,
    evidence_stdout: Option<bool>,
    evidence_max_bytes: Option<u64>,
    evidence_rate_limit_per_min: Option<u32>,
    pack_dirs: Option<Vec<PathBuf>>,
    contain: Option<RawContainConfig>,
}

/// Loads [`LureConfig`] from a TOML file on disk.
#[derive(Debug, Default, Clone, Copy)]
pub struct TomlConfigLoader;

impl ConfigSource for TomlConfigLoader {
    fn load(&self, path: Option<&Path>) -> Result<LureConfig, ConfigError> {
        let Some(file_path) = path else {
            return Ok(LureConfig::default());
        };
        let raw = fs::read_to_string(file_path)?;
        let base_dir = file_path.parent().filter(|p| !p.as_os_str().is_empty());
        parse_config_toml(&raw, base_dir)
    }
}

/// Parses a TOML configuration string with strict unknown-field rejection.
///
/// # Errors
/// Returns [`ConfigError::Parse`] if TOML syntax or field types are invalid.
pub fn parse_config_toml_str(raw: &str) -> Result<LureConfig, ConfigError> {
    parse_config_toml(raw, None)
}

pub(crate) fn parse_config_toml(
    raw: &str,
    base_dir: Option<&Path>,
) -> Result<LureConfig, ConfigError> {
    let parsed: RawTomlConfig =
        toml::from_str(raw).map_err(|err| ConfigError::Parse(err.to_string()))?;

    let mut cfg = LureConfig::default();
    if let Some(v) = parsed.bind_addr {
        cfg.bind_addr = v;
    }
    if let Some(v) = parsed.port {
        cfg.port = v;
    }
    if parsed.canary_path.is_some() {
        cfg.canary_path = parsed.canary_path;
    }
    if parsed.canary_token.is_some() {
        cfg.canary_token = parsed.canary_token;
    }
    if let Some(token_file) = parsed.token_file {
        cfg.token_file = Some(resolve_relative(base_dir, token_file));
    }
    if let Some(v) = parsed.stall_delay_ms {
        cfg.stall_delay_ms = v;
    }
    if let Some(v) = parsed.max_stall_ms {
        cfg.max_stall_ms = v;
    }
    if let Some(v) = parsed.max_stall_steps {
        cfg.max_stall_steps = v;
    }
    if let Some(v) = parsed.max_connections {
        cfg.max_connections = v;
    }
    if let Some(v) = parsed.max_stalled_connections {
        cfg.max_stalled_connections = v;
    }
    if let Some(log_path) = parsed.evidence_log_path {
        cfg.evidence_log_path = Some(log_path);
    }
    if let Some(v) = parsed.evidence_stdout {
        cfg.evidence_stdout = v;
    }
    if let Some(v) = parsed.evidence_max_bytes {
        cfg.evidence_max_bytes = v;
    }
    if let Some(v) = parsed.evidence_rate_limit_per_min {
        cfg.evidence_rate_limit_per_min = v;
    }
    if let Some(dirs) = parsed.pack_dirs {
        cfg.pack_dirs = dirs
            .into_iter()
            .map(|dir| resolve_relative(base_dir, dir))
            .collect();
    }
    if let Some(contain) = parsed.contain {
        if let Some(mode) = contain.mode {
            cfg.contain.mode = mode;
        }
        if let Some(ttl_secs) = contain.ttl_secs {
            cfg.contain.ttl_secs = ttl_secs;
        }
        if let Some(max_clients) = contain.max_clients {
            cfg.contain.max_clients = max_clients;
        }
        if let Some(key) = contain.key {
            cfg.contain.key = key;
        }
    }

    Ok(cfg)
}

fn resolve_relative(base_dir: Option<&Path>, path: PathBuf) -> PathBuf {
    if path.is_relative()
        && let Some(base) = base_dir
    {
        return base.join(path);
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_toml_and_rejects_unknown_fields() {
        let valid = r#"
bind_addr = "127.0.0.1"
port = 9090
stall_delay_ms = 1_000
pack_dirs = ["packs/api-docs"]
"#;
        let cfg = parse_config_toml(valid, Some(Path::new("examples"))).expect("valid toml");
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.stall_delay_ms, 1000);
        assert_eq!(
            cfg.pack_dirs,
            vec![PathBuf::from("examples/packs/api-docs")]
        );

        let unknown = r#"unknown_key = "foo""#;
        assert!(matches!(
            parse_config_toml(unknown, None),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn rejects_invalid_toml_syntax_and_double_underscores() {
        let bad = "stall_delay_ms = 1__0";
        assert!(matches!(
            parse_config_toml(bad, None),
            Err(ConfigError::Parse(_))
        ));
    }
}
