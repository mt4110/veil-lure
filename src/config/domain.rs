//! Domain model, hard caps, and validation rules for `veil-lure` configuration.

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::canary::{
    CanaryError, CanarySpec, CanaryToken, OsTokenSource, TokenSource, load_or_create_token_file,
};
use crate::contain::{ContainPolicy, HARD_MAX_CONTAIN_CLIENTS, HARD_MAX_CONTAIN_TTL_SECS};
use crate::core::{InstanceId, normalize_path};

/// Absolute upper bound for artificial stall delay per request (10 seconds).
pub const HARD_MAX_STALL_MS: u64 = 10_000;

/// Absolute upper bound for continuation lure steps.
pub const HARD_MAX_STALL_STEPS: u32 = 8;

/// Absolute upper bound for concurrent TCP connections.
pub const HARD_MAX_CONNECTIONS: usize = 256;

/// Absolute upper bound for connections simultaneously sleeping in a stall.
pub const HARD_MAX_STALLED_CONNECTIONS: usize = 32;

/// Absolute upper bound for a single local evidence log file (100 MiB).
pub const HARD_MAX_LOG_BYTES: u64 = 100 * 1024 * 1024;

/// Default bind address restricted to loopback.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1";

/// Default listening port.
pub const DEFAULT_PORT: u16 = 8080;

/// Default artificial stall delay in milliseconds.
pub const DEFAULT_STALL_DELAY_MS: u64 = 1_500;

/// Default maximum stall delay in milliseconds.
pub const DEFAULT_MAX_STALL_MS: u64 = 5_000;

/// Default maximum continuation steps.
pub const DEFAULT_MAX_STALL_STEPS: u32 = 5;

/// Default maximum concurrent connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;

/// Default maximum concurrently stalled connections.
pub const DEFAULT_MAX_STALLED_CONNECTIONS: usize = 16;

/// Default local JSON Lines file path for evidence logs.
pub const DEFAULT_EVIDENCE_LOG_PATH: &str = "./veil-lure-evidence.jsonl";

/// Default maximum evidence log file size (10 MiB).
pub const DEFAULT_EVIDENCE_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Default per-source rate limit (events per minute).
pub const DEFAULT_EVIDENCE_RATE_LIMIT_PER_MIN: u32 = 60;

/// Errors returned when loading, parsing, or validating configuration.
#[non_exhaustive]
#[derive(Debug)]
pub enum ConfigError {
    /// Failed to read configuration file from disk.
    Io(std::io::Error),
    /// Failed to parse TOML content.
    Parse(String),
    /// Non-loopback bind address requested without explicit CLI flag.
    NonLocalBindNotAllowed(String),
    /// Invalid configuration field value.
    Validation(String),
    /// Canary token generation or token file error.
    Canary(CanaryError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "failed to read config file: {err}"),
            Self::Parse(msg) => write!(f, "failed to parse TOML config: {msg}"),
            Self::NonLocalBindNotAllowed(addr) => write!(
                f,
                "non-local bind address '{addr}' requires both config setting and --allow-non-local flag"
            ),
            Self::Validation(msg) => write!(f, "invalid configuration: {msg}"),
            Self::Canary(err) => write!(f, "canary configuration error: {err}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Canary(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<CanaryError> for ConfigError {
    fn from(err: CanaryError) -> Self {
        Self::Canary(err)
    }
}

/// Declarative configuration loaded from TOML or defaults.
///
/// Leaving `canary_path` or `canary_token` as `None` instructs `veil-lure`
/// to generate unpredictable per-run values at startup.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LureConfig {
    /// IP address or `localhost` to bind the HTTP listener to.
    pub bind_addr: String,
    /// TCP port to listen on.
    pub port: u16,
    /// Optional explicit canary path; randomized per run when `None`.
    pub canary_path: Option<String>,
    /// Optional explicit canary token; randomized per run when `None`.
    pub canary_token: Option<String>,
    /// Optional path to a `0600` token persistence file.
    pub token_file: Option<PathBuf>,
    /// Delay applied when a canary or continuation step is triggered (milliseconds).
    pub stall_delay_ms: u64,
    /// Configured upper bound for stall delay (milliseconds).
    pub max_stall_ms: u64,
    /// Maximum continuation steps (`/lure/step/1..=N`).
    pub max_stall_steps: u32,
    /// Maximum number of concurrent HTTP connections.
    pub max_connections: usize,
    /// Maximum number of connections allowed to sleep concurrently in stalls.
    pub max_stalled_connections: usize,
    /// Local file path for append-only JSON Lines evidence logs.
    pub evidence_log_path: Option<PathBuf>,
    /// Also emit JSON Lines evidence events to standard output.
    pub evidence_stdout: bool,
    /// Maximum evidence file size in bytes before halting further writes.
    pub evidence_max_bytes: u64,
    /// Maximum recorded evidence events per source IP per minute.
    pub evidence_rate_limit_per_min: u32,
    /// Optional list of decoy pack directories (`pack.toml` + templates).
    pub pack_dirs: Vec<PathBuf>,
    /// Containment policy (`[contain]`, defaults to `mode = "off"`).
    pub contain: ContainPolicy,
}

impl Default for LureConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            port: DEFAULT_PORT,
            canary_path: None,
            canary_token: None,
            token_file: None,
            stall_delay_ms: DEFAULT_STALL_DELAY_MS,
            max_stall_ms: DEFAULT_MAX_STALL_MS,
            max_stall_steps: DEFAULT_MAX_STALL_STEPS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_stalled_connections: DEFAULT_MAX_STALLED_CONNECTIONS,
            evidence_log_path: Some(PathBuf::from(DEFAULT_EVIDENCE_LOG_PATH)),
            evidence_stdout: false,
            evidence_max_bytes: DEFAULT_EVIDENCE_MAX_BYTES,
            evidence_rate_limit_per_min: DEFAULT_EVIDENCE_RATE_LIMIT_PER_MIN,
            pack_dirs: Vec::new(),
            contain: ContainPolicy::default(),
        }
    }
}

/// Fully validated and resolved runtime configuration with randomized per-run values.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    /// Validated declarative settings.
    pub settings: LureConfig,
    /// Concrete canary path and token for this process run.
    pub canary: CanarySpec,
    /// Unique identifier for this server run.
    pub instance_id: InstanceId,
}

impl LureConfig {
    /// Validates configuration invariants without generating random canary values.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if any safety bound or invariant is violated.
    pub fn validate(&self, allow_non_local: bool) -> Result<(), ConfigError> {
        if self.port == 0 {
            return Err(ConfigError::Validation("port must be >= 1".to_string()));
        }

        if !allow_non_local && !is_loopback_addr(&self.bind_addr) {
            return Err(ConfigError::NonLocalBindNotAllowed(self.bind_addr.clone()));
        }

        if let Some(path) = &self.canary_path {
            validate_canary_path(path)?;
        }

        if let Some(token) = &self.canary_token {
            CanaryToken::new(token.clone())?;
        }

        if self.canary_token.is_some() && self.token_file.is_some() {
            return Err(ConfigError::Validation(
                "specify either canary_token or token_file, not both".to_string(),
            ));
        }

        if self.max_stall_ms > HARD_MAX_STALL_MS {
            return Err(ConfigError::Validation(format!(
                "max_stall_ms ({}) exceeds hard limit ({HARD_MAX_STALL_MS})",
                self.max_stall_ms
            )));
        }

        if self.stall_delay_ms > self.max_stall_ms {
            return Err(ConfigError::Validation(format!(
                "stall_delay_ms ({}) must be <= max_stall_ms ({})",
                self.stall_delay_ms, self.max_stall_ms
            )));
        }

        if self.max_stall_steps == 0 || self.max_stall_steps > HARD_MAX_STALL_STEPS {
            return Err(ConfigError::Validation(format!(
                "max_stall_steps ({}) must be within 1..={HARD_MAX_STALL_STEPS}",
                self.max_stall_steps
            )));
        }

        if self.max_connections == 0 || self.max_connections > HARD_MAX_CONNECTIONS {
            return Err(ConfigError::Validation(format!(
                "max_connections ({}) must be within 1..={HARD_MAX_CONNECTIONS}",
                self.max_connections
            )));
        }

        if self.max_stalled_connections == 0
            || self.max_stalled_connections > self.max_connections
            || self.max_stalled_connections > HARD_MAX_STALLED_CONNECTIONS
        {
            return Err(ConfigError::Validation(format!(
                "max_stalled_connections ({}) must be within 1..=min(max_connections={}, {HARD_MAX_STALLED_CONNECTIONS})",
                self.max_stalled_connections, self.max_connections
            )));
        }

        if self.evidence_max_bytes < 1024 || self.evidence_max_bytes > HARD_MAX_LOG_BYTES {
            return Err(ConfigError::Validation(format!(
                "evidence_max_bytes ({}) must be within 1024..={HARD_MAX_LOG_BYTES}",
                self.evidence_max_bytes
            )));
        }

        if self.evidence_log_path.is_none() && !self.evidence_stdout {
            return Err(ConfigError::Validation(
                "at least one local evidence sink (evidence_log_path or evidence_stdout) must be enabled"
                    .to_string(),
            ));
        }

        if self.contain.ttl_secs == 0 || self.contain.ttl_secs > HARD_MAX_CONTAIN_TTL_SECS {
            return Err(ConfigError::Validation(format!(
                "contain.ttl_secs ({}) must be within 1..={HARD_MAX_CONTAIN_TTL_SECS}",
                self.contain.ttl_secs
            )));
        }

        if self.contain.max_clients == 0 || self.contain.max_clients > HARD_MAX_CONTAIN_CLIENTS {
            return Err(ConfigError::Validation(format!(
                "contain.max_clients ({}) must be within 1..={HARD_MAX_CONTAIN_CLIENTS}",
                self.contain.max_clients
            )));
        }

        Ok(())
    }

    /// Validates and resolves per-run randomized canary settings using OS entropy.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on validation, token file, or entropy failure.
    pub fn resolve(self, allow_non_local: bool) -> Result<ResolvedConfig, ConfigError> {
        self.resolve_with(allow_non_local, &OsTokenSource)
    }

    pub(crate) fn resolve_with(
        self,
        allow_non_local: bool,
        rng: &dyn TokenSource,
    ) -> Result<ResolvedConfig, ConfigError> {
        self.validate(allow_non_local)?;

        let canary_path = match &self.canary_path {
            Some(path) => normalize_path(path).map_err(|err| {
                ConfigError::Validation(format!("invalid canary_path '{path}': {err}"))
            })?,
            None => rng.new_canary_path()?,
        };

        let canary_token = if let Some(explicit) = &self.canary_token {
            CanaryToken::new(explicit.clone())?
        } else if let Some(token_file) = &self.token_file {
            load_or_create_token_file(token_file)?
        } else {
            rng.new_canary_token()?
        };

        let instance_id = rng.new_instance_id()?;

        Ok(ResolvedConfig {
            settings: self,
            canary: CanarySpec::new(canary_path, canary_token),
            instance_id,
        })
    }

    /// Returns the socket address string (`host:port`) for binding.
    #[must_use]
    pub fn socket_addr(&self) -> String {
        let host = if self.bind_addr.eq_ignore_ascii_case("localhost") {
            "127.0.0.1"
        } else {
            self.bind_addr.as_str()
        };
        if host.contains(':') {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn validate_canary_path(path: &str) -> Result<(), ConfigError> {
    if path.len() < 2 || !path.starts_with('/') {
        return Err(ConfigError::Validation(
            "canary_path must start with '/' and not be root '/'".to_string(),
        ));
    }
    if path.contains('%') || path.chars().any(char::is_whitespace) {
        return Err(ConfigError::Validation(
            "canary_path must not contain '%' or whitespace".to_string(),
        ));
    }
    let normalized = normalize_path(path)
        .map_err(|err| ConfigError::Validation(format!("invalid canary_path '{path}': {err}")))?;
    if normalized == "/" || normalized.starts_with("/lure/step") {
        return Err(ConfigError::Validation(
            "canary_path must not collide with '/' or '/lure/step'".to_string(),
        ));
    }
    Ok(())
}

/// Checks whether the configured address is strictly a loopback address.
#[must_use]
pub fn is_loopback_addr(addr: &str) -> bool {
    if addr.eq_ignore_ascii_case("localhost") {
        return true;
    }
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_resolves_to_random_canary_per_call() {
        let r1 = LureConfig::default().resolve(false).expect("resolve 1");
        let r2 = LureConfig::default().resolve(false).expect("resolve 2");
        assert_ne!(r1.canary.canary_token, r2.canary.canary_token);
        assert_ne!(r1.canary.canary_path, r2.canary.canary_path);
        assert_eq!(r1.settings.bind_addr, "127.0.0.1");
    }

    #[test]
    fn non_local_bind_is_rejected_without_explicit_flag() {
        let cfg = LureConfig {
            bind_addr: "0.0.0.0".to_string(),
            ..LureConfig::default()
        };
        assert!(matches!(
            cfg.validate(false),
            Err(ConfigError::NonLocalBindNotAllowed(_))
        ));
        assert!(cfg.validate(true).is_ok());
    }

    #[test]
    fn excessive_stall_delay_is_rejected() {
        let cfg = LureConfig {
            max_stall_ms: HARD_MAX_STALL_MS + 1,
            ..LureConfig::default()
        };
        assert!(matches!(
            cfg.validate(false),
            Err(ConfigError::Validation(_))
        ));
    }
}
