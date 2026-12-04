//! Configuration loading, schema validation, and runtime resolution.

pub(crate) mod adapter;
pub(crate) mod domain;
pub(crate) mod usecase;

pub use adapter::{TomlConfigLoader, parse_config_toml_str};
pub use domain::{
    ConfigError, DEFAULT_EVIDENCE_LOG_PATH, HARD_MAX_CONNECTIONS, HARD_MAX_LOG_BYTES,
    HARD_MAX_STALL_MS, HARD_MAX_STALL_STEPS, HARD_MAX_STALLED_CONNECTIONS, LureConfig,
    ResolvedConfig, is_loopback_addr,
};
pub use usecase::{ConfigSource, load_and_resolve_config};
