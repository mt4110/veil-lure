//! Configuration loading and resolution usecase.

use std::path::Path;

use super::domain::{ConfigError, LureConfig, ResolvedConfig};

/// Port for loading declarative configuration from a source.
pub trait ConfigSource {
    /// Loads a [`LureConfig`] from `path`, or returns defaults if `path` is `None`.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if reading or parsing fails.
    fn load(&self, path: Option<&Path>) -> Result<LureConfig, ConfigError>;
}

/// Loads, validates, and resolves runtime configuration (including random per-run canary values).
///
/// # Errors
/// Returns [`ConfigError`] if loading, validation, or entropy generation fails.
pub fn load_and_resolve_config(
    source: &impl ConfigSource,
    path: Option<&Path>,
    allow_non_local: bool,
) -> Result<ResolvedConfig, ConfigError> {
    let config = source.load(path)?;
    config.resolve(allow_non_local)
}
