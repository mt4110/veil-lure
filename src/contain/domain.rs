//! Pure domain types for client containment state and decisions.

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Default containment duration in seconds (10 minutes).
pub const DEFAULT_CONTAIN_TTL_SECS: u64 = 600;

/// Default maximum number of tracked client keys in memory.
pub const DEFAULT_CONTAIN_MAX_CLIENTS: usize = 1024;

/// Hard upper bound for containment TTL (24 hours).
pub const HARD_MAX_CONTAIN_TTL_SECS: u64 = 86_400;

/// Hard upper bound for tracked client keys in memory.
pub const HARD_MAX_CONTAIN_CLIENTS: usize = 65_536;

/// Containment operating mode.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainMode {
    /// Disabled (v0.2 behavior).
    #[default]
    Off,
    /// Return `403` on `zone = "real"` pages for contained clients.
    DenyReal,
}

/// Keying strategy used to identify clients for containment.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainKeyKind {
    /// Identify clients by source IP address.
    #[default]
    Ip,
}

/// Declarative containment policy settings.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainPolicy {
    /// Operating mode (`off` by default).
    pub mode: ContainMode,
    /// Containment time-to-live in seconds.
    pub ttl_secs: u64,
    /// Maximum number of client entries retained in memory (LRU).
    pub max_clients: usize,
    /// Client keying strategy.
    pub key: ContainKeyKind,
}

impl Default for ContainPolicy {
    fn default() -> Self {
        Self {
            mode: ContainMode::Off,
            ttl_secs: DEFAULT_CONTAIN_TTL_SECS,
            max_clients: DEFAULT_CONTAIN_MAX_CLIENTS,
            key: ContainKeyKind::Ip,
        }
    }
}

impl ContainPolicy {
    /// Creates a [`ContainPolicy`] with explicit fields.
    #[must_use]
    pub const fn new(
        mode: ContainMode,
        ttl_secs: u64,
        max_clients: usize,
        key: ContainKeyKind,
    ) -> Self {
        Self {
            mode,
            ttl_secs,
            max_clients,
            key,
        }
    }
}

/// Normalized client key used by [`crate::contain::ContainEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientKey(String);

impl ClientKey {
    /// Derives a [`ClientKey`] from a listener `remote_addr` string.
    #[must_use]
    pub fn from_remote_addr(remote_addr: &str, key_kind: ContainKeyKind) -> Self {
        match key_kind {
            ContainKeyKind::Ip => {
                if let Ok(sock) = remote_addr.parse::<SocketAddr>() {
                    Self(sock.ip().to_string())
                } else {
                    Self(remote_addr.trim().to_string())
                }
            }
        }
    }

    /// Returns the string representation of this key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stored containment state for a single client.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainState {
    /// Epoch milliseconds when containment started.
    pub contained_at_millis: u128,
    /// Epoch milliseconds when containment expires.
    pub expires_at_millis: u128,
}

impl ContainState {
    /// Creates a [`ContainState`].
    #[must_use]
    pub const fn new(contained_at_millis: u128, expires_at_millis: u128) -> Self {
        Self {
            contained_at_millis,
            expires_at_millis,
        }
    }

    /// Returns `true` when `now_millis` has reached or passed `expires_at_millis`.
    #[must_use]
    pub const fn is_expired(&self, now_millis: u128) -> bool {
        now_millis >= self.expires_at_millis
    }
}

/// Decision produced by [`crate::contain::ContainEngine`] for an incoming request.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainDecision {
    /// Client is not contained (or containment is `off`); serve normally.
    Allow,
    /// Client is contained and requested a `zone = "real"` page; return `403`.
    DenyReal,
    /// Client is contained and requested a `decoy` or continuation path.
    Loop,
}
