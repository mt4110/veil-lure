//! In-memory containment policy engine for isolating canary-following clients.

pub mod adapter;
pub mod domain;
pub mod usecase;

pub use adapter::InMemoryLruContainStore;
pub use domain::{
    ClientKey, ContainDecision, ContainKeyKind, ContainMode, ContainPolicy, ContainState,
    DEFAULT_CONTAIN_MAX_CLIENTS, DEFAULT_CONTAIN_TTL_SECS, HARD_MAX_CONTAIN_CLIENTS,
    HARD_MAX_CONTAIN_TTL_SECS,
};
pub use usecase::{ContainEngine, ContainOutcome, ContainStore};
