//! Canary token generation, constant-time comparison, and matching rules.

pub(crate) mod adapter;
pub(crate) mod domain;

pub use adapter::{OsTokenSource, load_or_create_token_file};
pub(crate) use domain::TokenSource;
pub use domain::{
    CanaryError, CanaryMatch, CanarySpec, CanaryToken, MatchedVia, constant_time_eq, match_canary,
    token_matches_decoded,
};
