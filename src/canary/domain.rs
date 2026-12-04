//! Domain types and constant-time comparison for canary tokens.

use std::fmt;
use std::hint::black_box;

use serde::{Deserialize, Serialize};

use crate::core::{EventId, InstanceId, RequestView, percent_decode};

/// Minimum token byte length (128 bits) for generated canary tokens.
pub const MIN_RANDOM_TOKEN_BYTES: usize = 16;

/// Errors returned during canary token creation or persistence.
#[non_exhaustive]
#[derive(Debug)]
pub enum CanaryError {
    /// OS random source failed.
    RandomSource(String),
    /// Invalid token format or content.
    InvalidToken(String),
    /// Filesystem I/O failure when reading or writing a token file.
    Io(std::io::Error),
}

impl fmt::Display for CanaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomSource(msg) => write!(f, "random source failure: {msg}"),
            Self::InvalidToken(msg) => write!(f, "invalid canary token: {msg}"),
            Self::Io(err) => write!(f, "canary token file error: {err}"),
        }
    }
}

impl std::error::Error for CanaryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CanaryError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Internal port for generating unpredictable tokens and identifiers.
pub(crate) trait TokenSource: Send + Sync {
    /// Generates `num_bytes` random bytes formatted as lowercase hex (`2 * num_bytes` chars).
    fn random_hex(&self, num_bytes: usize) -> Result<String, CanaryError>;

    /// Generates a fresh 128-bit canary token string.
    fn new_canary_token(&self) -> Result<CanaryToken, CanaryError> {
        let hex = self.random_hex(MIN_RANDOM_TOKEN_BYTES)?;
        CanaryToken::new(format!("vl-{hex}"))
    }

    /// Generates a fresh random canary path with a 64-bit suffix.
    fn new_canary_path(&self) -> Result<String, CanaryError> {
        let suffix = self.random_hex(8)?;
        Ok(format!("/_canary/{suffix}"))
    }

    /// Generates a fresh event identifier.
    fn new_event_id(&self) -> Result<EventId, CanaryError> {
        let hex = self.random_hex(16)?;
        Ok(EventId::new(format!("evt-{hex}")))
    }

    /// Generates a fresh server instance identifier.
    fn new_instance_id(&self) -> Result<InstanceId, CanaryError> {
        let hex = self.random_hex(8)?;
        Ok(InstanceId::new(format!("inst-{hex}")))
    }
}

/// Secret-like canary token value generated per run or loaded from a token file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryToken(String);

impl CanaryToken {
    /// Validates and wraps a canary token string.
    ///
    /// # Errors
    /// Returns [`CanaryError::InvalidToken`] if empty, whitespace-only, or containing control chars.
    pub fn new(raw: impl Into<String>) -> Result<Self, CanaryError> {
        let val = raw.into();
        let trimmed = val.trim();
        if trimmed.is_empty() || trimmed.len() != val.len() {
            return Err(CanaryError::InvalidToken(
                "token must not be empty or have leading/trailing whitespace".to_string(),
            ));
        }
        if val.chars().any(char::is_control) {
            return Err(CanaryError::InvalidToken(
                "token must not contain control characters".to_string(),
            ));
        }
        Ok(Self(val))
    }

    /// Returns the token string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Unified specification for a canary endpoint and its expected token.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanarySpec {
    /// Normalized canary path (e.g., `/_canary/<random>`).
    pub canary_path: String,
    /// Expected canary token.
    pub canary_token: CanaryToken,
}

impl CanarySpec {
    /// Creates a new [`CanarySpec`].
    #[must_use]
    pub fn new(canary_path: impl Into<String>, canary_token: CanaryToken) -> Self {
        Self {
            canary_path: canary_path.into(),
            canary_token,
        }
    }

    /// Returns the relative canary URL (`<path>?token=<token>`).
    #[must_use]
    pub fn relative_url(&self) -> String {
        format!("{}?token={}", self.canary_path, self.canary_token.as_str())
    }
}

/// Channel through which a canary token matched.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedVia {
    /// Token matched via the `token` query parameter.
    Query,
    /// Token matched via the `X-Canary-Token` request header.
    Header,
}

impl MatchedVia {
    /// Returns the canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Header => "header",
        }
    }
}

/// Result of evaluating a request against a [`CanarySpec`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryMatch {
    /// Request path and token matched.
    Matched(MatchedVia),
    /// Request path matched the canary endpoint, but the token was missing, invalid, or duplicate.
    Mismatch,
    /// Request path does not target the canary endpoint.
    NotCanaryPath,
}

/// Compares `provided` against `expected` without short-circuiting on byte mismatches.
#[must_use]
pub fn constant_time_eq(provided: &[u8], expected: &[u8]) -> bool {
    let mut diff = provided.len() ^ expected.len();
    for (idx, &exp_byte) in expected.iter().enumerate() {
        let prov_byte = provided.get(idx).copied().unwrap_or(0);
        diff |= usize::from(prov_byte ^ exp_byte);
    }
    black_box(diff) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryParamState<'a> {
    Absent,
    Single(&'a str),
    Duplicate,
}

fn extract_single_query_param<'a>(query: &'a str, key: &str) -> QueryParamState<'a> {
    let mut found: Option<&'a str> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            if found.is_some() {
                return QueryParamState::Duplicate;
            }
            found = Some(v);
        }
    }
    match found {
        Some(v) => QueryParamState::Single(v),
        None => QueryParamState::Absent,
    }
}

/// Checks whether a token matches the expected [`CanaryToken`] after percent-decoding.
#[must_use]
pub fn token_matches_decoded(raw_candidate: &str, expected: &CanaryToken) -> bool {
    let Ok(decoded) = percent_decode(raw_candidate) else {
        return false;
    };
    constant_time_eq(decoded.as_bytes(), expected.as_str().as_bytes())
}

/// Evaluates whether `req` matches `spec`.
///
/// Duplicate `token=` query parameters are rejected as [`CanaryMatch::Mismatch`]
/// to avoid parameter-pollution ambiguity.
#[must_use]
pub fn match_canary(req: &RequestView, spec: &CanarySpec) -> CanaryMatch {
    if req.path != spec.canary_path {
        return CanaryMatch::NotCanaryPath;
    }

    if let Some(header_val) = req.canary_header.as_deref()
        && token_matches_decoded(header_val, &spec.canary_token)
    {
        return CanaryMatch::Matched(MatchedVia::Header);
    }

    if let Some(query) = req.query.as_deref() {
        match extract_single_query_param(query, "token") {
            QueryParamState::Single(raw_token) => {
                if token_matches_decoded(raw_token, &spec.canary_token) {
                    return CanaryMatch::Matched(MatchedVia::Query);
                }
            }
            QueryParamState::Duplicate | QueryParamState::Absent => {}
        }
    }

    CanaryMatch::Mismatch
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_spec() -> CanarySpec {
        CanarySpec::new(
            "/_canary/test_path",
            CanaryToken::new("vl-test-token-01").expect("valid"),
        )
    }

    fn base_req(path: &str) -> RequestView {
        RequestView::new("GET", path, None, None, "127.0.0.1:50000", None)
    }

    #[test]
    fn constant_time_eq_handles_equal_and_unequal_lengths() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"ab", b"abc"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
    }

    #[test]
    fn match_canary_decodes_percent_encoded_token() {
        let mut req = base_req("/_canary/test_path");
        req.query = Some("token=vl%2Dtest%2Dtoken%2D01".to_string());
        assert_eq!(
            match_canary(&req, &test_spec()),
            CanaryMatch::Matched(MatchedVia::Query)
        );
    }

    #[test]
    fn match_canary_rejects_duplicate_token_query_param() {
        let mut req = base_req("/_canary/test_path");
        req.query = Some("token=vl-test-token-01&token=other".to_string());
        assert_eq!(match_canary(&req, &test_spec()), CanaryMatch::Mismatch);
    }

    #[test]
    fn match_canary_supports_header() {
        let mut req = base_req("/_canary/test_path");
        req.canary_header = Some("vl-test-token-01".to_string());
        assert_eq!(
            match_canary(&req, &test_spec()),
            CanaryMatch::Matched(MatchedVia::Header)
        );
    }
}
