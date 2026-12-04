//! Normalized request representation and pure path/query utilities.

use std::fmt;

/// Errors returned when normalizing an incoming request path.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// Path does not start with `/`.
    MissingLeadingSlash,
    /// Path contains null bytes, control characters, or traversal segments (`..`).
    UnsafeSegment,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingLeadingSlash => f.write_str("request path must start with '/'"),
            Self::UnsafeSegment => f.write_str("request path contains an unsafe segment"),
        }
    }
}

impl std::error::Error for PathError {}

/// Normalized, untrusted HTTP request metadata passed across module boundaries.
///
/// Request bodies are intentionally excluded to avoid storing visitor payloads
/// or credentials.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestView {
    /// HTTP method (e.g., `GET`, `HEAD`, `POST`).
    pub method: String,
    /// Normalized request path without query string.
    pub path: String,
    /// Optional raw query string (without leading `?`).
    pub query: Option<String>,
    /// Optional `User-Agent` header value.
    pub user_agent: Option<String>,
    /// Remote socket address string as observed by the listener.
    pub remote_addr: String,
    /// Optional `X-Canary-Token` header value if provided by the client.
    pub canary_header: Option<String>,
}

impl RequestView {
    /// Constructs a [`RequestView`] from parsed request components.
    #[must_use]
    pub fn new(
        method: impl Into<String>,
        path: impl Into<String>,
        query: Option<String>,
        user_agent: Option<String>,
        remote_addr: impl Into<String>,
        canary_header: Option<String>,
    ) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query,
            user_agent,
            remote_addr: remote_addr.into(),
            canary_header,
        }
    }
}

/// Normalizes a request path by collapsing consecutive slashes and trimming trailing slashes.
///
/// Rejects paths that lack a leading `/` or contain control characters, NUL bytes,
/// or `.` / `..` traversal segments.
///
/// # Errors
/// Returns [`PathError`] when the input violates path invariants.
pub fn normalize_path(raw: &str) -> Result<String, PathError> {
    if !raw.starts_with('/') {
        return Err(PathError::MissingLeadingSlash);
    }
    if raw.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(PathError::UnsafeSegment);
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(PathError::UnsafeSegment);
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        let mut out = String::with_capacity(raw.len());
        for seg in segments {
            out.push('/');
            out.push_str(seg);
        }
        Ok(out)
    }
}

/// Error returned when a percent-encoded string is malformed or non-UTF-8.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PercentDecodeError;

impl fmt::Display for PercentDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid percent-encoding or UTF-8 byte sequence")
    }
}

impl std::error::Error for PercentDecodeError {}

/// Percent-decodes an RFC 3986 encoded string into valid UTF-8.
///
/// # Errors
/// Returns [`PercentDecodeError`] if any `%` escape is truncated, non-hexadecimal,
/// or decodes to invalid UTF-8 bytes.
pub fn percent_decode(input: &str) -> Result<String, PercentDecodeError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = bytes.get(idx + 1).copied().ok_or(PercentDecodeError)?;
            let lo = bytes.get(idx + 2).copied().ok_or(PercentDecodeError)?;
            let val = (hex_val(hi)? << 4) | hex_val(lo)?;
            out.push(val);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(out).map_err(|_| PercentDecodeError)
}

const fn hex_val(byte: u8) -> Result<u8, PercentDecodeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(PercentDecodeError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_collapses_slashes_and_trailing_slash() {
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert_eq!(normalize_path("///").unwrap(), "/");
        assert_eq!(
            normalize_path("//_canary//verify/").unwrap(),
            "/_canary/verify"
        );
    }

    #[test]
    fn normalize_path_rejects_traversal() {
        assert_eq!(
            normalize_path("/../../etc/passwd"),
            Err(PathError::UnsafeSegment)
        );
        assert_eq!(
            normalize_path("relative"),
            Err(PathError::MissingLeadingSlash)
        );
    }

    #[test]
    fn percent_decode_handles_valid_and_invalid_inputs() {
        assert_eq!(percent_decode("veil%2Dlure%2D01").unwrap(), "veil-lure-01");
        assert!(percent_decode("%2").is_err());
        assert!(percent_decode("%ZZ").is_err());
        assert!(percent_decode("%FF").is_err());
    }
}
