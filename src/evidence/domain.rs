//! Domain model for versioned evidence events (v1), sanitization, and log verification.

use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::canary::MatchedVia;
use crate::core::{EventId, InstanceId, RequestView};
use crate::detect::{Signal, SignalKind};

/// Current evidence log schema version.
pub const SCHEMA_VERSION_V1: u32 = 1;

/// Maximum characters preserved for `method`.
pub const MAX_METHOD_CHARS: usize = 16;

/// Maximum characters preserved for `path`.
pub const MAX_PATH_CHARS: usize = 256;

/// Maximum characters preserved for `user_agent`.
pub const MAX_USER_AGENT_CHARS: usize = 256;

/// Maximum characters preserved for `remote_addr`.
pub const MAX_REMOTE_ADDR_CHARS: usize = 64;

/// Errors returned by [`EvidenceSink`] implementations or log verification.
#[non_exhaustive]
#[derive(Debug)]
pub enum SinkError {
    /// Filesystem or stdout I/O error.
    Io(std::io::Error),
    /// Serialization error.
    Serialization(String),
    /// Configured file size ceiling reached; halted without overwriting.
    SizeLimitReached {
        /// Configured ceiling in bytes.
        max_bytes: u64,
    },
    /// Per-source rate limit dropped this record.
    RateLimited,
    /// Invalid or corrupted evidence record during verification.
    Verification(String),
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "evidence I/O error: {err}"),
            Self::Serialization(msg) => write!(f, "evidence serialization error: {msg}"),
            Self::SizeLimitReached { max_bytes } => {
                write!(f, "evidence file size ceiling ({max_bytes} bytes) reached")
            }
            Self::RateLimited => f.write_str("evidence record dropped by per-source rate limit"),
            Self::Verification(msg) => write!(f, "evidence log verification failed: {msg}"),
        }
    }
}

impl std::error::Error for SinkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SinkError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Factual category of an evidence log entry.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Canary path and token matched.
    CanaryFollowed,
    /// Canary path matched without a valid token.
    CanaryMismatch,
    /// Client source entered containment after following a canary.
    Contained,
    /// Client source left containment after TTL expiration.
    Released,
    /// Contained client source was denied (`403`) on a `zone = "real"` page.
    DeniedReal,
}

impl From<SignalKind> for EventKind {
    fn from(kind: SignalKind) -> Self {
        match kind {
            SignalKind::CanaryFollowed => Self::CanaryFollowed,
            SignalKind::CanaryMismatch => Self::CanaryMismatch,
        }
    }
}

/// Extension point for local-only evidence sinks.
///
/// Implementations must remain strictly local (files or stdout) and must never
/// transmit events over the network.
pub trait EvidenceSink: Send + Sync {
    /// Records one [`EvidenceEvent`] as a single atomic unit.
    ///
    /// # Errors
    /// Returns [`SinkError`] if the event cannot be persisted.
    fn record(&self, event: &EvidenceEvent) -> Result<(), SinkError>;
}

/// Versioned (`schema_version = 1`) evidence event serialized as one JSON line.
///
/// Request bodies and raw canary tokens are intentionally omitted.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEvent {
    /// Evidence schema version (`1`).
    pub schema_version: u32,
    /// Unique identifier for this event.
    pub event_id: EventId,
    /// UTC RFC 3339 timestamp with millisecond precision.
    pub ts: String,
    /// Unique identifier for the server run.
    pub instance_id: InstanceId,
    /// Factual event kind (`canary_followed` or `canary_mismatch`).
    pub kind: EventKind,
    /// Separate non-definitive interpretation sentence.
    pub interpretation: String,
    /// Identifier of the lure or detector context.
    pub lure_id: String,
    /// Channel (`query` or `header`) if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_via: Option<MatchedVia>,
    /// Continuation step number when triggered on `/lure/step/<N>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<u32>,
    /// HTTP method (bounded).
    pub method: String,
    /// Normalized request path without query string (bounded).
    pub path: String,
    /// Optional `User-Agent` header (truncated to 256 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// `true` when `user_agent` (or another bounded field) was truncated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Remote socket address string observed by the listener (bounded).
    pub remote_addr: String,
}

impl EvidenceEvent {
    /// Builds a sanitized [`EvidenceEvent`] from a signal and request view.
    #[must_use]
    pub fn from_signal(
        event_id: EventId,
        ts_millis: u128,
        instance_id: InstanceId,
        lure_id: impl Into<String>,
        step: Option<u32>,
        signal: &Signal,
        req: &RequestView,
    ) -> Self {
        let (method, method_truncated) = truncate_chars(&req.method, MAX_METHOD_CHARS);
        let (path, path_truncated) = truncate_chars(&req.path, MAX_PATH_CHARS);
        let (remote_addr, addr_truncated) = truncate_chars(&req.remote_addr, MAX_REMOTE_ADDR_CHARS);

        let (user_agent, ua_truncated) = match &req.user_agent {
            Some(ua) => {
                let (t, was_truncated) = truncate_chars(ua, MAX_USER_AGENT_CHARS);
                (Some(t), was_truncated)
            }
            None => (None, false),
        };

        Self {
            schema_version: SCHEMA_VERSION_V1,
            event_id,
            ts: format_rfc3339_utc_millis(ts_millis),
            instance_id,
            kind: EventKind::from(signal.kind),
            interpretation: signal.interpretation.to_string(),
            lure_id: lure_id.into(),
            matched_via: signal.matched_via,
            step,
            method,
            path,
            user_agent,
            truncated: method_truncated || path_truncated || ua_truncated || addr_truncated,
            remote_addr,
        }
    }

    /// Builds a sanitized [`EvidenceEvent`] for a containment lifecycle transition.
    #[must_use]
    pub fn from_containment(
        event_id: EventId,
        ts_millis: u128,
        instance_id: InstanceId,
        kind: EventKind,
        interpretation: impl Into<String>,
        req: &RequestView,
    ) -> Self {
        let (method, method_truncated) = truncate_chars(&req.method, MAX_METHOD_CHARS);
        let (path, path_truncated) = truncate_chars(&req.path, MAX_PATH_CHARS);
        let (remote_addr, addr_truncated) = truncate_chars(&req.remote_addr, MAX_REMOTE_ADDR_CHARS);

        let (user_agent, ua_truncated) = match &req.user_agent {
            Some(ua) => {
                let (t, was_truncated) = truncate_chars(ua, MAX_USER_AGENT_CHARS);
                (Some(t), was_truncated)
            }
            None => (None, false),
        };

        Self {
            schema_version: SCHEMA_VERSION_V1,
            event_id,
            ts: format_rfc3339_utc_millis(ts_millis),
            instance_id,
            kind,
            interpretation: interpretation.into(),
            lure_id: "contain".to_string(),
            matched_via: None,
            step: None,
            method,
            path,
            user_agent,
            truncated: method_truncated || path_truncated || ua_truncated || addr_truncated,
            remote_addr,
        }
    }

    /// Serializes this event to a guaranteed single-line JSON string.
    ///
    /// In addition to standard JSON escaping via `serde_json`, `0x7F`,
    /// `U+0080..=U+009F` (including `U+0085` NEL), `U+2028`, and `U+2029` are
    /// explicitly escaped as `\uXXXX` so line-oriented tools never split records.
    ///
    /// # Errors
    /// Returns [`SinkError::Serialization`] if serialization fails.
    pub fn to_safe_json_line(&self) -> Result<String, SinkError> {
        let raw =
            serde_json::to_string(self).map_err(|err| SinkError::Serialization(err.to_string()))?;
        Ok(escape_line_breaking_unicode(&raw))
    }
}

/// Escapes `0x7F`, `U+0080..=U+009F`, `U+2028`, and `U+2029` inside a serialized JSON string.
#[must_use]
pub fn escape_line_breaking_unicode(json_text: &str) -> String {
    let mut out = String::with_capacity(json_text.len());
    for ch in json_text.chars() {
        let code = ch as u32;
        if code < 0x20
            || code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || code == 0x2028
            || code == 0x2029
        {
            let _ = write!(out, "\\u{code:04x}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns `true` if `line` contains any raw control or Unicode line-breaking characters.
#[must_use]
pub fn has_line_breaking_or_control_chars(line: &str) -> bool {
    line.chars().any(|ch| {
        let code = ch as u32;
        code < 0x20
            || code == 0x7f
            || (0x80..=0x9f).contains(&code)
            || code == 0x2028
            || code == 0x2029
    })
}

/// Parses and validates a single JSONL line against evidence schema v1.
///
/// # Errors
/// Returns [`SinkError::Verification`] if line-breaking characters, invalid JSON,
/// or schema violations are found.
pub fn parse_and_verify_json_line(line: &str) -> Result<EvidenceEvent, SinkError> {
    if line.is_empty() {
        return Err(SinkError::Verification("empty line".to_string()));
    }
    if has_line_breaking_or_control_chars(line) {
        return Err(SinkError::Verification(
            "line contains unescaped control or Unicode line-breaking characters".to_string(),
        ));
    }

    let event: EvidenceEvent = serde_json::from_str(line)
        .map_err(|err| SinkError::Verification(format!("invalid JSON: {err}")))?;

    if event.schema_version != SCHEMA_VERSION_V1 {
        return Err(SinkError::Verification(format!(
            "unsupported schema_version {} (expected {SCHEMA_VERSION_V1})",
            event.schema_version
        )));
    }
    if event.event_id.as_str().is_empty()
        || event.ts.is_empty()
        || event.instance_id.as_str().is_empty()
        || event.interpretation.is_empty()
        || event.lure_id.is_empty()
        || event.method.is_empty()
        || event.path.is_empty()
        || event.remote_addr.is_empty()
    {
        return Err(SinkError::Verification(
            "required string field is empty".to_string(),
        ));
    }

    Ok(event)
}

/// Validates a single JSONL line against evidence schema v1, allowing unknown `kind` values with a warning.
///
/// # Errors
/// Returns [`SinkError::Verification`] if line-breaking characters, invalid JSON,
/// or schema violations are found.
pub fn verify_json_line_with_warning(line: &str) -> Result<Option<String>, SinkError> {
    match parse_and_verify_json_line(line) {
        Ok(_) => Ok(None),
        Err(orig_err) => {
            if line.is_empty() || has_line_breaking_or_control_chars(line) {
                return Err(orig_err);
            }
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                return Err(orig_err);
            };
            let Some(obj) = value.as_object() else {
                return Err(orig_err);
            };
            if obj
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                != Some(u64::from(SCHEMA_VERSION_V1))
            {
                return Err(orig_err);
            }
            for key in [
                "event_id",
                "ts",
                "instance_id",
                "interpretation",
                "lure_id",
                "method",
                "path",
                "remote_addr",
            ] {
                if obj
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(str::is_empty)
                {
                    return Err(orig_err);
                }
            }
            let Some(kind_str) = obj.get("kind").and_then(serde_json::Value::as_str) else {
                return Err(orig_err);
            };
            if kind_str.is_empty() {
                return Err(orig_err);
            }
            Ok(Some(format!("unknown event kind '{kind_str}'")))
        }
    }
}

/// Summary produced by verifying an evidence JSONL log file.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyLogReport {
    /// Total verified records.
    pub record_count: usize,
    /// Schema version observed across verified records.
    pub schema_version: u32,
    /// Non-fatal warnings (e.g., forward-compatible unknown `kind` values).
    pub warnings: Vec<String>,
}

impl VerifyLogReport {
    /// Creates a [`VerifyLogReport`].
    #[must_use]
    pub const fn new(record_count: usize, schema_version: u32) -> Self {
        Self {
            record_count,
            schema_version,
            warnings: Vec::new(),
        }
    }
}

fn truncate_chars(input: &str, max_chars: usize) -> (String, bool) {
    let mut chars = input.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match chars.next() {
            Some(ch) => out.push(ch),
            None => return (out, false),
        }
    }
    (out, chars.next().is_some())
}

/// Formats UNIX epoch milliseconds into an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`).
#[must_use]
pub fn format_rfc3339_utc_millis(epoch_millis: u128) -> String {
    let millis = u64::try_from(epoch_millis % 1_000).unwrap_or(0);
    let total_secs = i64::try_from(epoch_millis / 1_000).unwrap_or(i64::MAX);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

// Howard Hinnant's civil-from-days algorithm (public domain).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc3339_known_epoch() {
        assert_eq!(format_rfc3339_utc_millis(0), "1970-01-01T00:00:00.000Z");
        // 2026-12-04T00:00:00.123Z = 1796342400123 ms
        assert_eq!(
            format_rfc3339_utc_millis(1_796_342_400_123),
            "2026-12-04T00:00:00.123Z"
        );
    }

    #[test]
    fn escapes_unicode_line_separators_and_truncates_ua() {
        let long_ua = format!(
            "{}\u{0085}\u{2028}\u{2029}\x7f{}",
            "a".repeat(200),
            "b".repeat(200)
        );
        let req = RequestView::new(
            "GET",
            "/_canary/x",
            None,
            Some(long_ua),
            "127.0.0.1:42",
            None,
        );
        let sig = Signal::new(
            "canary_token",
            SignalKind::CanaryFollowed,
            Some(MatchedVia::Query),
        );
        let event = EvidenceEvent::from_signal(
            EventId::new("evt-1"),
            1_700_000_000_000,
            InstanceId::new("inst-1"),
            "canary",
            None,
            &sig,
            &req,
        );
        let line = event.to_safe_json_line().expect("serialize");
        assert!(!has_line_breaking_or_control_chars(&line));
        let parsed = parse_and_verify_json_line(&line).expect("roundtrip");
        assert!(parsed.truncated);
        assert_eq!(
            parsed.user_agent.as_deref().map(|s| s.chars().count()),
            Some(256)
        );
    }
}
