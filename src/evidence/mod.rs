//! Evidence schema v1, local sinks, failure counting, and read-only log verification.

pub(crate) mod adapter;
pub(crate) mod domain;
pub(crate) mod usecase;

pub use adapter::{JsonlFileSink, StdoutSink};
pub use domain::{
    EventKind, EvidenceEvent, EvidenceSink, MAX_METHOD_CHARS, MAX_PATH_CHARS,
    MAX_REMOTE_ADDR_CHARS, MAX_USER_AGENT_CHARS, SCHEMA_VERSION_V1, SinkError, VerifyLogReport,
    format_rfc3339_utc_millis, has_line_breaking_or_control_chars, parse_and_verify_json_line,
};
pub(crate) use usecase::{Clock, SystemClock};
pub use usecase::{EvidenceDispatcher, verify_log_file};
