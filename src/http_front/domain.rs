//! Domain limits and error types for the HTTP front adapter.

use std::fmt;
use std::time::Duration;

/// Hard boundaries enforced while reading and parsing an incoming HTTP/1.1 request.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Maximum total bytes for the request line and headers combined.
    pub max_header_bytes: usize,
    /// Maximum bytes allowed for a single line before `\n`.
    pub max_line_bytes: usize,
    /// Maximum number of HTTP header lines.
    pub max_header_lines: usize,
    /// Maximum request body bytes drained safely before responding.
    pub max_body_drain_bytes: usize,
    /// Overall wall-clock deadline from connection accept until head read completion.
    pub request_deadline: Duration,
    /// Per-`read` socket poll timeout so deadlines are checked regularly.
    pub io_poll_timeout: Duration,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 16 * 1024,
            max_line_bytes: 4 * 1024,
            max_header_lines: 64,
            max_body_drain_bytes: 64 * 1024,
            request_deadline: Duration::from_secs(10),
            io_poll_timeout: Duration::from_secs(2),
        }
    }
}

impl HttpLimits {
    /// Overrides the overall request deadline (primarily for bounded tests).
    #[must_use]
    pub const fn with_request_deadline(mut self, deadline: Duration) -> Self {
        self.request_deadline = deadline;
        self
    }
}

/// Errors encountered while reading or parsing an HTTP request head.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpReadError {
    /// Single line or total headers exceeded byte limit (`431`).
    TooLarge,
    /// Number of headers exceeded line limit (`431`).
    TooManyHeaders,
    /// Overall request deadline expired (`408`).
    Timeout,
    /// Malformed HTTP syntax or invalid target (`400`).
    BadRequest,
    /// Unsupported HTTP method (`405`).
    MethodNotAllowed,
    /// Peer closed connection before sending a request.
    Closed,
}

impl fmt::Display for HttpReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("HTTP request head exceeds byte limit"),
            Self::TooManyHeaders => f.write_str("HTTP header count exceeds limit"),
            Self::Timeout => f.write_str("HTTP request deadline expired"),
            Self::BadRequest => f.write_str("malformed HTTP request"),
            Self::MethodNotAllowed => f.write_str("HTTP method not allowed"),
            Self::Closed => f.write_str("connection closed before request"),
        }
    }
}

impl std::error::Error for HttpReadError {}

/// Errors returned when binding or running [`super::server::HttpServer`].
#[non_exhaustive]
#[derive(Debug)]
pub enum HttpServerError {
    /// Failed to bind the TCP listener.
    Bind {
        /// Target socket address.
        addr: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
}

impl fmt::Display for HttpServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind { addr, source } => {
                write!(f, "failed to bind HTTP listener on {addr}: {source}")
            }
        }
    }
}

impl std::error::Error for HttpServerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bind { source, .. } => Some(source),
        }
    }
}
