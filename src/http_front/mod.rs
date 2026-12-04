//! Bounded HTTP/1.1 adapter bridging TCP sockets to [`crate::visit::VisitEngine`].

pub(crate) mod domain;
pub(crate) mod parser;
pub(crate) mod reader;
pub(crate) mod server;
pub(crate) mod writer;

pub use domain::{HttpLimits, HttpReadError, HttpServerError};
pub use parser::{ParsedRequest, parse_http_head};
pub use server::{HttpServer, ServerConfig};
