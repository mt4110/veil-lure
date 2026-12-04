//! Bounded TCP accept loop and thread management for [`HttpServer`].

use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::core::LureResponse;
use crate::visit::VisitEngine;

use super::domain::{HttpLimits, HttpReadError, HttpServerError};
use super::parser::parse_http_head;
use super::reader::{drain_bounded_body, read_bounded_head};
use super::writer::write_http_response;

const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

/// Runtime parameters passed from composition root to [`HttpServer`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Socket address (`ip:port`) to bind.
    pub bind_addr: String,
    /// Maximum concurrent connections allowed.
    pub max_connections: usize,
    /// HTTP head reading and parsing limits.
    pub limits: HttpLimits,
}

impl ServerConfig {
    /// Creates a [`ServerConfig`] with default [`HttpLimits`].
    #[must_use]
    pub fn new(bind_addr: impl Into<String>, max_connections: usize) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            max_connections: max_connections.max(1),
            limits: HttpLimits::default(),
        }
    }

    /// Overrides the [`HttpLimits`] applied to each incoming request.
    #[must_use]
    pub const fn with_limits(mut self, limits: HttpLimits) -> Self {
        self.limits = limits;
        self
    }
}

struct SharedState {
    engine: Arc<VisitEngine>,
    limits: HttpLimits,
    active_connections: AtomicUsize,
    max_connections: usize,
}

/// Minimal bounded HTTP/1.1 server adapter.
pub struct HttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<SharedState>,
}

impl HttpServer {
    /// Binds the TCP listener without starting the accept loop yet.
    ///
    /// # Errors
    /// Returns [`HttpServerError::Bind`] if binding fails.
    pub fn bind(config: ServerConfig, engine: Arc<VisitEngine>) -> Result<Self, HttpServerError> {
        let listener =
            TcpListener::bind(&config.bind_addr).map_err(|source| HttpServerError::Bind {
                addr: config.bind_addr.clone(),
                source,
            })?;
        let local_addr = listener
            .local_addr()
            .map_err(|source| HttpServerError::Bind {
                addr: config.bind_addr,
                source,
            })?;
        let state = Arc::new(SharedState {
            engine,
            limits: config.limits,
            active_connections: AtomicUsize::new(0),
            max_connections: config.max_connections.max(1),
        });
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Returns the actual bound socket address (useful when binding port `0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the blocking accept loop forever, handling each connection in a bounded worker thread.
    pub fn serve_forever(self) {
        self.serve_loop(None);
    }

    /// Accepts and dispatches up to `count` incoming connections, waiting for workers to finish.
    pub fn serve_n(self, count: usize) {
        self.serve_loop(Some(count));
    }

    fn serve_loop(self, max_accepts: Option<usize>) {
        let mut accepted = 0usize;
        let mut handles = Vec::new();

        for incoming in self.listener.incoming() {
            let Ok(mut stream) = incoming else {
                continue;
            };
            accepted = accepted.saturating_add(1);

            if try_acquire_connection(&self.state) {
                let state = Arc::clone(&self.state);
                if let Ok(handle) = thread::Builder::new()
                    .name("veil-lure-conn".to_string())
                    .spawn(move || {
                        let _guard = ConnectionGuard(Arc::clone(&state));
                        handle_connection(stream, &state);
                    })
                {
                    if max_accepts.is_some() {
                        handles.push(handle);
                    }
                } else {
                    self.state.active_connections.fetch_sub(1, Ordering::AcqRel);
                    eprintln!(
                        "warning: failed to spawn worker thread; returning 503 Service Unavailable"
                    );
                }
            } else {
                send_service_unavailable(&mut stream);
            }

            if let Some(limit) = max_accepts
                && accepted >= limit
            {
                break;
            }
        }

        for handle in handles {
            let _ = handle.join();
        }
    }
}

fn try_acquire_connection(state: &SharedState) -> bool {
    let mut current = state.active_connections.load(Ordering::Acquire);
    loop {
        if current >= state.max_connections {
            return false;
        }
        match state.active_connections.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

fn send_service_unavailable(stream: &mut TcpStream) {
    let _ = stream.set_write_timeout(Some(OVERLOAD_WRITE_TIMEOUT));
    let resp = LureResponse::new(503, "text/plain; charset=utf-8", "Service Unavailable\n");
    let _ = write_http_response(stream, &resp);
    let _ = stream.shutdown(Shutdown::Both);
}

struct ConnectionGuard(Arc<SharedState>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_connection(mut stream: TcpStream, state: &SharedState) {
    let deadline = Instant::now() + state.limits.request_deadline;
    let _ = stream.set_write_timeout(Some(state.limits.io_poll_timeout));

    let remote_addr = stream
        .peer_addr()
        .map_or_else(|_| "unknown".to_string(), |addr| addr.to_string());

    let head = match read_bounded_head(&mut stream, &state.limits, deadline) {
        Ok(h) => h,
        Err(HttpReadError::Closed) => return,
        Err(err) => {
            write_error_response(&mut stream, err);
            return;
        }
    };

    let parsed = match parse_http_head(
        &head.head_and_extra[..head.head_end],
        remote_addr,
        &state.limits,
    ) {
        Ok(p) => p,
        Err(err) => {
            write_error_response(&mut stream, err);
            return;
        }
    };

    let extra_body_bytes = head.head_and_extra.len().saturating_sub(head.head_end);
    drain_bounded_body(
        &mut stream,
        extra_body_bytes,
        parsed.content_length,
        &state.limits,
        deadline,
    );

    let response = state.engine.handle(&parsed.view);
    let _ = write_http_response(&mut stream, &response);
    let _ = stream.shutdown(Shutdown::Both);
}

fn write_error_response(stream: &mut TcpStream, err: HttpReadError) {
    let (status, body) = match err {
        HttpReadError::TooLarge | HttpReadError::TooManyHeaders => {
            (431, "Request Header Fields Too Large\n")
        }
        HttpReadError::Timeout => (408, "Request Timeout\n"),
        HttpReadError::MethodNotAllowed => (405, "Method Not Allowed\n"),
        HttpReadError::BadRequest | HttpReadError::Closed => (400, "Bad Request\n"),
    };
    let _ = stream.set_write_timeout(Some(OVERLOAD_WRITE_TIMEOUT));
    let _ = write_http_response(
        stream,
        &LureResponse::new(status, "text/plain; charset=utf-8", body),
    );
    let _ = stream.shutdown(Shutdown::Both);
}
