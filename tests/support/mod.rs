//! Shared helpers for integration tests.

#![allow(dead_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use veil_lure::canary::{CanarySpec, CanaryToken};
use veil_lure::core::InstanceId;
use veil_lure::detect::{CanaryDetector, Detector};
use veil_lure::evidence::{EvidenceDispatcher, EvidenceSink, JsonlFileSink};
use veil_lure::http_front::{HttpLimits, HttpServer, ServerConfig};
use veil_lure::lure::{DiagnosticPortalLure, Lure};
use veil_lure::stall::StallBudget;
use veil_lure::visit::{VisitEngine, VisitParams};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns a unique temporary directory path under `std::env::temp_dir()`.
pub fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("veil_lure_{prefix}_{nanos}_{seq}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Returns a unique temporary log file path under `std::env::temp_dir()`.
pub fn temp_log_path(prefix: &str) -> PathBuf {
    temp_dir(prefix).join("evidence.jsonl")
}

/// Sends a raw HTTP request string over TCP and reads the full response.
pub fn send_raw_http(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to local test server");
    stream.write_all(request).expect("write http request");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).expect("read http response");
    buf
}

/// Builds a loopback [`HttpServer`] wired to a `JsonlFileSink` and optional extra lures.
pub fn spawn_test_server(
    log_path: &Path,
    canary_path: &str,
    canary_token: &str,
    stall_delay_ms: u64,
    max_connections: usize,
    limits: HttpLimits,
    extra_lures: Vec<Box<dyn Lure>>,
) -> HttpServer {
    let sink: Arc<dyn EvidenceSink> =
        Arc::new(JsonlFileSink::open(log_path, 10 * 1024 * 1024, 120).expect("open sink"));
    let dispatcher = Arc::new(EvidenceDispatcher::new(vec![sink]));

    let mut lures: Vec<Box<dyn Lure>> = extra_lures;
    lures.push(Box::new(DiagnosticPortalLure));

    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(CanaryDetector)];
    let params = VisitParams::new(
        CanarySpec::new(canary_path, CanaryToken::new(canary_token).expect("token")),
        InstanceId::new("inst-test"),
        StallBudget::new(stall_delay_ms, 5_000, 3, 8),
    );
    let engine = Arc::new(VisitEngine::new(params, lures, detectors, dispatcher));
    let server_cfg = ServerConfig::new("127.0.0.1:0", max_connections).with_limits(limits);
    HttpServer::bind(server_cfg, engine).expect("bind loopback test server")
}
