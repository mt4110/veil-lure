//! Verification tests proving REVIEW.md Must-fix M1, M2, and M3 are resolved.

mod support;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use veil_lure::canary::{CanarySpec, CanaryToken};
use veil_lure::config::LureConfig;
use veil_lure::core::{EventId, InstanceId, RequestView};
use veil_lure::detect::{Signal, SignalKind};
use veil_lure::evidence::{EvidenceEvent, has_line_breaking_or_control_chars};
use veil_lure::http_front::HttpLimits;

use support::{send_raw_http, spawn_test_server, temp_log_path};

#[test]
fn m1_repro_excessive_header_lines_must_be_rejected() {
    let log_path = temp_log_path("m1_headers");
    let server = spawn_test_server(
        &log_path,
        "/_canary/test",
        "vl-test-token",
        0,
        8,
        HttpLimits::default(),
        Vec::new(),
    );
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(1));

    let mut req =
        String::from("GET /_canary/test?token=vl-test-token HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..100 {
        let _ = write!(req, "X-Extra-{i}: value\r\n");
    }
    req.push_str("\r\n");

    let resp = send_raw_http(addr, req.as_bytes());
    handle.join().expect("join");

    assert!(
        resp.starts_with("HTTP/1.1 431") || resp.starts_with("HTTP/1.1 400"),
        "expected 431 or 400 for >64 header lines, got: {}",
        resp.lines().next().unwrap_or("")
    );
}

#[test]
fn m1_repro_oversized_single_line_rejects_immediately_without_waiting_for_newline() {
    let log_path = temp_log_path("m1_oversized");
    let server = spawn_test_server(
        &log_path,
        "/_canary/test",
        "vl-test-token",
        0,
        8,
        HttpLimits::default(),
        Vec::new(),
    );
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(1));

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("set_read_timeout");
    let payload = vec![b'A'; 32 * 1024];
    let _ = stream.write_all(&payload);

    let mut resp = String::new();
    let read_res = stream.read_to_string(&mut resp);
    let _ = stream.shutdown(Shutdown::Both);
    handle.join().expect("join");

    assert!(
        read_res.is_ok() && (resp.starts_with("HTTP/1.1 431") || resp.starts_with("HTTP/1.1 400")),
        "server should reject oversized line before newline/timeout; read_res={read_res:?}, resp={resp:?}"
    );
}

#[test]
fn m2_repro_default_canary_is_randomized_per_instance() {
    let r1 = LureConfig::default().resolve(false).expect("resolve 1");
    let r2 = LureConfig::default().resolve(false).expect("resolve 2");
    assert_ne!(
        r1.canary.canary_token.as_str(),
        "veil-lure-canary-example-01"
    );
    assert_ne!(r1.canary.canary_path, "/_canary/verify");
    assert_ne!(r1.canary.canary_token, r2.canary.canary_token);
    assert_ne!(r1.canary.canary_path, r2.canary.canary_path);
}

#[test]
fn m3_repro_unicode_line_separators_escaped_and_ua_truncated() {
    let long_ua = format!(
        "{}\u{0085}\u{2028}\u{2029}\x7f{}",
        "a".repeat(200),
        "b".repeat(200)
    );
    let req = RequestView::new(
        "GET",
        "/_canary/test",
        None,
        Some(long_ua),
        "127.0.0.1:12345",
        None,
    );
    let sig = Signal::new("canary_token", SignalKind::CanaryFollowed, None);
    let event = EvidenceEvent::from_signal(
        EventId::new("evt-m3"),
        1_700_000_000_000,
        InstanceId::new("inst-m3"),
        "canary",
        None,
        &sig,
        &req,
    );
    let line = event.to_safe_json_line().expect("serialize");

    assert!(!has_line_breaking_or_control_chars(&line));
    assert!(!line.contains('\u{0085}'), "U+0085 must be escaped");
    assert!(!line.contains('\u{2028}'), "U+2028 must be escaped");
    assert!(!line.contains('\u{2029}'), "U+2029 must be escaped");
    assert!(!line.contains('\x7f'), "0x7f must be escaped");
    assert!(line.len() < 1024, "oversized user_agent must be truncated");

    let _unused: Arc<CanarySpec> = Arc::new(CanarySpec::new(
        "/_canary/x",
        CanaryToken::new("vl-x").expect("token"),
    ));
}
