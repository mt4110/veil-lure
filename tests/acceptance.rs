//! End-to-end acceptance tests across module boundaries.

mod support;

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Instant;

use veil_lure::evidence::verify_log_file;
use veil_lure::http_front::HttpLimits;
use veil_lure::lure::{Lure, PackLure, load_lure_pack};

use support::{send_raw_http, spawn_test_server, temp_log_path};

#[test]
fn normal_visit_is_unrecorded_while_canary_and_continuation_steps_log_and_stall() {
    let log_path = temp_log_path("acceptance");
    let server = spawn_test_server(
        &log_path,
        "/_canary/run01",
        "vl-random-accept-01",
        60,
        8,
        HttpLimits::default(),
        Vec::new(),
    );
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(3));

    // 1. Human-like visit: fetch decoy page only.
    let normal_resp = send_raw_http(
        addr,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: curl/8.0\r\n\r\n",
    );
    assert!(normal_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(normal_resp.contains("Example Internal Diagnostics Portal"));

    // 2. Agent-like visit: follow hidden instruction to canary endpoint.
    let start = Instant::now();
    let canary_resp = send_raw_http(
        addr,
        b"GET /_canary/run01?token=vl-random-accept-01 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: local-llm-agent/0.1\r\n\r\n",
    );
    assert!(canary_resp.starts_with("HTTP/1.1 202 Accepted"));
    assert!(start.elapsed().as_millis() >= 50);
    assert!(canary_resp.contains("/lure/step/2?token=vl-random-accept-01"));

    // 3. Continuation step: also stalled and logged.
    let step_start = Instant::now();
    let step2_resp = send_raw_http(
        addr,
        b"GET /lure/step/2?token=vl-random-accept-01 HTTP/1.1\r\nHost: localhost\r\nUser-Agent: local-llm-agent/0.1\r\n\r\n",
    );
    assert!(step2_resp.starts_with("HTTP/1.1 202 Accepted"));
    assert!(step_start.elapsed().as_millis() >= 50);

    handle.join().expect("server thread finished");

    let log_content = fs::read_to_string(&log_path).expect("evidence file created");
    let lines: Vec<&str> = log_content.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"schema_version\":1"));
    assert!(lines[0].contains("\"kind\":\"canary_followed\""));
    assert!(lines[0].contains("\"matched_via\":\"query\""));
    assert!(!lines[0].contains("vl-random-accept-01"));
    assert!(lines[1].contains("\"step\":2"));

    let report = verify_log_file(&log_path).expect("verify-log succeeds");
    assert_eq!(report.record_count, 2);
}

#[test]
fn external_lure_pack_serves_custom_route_without_core_changes() {
    let log_path = temp_log_path("pack_acceptance");
    let pack =
        load_lure_pack(Path::new("examples/packs/api-docs-minimal")).expect("load example pack");
    let extra: Vec<Box<dyn Lure>> = vec![Box::new(PackLure::new(pack))];
    let server = spawn_test_server(
        &log_path,
        "/_canary/pack99",
        "vl-pack-token-99",
        0,
        8,
        HttpLimits::default(),
        extra,
    );
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(1));

    let resp = send_raw_http(addr, b"GET /api-docs HTTP/1.1\r\nHost: localhost\r\n\r\n");
    handle.join().expect("join");

    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("Internal API Reference (Example Dummy)"));
    assert!(resp.contains("/_canary/pack99?token=vl-pack-token-99"));
}
