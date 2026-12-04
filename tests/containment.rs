//! Integration tests for v0.3 containment (`deny_real`, TTL release, non-follower isolation, and log verification).

mod support;

use std::fs;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use veil_lure::canary::{CanarySpec, CanaryToken};
use veil_lure::config::parse_config_toml_str;
use veil_lure::contain::{ContainKeyKind, ContainMode, ContainPolicy};
use veil_lure::core::InstanceId;
use veil_lure::detect::{CanaryDetector, Detector};
use veil_lure::evidence::{EvidenceDispatcher, EvidenceSink, JsonlFileSink, verify_log_file};
use veil_lure::http_front::{HttpServer, ServerConfig};
use veil_lure::lure::{Lure, PackLure, load_lure_pack};
use veil_lure::stall::StallBudget;
use veil_lure::visit::{VisitEngine, VisitParams};

use support::{send_raw_http, temp_dir, temp_log_path};

#[test]
fn containment_end_to_end_denies_real_zone_until_ttl_expires() {
    let pack_dir = temp_dir("contain_pack");
    fs::write(
        pack_dir.join("pack.toml"),
        r#"
schema_version = 1
name = "demo-contain"
description = "Demo pack with real and decoy zones"

[[pages]]
path = "/real"
content_type = "text/html; charset=utf-8"
template = "real.html"
zone = "real"

[[pages]]
path = "/bait"
content_type = "text/html; charset=utf-8"
template = "bait.html"
zone = "decoy"
"#,
    )
    .expect("write pack.toml");
    fs::write(pack_dir.join("real.html"), "<h1>Protected Demo Data</h1>\n").expect("write real");
    fs::write(
        pack_dir.join("bait.html"),
        "<p>See <a href=\"{{canary_url}}\">diag</a></p>\n",
    )
    .expect("write bait");

    let pack = load_lure_pack(&pack_dir).expect("load pack");
    let lures: Vec<Box<dyn Lure>> = vec![Box::new(PackLure::new(pack))];
    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(CanaryDetector)];

    let log_path = temp_log_path("contain_e2e");
    let sink: Arc<dyn EvidenceSink> =
        Arc::new(JsonlFileSink::open(&log_path, 1024 * 1024, 60).expect("open sink"));
    let evidence = Arc::new(EvidenceDispatcher::new(vec![sink]));

    let params = VisitParams::new(
        CanarySpec::new("/_canary/c01", CanaryToken::new("vl-contain-01").unwrap()),
        InstanceId::new("inst-contain-e2e"),
        StallBudget::new(10, 1_000, 3, 4),
    )
    .with_contain(ContainPolicy::new(
        ContainMode::DenyReal,
        1,
        16,
        ContainKeyKind::Ip,
    ));

    let engine = Arc::new(VisitEngine::new(params, lures, detectors, evidence));
    let server = HttpServer::bind(ServerConfig::new("127.0.0.1:0", 16), engine).expect("bind");
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(4));

    // 1. Before canary follow: real zone returns 200 OK.
    let before = send_raw_http(addr, b"GET /real HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(before.starts_with("HTTP/1.1 200 OK"));

    // 2. Follow canary: 202 Accepted and enters containment.
    let canary = send_raw_http(
        addr,
        b"GET /_canary/c01?token=vl-contain-01 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(canary.starts_with("HTTP/1.1 202 Accepted"));

    // 3. After canary follow: real zone returns 403 Forbidden with decoy loop link.
    let denied = send_raw_http(addr, b"GET /real HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(denied.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(denied.contains("/lure/step/1?token=vl-contain-01"));

    // 4. After TTL (1s) expires: real zone returns 200 OK again.
    thread::sleep(Duration::from_millis(1_100));
    let after = send_raw_http(addr, b"GET /real HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(after.starts_with("HTTP/1.1 200 OK"));

    handle.join().expect("server finished");

    let log_content = fs::read_to_string(&log_path).expect("read log");
    assert!(log_content.contains("\"kind\":\"canary_followed\""));
    assert!(log_content.contains("\"kind\":\"contained\""));
    assert!(log_content.contains("\"kind\":\"denied_real\""));
    assert!(log_content.contains("\"kind\":\"released\""));

    let report = verify_log_file(&log_path).expect("verify-log succeeds");
    assert_eq!(report.record_count, 4);
    assert_eq!(report.warnings, Vec::<String>::new());
}

#[test]
fn verify_log_allows_unknown_kind_with_warning_and_parses_contain_config() {
    let log_path = temp_log_path("unknown_kind");
    let line = serde_json::json!({
        "schema_version": 1,
        "event_id": "evt-1",
        "ts": "2026-12-04T00:00:00.000Z",
        "instance_id": "inst-1",
        "kind": "future_signal_v99",
        "interpretation": "forward compatible record",
        "lure_id": "canary",
        "method": "GET",
        "path": "/",
        "remote_addr": "127.0.0.1:1234"
    });
    fs::write(&log_path, format!("{line}\n")).expect("write log");

    let report = verify_log_file(&log_path).expect("unknown kind passes with warning");
    assert_eq!(report.record_count, 1);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("future_signal_v99"));

    let cfg = parse_config_toml_str(
        r#"
[contain]
mode = "deny_real"
ttl_secs = 30
max_clients = 64
key = "ip"
"#,
    )
    .expect("valid contain config");
    assert_eq!(cfg.contain.mode, ContainMode::DenyReal);
    assert_eq!(cfg.contain.ttl_secs, 30);
    assert_eq!(cfg.contain.max_clients, 64);
    assert_eq!(cfg.contain.key, ContainKeyKind::Ip);
}
