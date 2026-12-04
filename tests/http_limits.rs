//! Integration tests for HTTP bounds, slow-loris deadlines, connection caps, and method handling.

mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use veil_lure::http_front::HttpLimits;

use support::{send_raw_http, spawn_test_server, temp_log_path};

#[test]
fn slow_loris_hits_overall_request_deadline() {
    let log_path = temp_log_path("slow_loris");
    let limits = HttpLimits::default().with_request_deadline(Duration::from_millis(250));
    let server = spawn_test_server(&log_path, "/_canary/s", "vl-s", 0, 8, limits, Vec::new());
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(1));

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");

    let start = Instant::now();
    // Send 1 byte every 60ms so per-read timeout would reset without an overall deadline.
    for _ in 0..8 {
        if stream.write_all(b"G").is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }

    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let elapsed = start.elapsed();
    handle.join().expect("join");

    assert!(
        resp.starts_with("HTTP/1.1 408 Request Timeout"),
        "expected 408 timeout, got: {resp:?}"
    );
    assert!(elapsed < Duration::from_secs(2));
}

#[test]
fn connection_limit_returns_503_for_excess_connections() {
    let log_path = temp_log_path("conn_limit");
    let limits = HttpLimits::default().with_request_deadline(Duration::from_millis(300));
    let server = spawn_test_server(&log_path, "/_canary/c", "vl-c", 0, 2, limits, Vec::new());
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(3));

    // Hold 2 idle connections open to saturate max_connections=2.
    let mut s1 = TcpStream::connect(addr).expect("c1");
    let mut s2 = TcpStream::connect(addr).expect("c2");
    s1.write_all(b"GET ").expect("w1");
    s2.write_all(b"GET ").expect("w2");
    thread::sleep(Duration::from_millis(50));

    let resp3 = send_raw_http(addr, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        resp3.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 on 3rd connection, got: {resp3:?}"
    );

    let _ = s1.shutdown(Shutdown::Both);
    let _ = s2.shutdown(Shutdown::Both);
    handle.join().expect("join");
}

#[test]
fn handles_head_without_body_post_with_body_url_encoded_token_and_traversal() {
    let log_path = temp_log_path("http_variants");
    let server = spawn_test_server(
        &log_path,
        "/_canary/verify-v2",
        "vl-token-01",
        0,
        8,
        HttpLimits::default(),
        Vec::new(),
    );
    let addr = server.local_addr();
    let handle = thread::spawn(move || server.serve_n(5));

    // 1. HEAD returns headers with non-zero Content-Length and empty body.
    let head_resp = send_raw_http(addr, b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(head_resp.starts_with("HTTP/1.1 200 OK"));
    let (_, head_body) = head_resp.split_once("\r\n\r\n").expect("head separator");
    assert!(head_body.is_empty(), "HEAD response must omit body");

    // 2. POST with body does not reset and triggers canary when matched.
    let post_resp = send_raw_http(
        addr,
        b"POST //_canary/verify-v2/?token=vl%2Dtoken%2D01 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello=world",
    );
    assert!(post_resp.starts_with("HTTP/1.1 202 Accepted"));

    // 3. Disallowed method returns 405.
    let del_resp = send_raw_http(addr, b"DELETE / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(del_resp.starts_with("HTTP/1.1 405 Method Not Allowed"));

    // 4. Traversal returns 404.
    let traversal_resp = send_raw_http(
        addr,
        b"GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(traversal_resp.starts_with("HTTP/1.1 404 Not Found"));

    // 5. Malformed method returns 400.
    let bad_resp = send_raw_http(addr, b"G\"E\\T / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));

    handle.join().expect("join");
}
