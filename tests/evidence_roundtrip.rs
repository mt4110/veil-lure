//! Tests for evidence schema v1 roundtrip, file permissions, size ceiling, rate limits, and verify-log.

mod support;

use std::fs;

use veil_lure::canary::MatchedVia;
use veil_lure::core::{EventId, InstanceId, RequestView};
use veil_lure::detect::{Signal, SignalKind};
use veil_lure::evidence::{
    EvidenceEvent, EvidenceSink, JsonlFileSink, SinkError, has_line_breaking_or_control_chars,
    parse_and_verify_json_line, verify_log_file,
};

use support::{temp_dir, temp_log_path};

fn sample_event(ua: &str, remote: &str, seq: u64) -> EvidenceEvent {
    let req = RequestView::new(
        "GET",
        "/_canary/x",
        None,
        Some(ua.to_string()),
        remote,
        None,
    );
    let sig = Signal::new(
        "canary_token",
        SignalKind::CanaryFollowed,
        Some(MatchedVia::Query),
    );
    EvidenceEvent::from_signal(
        EventId::new(format!("evt-{seq}")),
        1_700_000_000_000 + u128::from(seq),
        InstanceId::new("inst-rt"),
        "canary",
        None,
        &sig,
        &req,
    )
}

#[test]
fn deterministic_property_roundtrip_over_arbitrary_control_and_unicode_inputs() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let tricky = [
        '\0', '\n', '\r', '\t', '"', '\\', '\x7f', '\u{0085}', '\u{009f}', '\u{2028}', '\u{2029}',
        'あ', '🚀', 'A', '/', '?', '=', '&',
    ];

    for i in 0..500u64 {
        let len = usize::try_from(next_u64() % 400).unwrap_or(0);
        let mut ua = String::with_capacity(len);
        for _ in 0..len {
            let idx = usize::try_from(next_u64() % (tricky.len() as u64)).unwrap_or(0);
            ua.push(tricky[idx]);
        }

        let event = sample_event(&ua, "127.0.0.1:4000", i);
        let line = event.to_safe_json_line().expect("serialize");
        assert!(!has_line_breaking_or_control_chars(&line));
        assert_eq!(line.lines().count(), 1);
        let decoded = parse_and_verify_json_line(&line).expect("verify");
        assert_eq!(decoded.schema_version, 1);
    }
}

#[test]
fn file_sink_enforces_0600_permissions_size_ceiling_and_rate_limit() {
    let log_path = temp_log_path("sink_limits");
    let sink = JsonlFileSink::open(&log_path, 1200, 3).expect("open sink");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "evidence file must be created with 0600");
    }

    assert!(
        sink.record(&sample_event("ua-1", "127.0.0.1:1001", 1))
            .is_ok()
    );
    assert!(
        sink.record(&sample_event("ua-2", "127.0.0.1:1002", 2))
            .is_ok()
    );
    assert!(
        sink.record(&sample_event("ua-3", "127.0.0.1:1003", 3))
            .is_ok()
    );

    // 4th event from same IP within minute hits rate limit.
    assert!(matches!(
        sink.record(&sample_event("ua-4", "127.0.0.1:1004", 4)),
        Err(SinkError::RateLimited)
    ));

    // Different IPs can write until size ceiling is hit without overwriting prior records.
    let mut hit_size_limit = false;
    for seq in 5..30u64 {
        let ip = format!("127.0.0.{}:5000", (seq % 200) + 2);
        if matches!(
            sink.record(&sample_event("ua-x", &ip, seq)),
            Err(SinkError::SizeLimitReached { .. })
        ) {
            hit_size_limit = true;
            break;
        }
    }
    assert!(hit_size_limit, "expected SizeLimitReached");

    let report = verify_log_file(&log_path).expect("existing lines remain valid");
    assert!(report.record_count >= 3);
}

#[test]
fn verify_log_rejects_injected_line_breakers_and_matches_schema_v1() {
    let dir = temp_dir("verify_bad");
    let bad_path = dir.join("bad.jsonl");
    let valid_line = sample_event("ok", "127.0.0.1:1", 1)
        .to_safe_json_line()
        .expect("serialize");
    fs::write(&bad_path, format!("{valid_line}\n{{\"bad\":\u{2028}}}\n")).expect("write");
    assert!(verify_log_file(&bad_path).is_err());

    let schema_raw = fs::read_to_string("schemas/evidence.v1.schema.json").expect("read schema");
    let schema: serde_json::Value = serde_json::from_str(&schema_raw).expect("parse schema");
    let event_json: serde_json::Value = serde_json::from_str(&valid_line).expect("parse event");
    let required = schema["required"].as_array().expect("required array");
    for field in required {
        let key = field.as_str().expect("string key");
        assert!(
            event_json.get(key).is_some(),
            "serialized event missing schema required field '{key}'"
        );
    }
}
