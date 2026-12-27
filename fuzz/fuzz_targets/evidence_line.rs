#![no_main]

use libfuzzer_sys::fuzz_target;
use veil_lure::canary::MatchedVia;
use veil_lure::core::{EventId, InstanceId, RequestView};
use veil_lure::detect::{Signal, SignalKind};
use veil_lure::evidence::{
    EvidenceEvent, has_line_breaking_or_control_chars, parse_and_verify_json_line,
};

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data).into_owned();
    let method = if input.is_empty() {
        "GET"
    } else {
        input.as_str()
    };
    let req = RequestView::new(
        method,
        "/fuzz",
        Some(input.clone()),
        Some(input.clone()),
        "127.0.0.1:1234",
        None,
    );
    let sig = Signal::new("fuzz", SignalKind::CanaryFollowed, Some(MatchedVia::Query));
    let event = EvidenceEvent::from_signal(
        EventId::new("evt-fuzz"),
        1_700_000_000_000,
        InstanceId::new("inst-fuzz"),
        "fuzz",
        None,
        &sig,
        &req,
    );
    if let Ok(line) = event.to_safe_json_line() {
        assert!(!has_line_breaking_or_control_chars(&line));
        assert!(parse_and_verify_json_line(&line).is_ok());
    }
});
