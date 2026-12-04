#![no_main]

use libfuzzer_sys::fuzz_target;
use veil_lure::http_front::{HttpLimits, parse_http_head};

fuzz_target!(|data: &[u8]| {
    let limits = HttpLimits::default();
    let _ = parse_http_head(data, "127.0.0.1:0".to_string(), &limits);
});
