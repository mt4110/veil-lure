#![no_main]

use libfuzzer_sys::fuzz_target;
use veil_lure::config::parse_config_toml_str;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(cfg) = parse_config_toml_str(text)
    {
        let _ = cfg.validate(false);
    }
});
