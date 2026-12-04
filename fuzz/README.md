# Fuzzing targets for `veil-lure`

`fuzz/` is kept as a separate package outside the main Cargo workspace so
`libfuzzer-sys` never enters the main binary dependency graph.

## Targets

- `http_request`: arbitrary bytes -> `parse_http_head`
- `config_toml`: arbitrary UTF-8 -> `parse_config_toml_str` + `validate`
- `evidence_line`: arbitrary strings -> `EvidenceEvent::to_safe_json_line` -> `parse_and_verify_json_line`

## Local smoke run (requires nightly + `cargo-fuzz`)

```bash
rustup run nightly cargo fuzz run http_request fuzz/corpus/http_request -- -max_total_time=60
rustup run nightly cargo fuzz run config_toml fuzz/corpus/config_toml -- -max_total_time=60
rustup run nightly cargo fuzz run evidence_line fuzz/corpus/evidence_line -- -max_total_time=60
```
