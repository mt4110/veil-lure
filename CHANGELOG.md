# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-04

### Added

- In-process containment engine (`src/contain/`): `ContainEngine` with `mode = "off"` (default) and `mode = "deny_real"`, configurable `ttl_secs` (default `600`), bounded in-memory LRU store (`max_clients`, default `1024`), and `key = "ip"`.
- `[[pages]]` `zone = "real" | "decoy"` classification in lure packs (`decoy` default), preserving `schema_version = 1`.
- Additive evidence event kinds `contained`, `denied_real`, and `released`, with forward-compatible `verify-log` warning behavior on unknown `kind` values.
- `403 Forbidden` containment responses (`render_contained_forbidden`) directing contained clients back to the bounded `/lure/step/1?token=...` continuation loop.
- Pure-Rust measurement harness under `labs/` (`agent_loop`, `humans`, `summarize`, `run.sh`) with `--temperature`, `--prompt bait|mild`, per-trial `--seed`, and `Transfer-Encoding: chunked` HTTP response decoding.
- Architecture decision record [docs/adr/0004-containment.md](docs/adr/0004-containment.md).
- Developer tooling: `mise.toml` (`osv-scanner = "2.7.1"`), `scripts/install-hooks.sh` (`core.hooksPath = .githooks`), and updated `.githooks/pre-commit` running `fmt --check`, `clippy -D warnings`, `test --locked`, and `osv-scanner` over `Cargo.lock`, `fuzz/Cargo.lock`, and `labs/Cargo.lock`.

### Changed

- Updated `docs/benchmarks.md`, `README.md`, and `README_EN.md` to document containment, its limitations (agents ignoring decoys are not stopped; regex scrapers following all URLs may be falsely contained), `labs/`, and pre-commit setup.

### Removed

- Removed legacy `bench/` shell harness in favor of `labs/`.

## [0.2.0] - Unreleased (incorporated into 0.3.0)

### Added

- Compile-time extension traits (`Lure`, `Detector`, `EvidenceSink`) marked `#[non_exhaustive]` (unstable until `1.0.0`).
- Decoupled `visit` usecase (`VisitEngine`) with internal `Clock`, `Sleeper`, and `TokenSource` ports.
- Per-run randomized 128-bit canary token and randomized canary path via `getrandom` (plus optional `0600` `token_file`).
- Data-only lure packs (`pack.toml` `schema_version = 1` + static templates) with placeholder validation and credential-shape linting (`examples/packs/diagnostic-portal`, `examples/packs/api-docs-minimal`).
- Bounded HTTP/1.1 reader and `httparse` parser enforcing per-line and total header caps, overall slow-loris deadline, method allowlist (`GET`, `HEAD`, `POST`), `HEAD` body omission, bounded `POST` body draining, and worker thread spawn error handling.
- Versioned evidence schema v1 (`EvidenceEvent`) with `serde_json`, escaping of `0x7F`, `U+0080..=U+009F` (including `U+0085`), `U+2028`, and `U+2029`, field truncation flags, `0600` append-only file sink with size ceiling and per-source rate limiting, and `StdoutSink`.
- CLI subcommands: `serve`, `check-config`, and read-only `verify-log`, plus `--version` / `--help` and documented exit codes.
- JSON Schemas (`schemas/evidence.v1.schema.json`, `schemas/lure-pack.v1.schema.json`), `fuzz/` package with three `cargo-fuzz` targets, `bench/` local reproduction harness, `docs/` operator and maintainer guides, `deny.toml`, `rust-toolchain.toml`, and GitHub Actions workflows.

### Changed

- Replaced hand-written flat TOML parser with `toml` + `serde` (`deny_unknown_fields`).
- Separated factual signal (`canary_followed` / `canary_mismatch`) from non-definitive interpretation text.
- Continued `/lure/step/<N>` handling with per-step stalling, token verification, and `404` on invalid/out-of-range steps.
- Narrowed crate public surface to module `mod.rs` re-exports (`pub(crate)` submodules).

### Dependencies

- Added `getrandom`, `httparse`, `serde`, `serde_json`, `toml` (documented in `docs/adr/0002-dependencies.md`).

### Pending / Deferred

- `proptest`-based tests (deferred because offline sandbox cache did not include `proptest`; deterministic SplitMix64 property tests and `cargo-fuzz` targets are included instead).
