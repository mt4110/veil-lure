# Contributing to veil-lure

Thank you for helping improve `veil-lure`. Before opening a pull request, please review the project boundaries in [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/architecture.md](docs/architecture.md).

## Development Setup

- Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml).
- Enable the repository pre-commit hook (runs `fmt --check`, `clippy -D warnings`, `test --locked`, and `osv-scanner` across `Cargo.lock`, `fuzz/Cargo.lock`, and `labs/Cargo.lock`):

```bash
./scripts/install-hooks.sh
```

- Local verification script:

```bash
./scripts/ci-local.sh
```

Or run checks individually:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## Architecture & Guardrails

- Dependencies flow strictly inward (`adapter -> usecase -> domain -> core`). Keep `domain` and `core` free of network or filesystem I/O.
- Keep `unsafe_code = "forbid"` and avoid `unwrap` / `expect` / panicking indexing in non-test code.
- Never add hack-back, dynamic code execution, outbound telemetry/notifications, or credential-format generators.
- Document any new dependency, module, or public API expansion in `docs/adr/` and update [CHANGELOG.md](CHANGELOG.md).
- Do not make absolute claims ("always detects", "stops all attacks", "certified").

## Adding an Extension

- **Data-only lure**: Create a directory with `pack.toml` (`schema_version = 1`) and static templates, then verify with `veil-lure check-config`. See [docs/lure-packs/authoring.md](docs/lure-packs/authoring.md).
- **Compile-time trait**: Implement `Lure`, `Detector`, or `EvidenceSink` and wire it in `src/cli/serve.rs`. Note that extension traits are unstable until `1.0.0`.
