# veil-lure Architecture

`veil-lure` is structured as a single-crate, single-binary modular monolith with inward-only dependencies (`adapter -> usecase -> domain -> core`).

## Module Boundaries

```mermaid
flowchart LR
  cli["cli (serve / check-config / verify-log)"] --> http["http_front (adapter)"]
  cli --> cfg["config / lure / evidence adapters"]
  http --> visit["visit (usecase)"]
  visit --> lure["lure"]
  visit --> detect["detect"]
  visit --> stall["stall"]
  visit --> evidence["evidence"]
  detect --> canary["canary"]
  lure --> core["core (shared value types)"]
  detect --> core
  stall --> core
  evidence --> core
  canary --> core
```

- `core`: Shared value objects (`EventId`, `InstanceId`, `RequestView`, `LureResponse`) and pure path/percent-decoding helpers. Zero I/O.
- `canary`: Per-run 128-bit+ token generation (`getrandom` via `OsTokenSource`), constant-time token comparison, duplicate-parameter rejection, and `0600` `token_file` persistence.
- `config`: Declarative configuration, strict TOML parsing (`toml` + `serde` with `deny_unknown_fields`), hard safety caps (`HARD_MAX_STALL_MS = 10000`, `HARD_MAX_CONNECTIONS = 256`, `HARD_MAX_STALLED_CONNECTIONS = 32`, `HARD_MAX_LOG_BYTES = 100 MiB`).
- `lure`: `Lure` extension trait, built-in `DiagnosticPortalLure`, and non-executable `PackLure` with template placeholder validation and credential-shape linting.
- `detect`: `Detector` extension trait and built-in `CanaryDetector`. Emits factual `Signal` values (`canary_followed`, `canary_mismatch`) without I/O.
- `stall`: `StallBudget`, `StallGuard` concurrency limiter, and `Sleeper` port.
- `evidence`: `EvidenceSink` extension trait, versioned `EvidenceEvent` (`schema_version = 1`), Unicode line-breaking/control escaping, `0600` append-only `JsonlFileSink` with size ceiling and per-source rate limiting, `StdoutSink`, and read-only `verify_log_file`.
- `visit`: `VisitEngine` orchestrating continuation steps, detectors, evidence dispatch, stalling, and lures decoupled from TCP sockets.
- `http_front`: `std::net` listener + `httparse` parser enforcing per-line (`4096 B`) and total header (`16384 B`) limits, max 64 header lines, overall slow-loris request deadline (`10 s`), `GET`/`HEAD`/`POST` allowlist, and bounded body draining.
- `cli`: Hand-written parser and `serve`, `check-config`, and `verify-log` subcommands.

## Extension Stability

The public extension traits (`Lure`, `Detector`, `EvidenceSink`) and exported structs/enums (marked `#[non_exhaustive]`) are **unstable until `1.0.0`**. Breaking changes during `0.x` are documented in `CHANGELOG.md`.

## Known Limitations

- Agents that ignore hidden instructions in fetched responses will not trigger the canary.
- Scrapers or humans inspecting raw HTML comments can also fetch the canary URL; a canary match records a behavioral fact (`canary_followed`), not proof of AI identity.
