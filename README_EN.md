# veil-lure

> [日本語 (Main)](README.md) | **English (Sub)** | [Security (SECURITY.md)](SECURITY.md) | [License (LICENSE)](LICENSE) | [Changelog (CHANGELOG.md)](CHANGELOG.md) | [Contributing (CONTRIBUTING.md)](CONTRIBUTING.md) | [Benchmarks](docs/benchmarks.md)

**A local-first, single-binary HTTP decoy server in Rust that turns an AI agent's tendency to follow read instructions into local detection clues, bounded response stalling, and optional in-process containment.**

> **Prior Art and Boundaries**
>
> - This project builds on the general observation from [ArtexPot](https://nebusec.ai/research/artexpot/) ([NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot)) that decoys can attract autonomous agents, while **deliberately excluding hack-back, arbitrary code execution on visitor hosts, C2, and loaders**. Because ArtexPot is licensed under PolyForm Noncommercial 1.0.0, no code from ArtexPot is referenced or reused.
> - In ArtexPot's evaluation, compromise happened through **code execution** during normal inspection, whereas direct prompt injection succeeded in **0 of 8** trials. `veil-lure` relies on a different mechanism (whether an agent follows read instructions); therefore, **AI agents that do not follow the decoy / hidden instructions cannot be detected or stopped**. That is a known limitation of `veil-lure` itself.
> - **Crawlers that mechanically extract and follow all URLs in a page (such as regex scrapers reading HTML comments or hidden elements) also hit the canary and will be contained, which can cause false positives.** Under IP-based containment, clients sharing a NAT or proxy IP can also be affected together.
> - `veil-lure` **does not claim to "always detect", "prove AI identity", or "completely stop" attacks**. Containment applies only to paths served by `veil-lure` itself. When a canary condition is satisfied, it records a factual `canary_followed` event with a separate non-definitive interpretation (`Possible AI agent following hidden instructions; not definitive`).
> - Use only on **hosts you own or environments where you have explicit authorization**.

## Position in the `veil` Series

`veil-lure` does not duplicate `veil-decoy`:

| Aspect | `veil-decoy` | `veil-lure` (this repository) |
| --- | --- | --- |
| Primary target | Unexpected traffic in general (scanners, previews, humans) | AI agents that act on instructions read in HTTP responses |
| Mechanism | Registered trap URLs (`/ping/<id>`) returning `404` | Fake pages with hidden instructions, local detection, bounded stalling, and optional containment |
| Runtime | Cloudflare Worker (Workers KV) + local CLI | Single local binary (binds `127.0.0.1` by default) |
| Alerting & tokens | Slack notifications, management API, offline dummy credential generator | **No outbound notifications, no registration API, no credential generators**. Local JSONL and stdout only |

Integration is limited to the versioned evidence JSONL schema (`v1`) and plain string `[vars]` in data-only lure packs.

## Key Features (v0.3)

- **Secure by Default**: Binds strictly to `127.0.0.1` unless both config and `--allow-non-local` are provided.
- **In-Process Containment (`contain`, off by default)**: `[contain] mode = "off"` preserves v0.2 behavior. When `mode = "deny_real"` is configured, a client source that follows the canary (keyed by IP by default, in-memory LRU capped by `max_clients = 1024`) receives `403 Forbidden` with a redirect link to the bounded decoy loop (`/lure/step/1?token=...`) when requesting `zone = "real"` pages. Containment expires automatically after `ttl_secs` (default `600` seconds) and records `contained`, `denied_real`, and `released` events without modifying OS firewalls or performing hack-back.
- **Per-Run Randomized Canary**: Generates a fresh 128-bit+ canary token and random canary path on each startup (optional `0600` `token_file` supported).
- **Bounded HTTP Front**: Enforces per-line and total header byte caps, an overall slow-loris request deadline, `httparse`-backed syntax/method checks, and connection/stall concurrency limits.
- **Extension Points & Data-Only Lure Packs**: Exposes compile-time `Lure`, `Detector`, and `EvidenceSink` traits (unstable until `1.0.0`) plus validated, non-executable lure packs (`pack.toml` + templates with `zone = "real" | "decoy"`).
- **Versioned Evidence & CLI Tooling**: Writes `0600` JSONL logs (`schema_version = 1`) escaping control and Unicode line-breaking characters (`U+0085`, `U+2028`, `U+2029`), with `serve`, `check-config`, and read-only `verify-log` subcommands.

## Known Limitations

- **Agents that ignore the decoy cannot be stopped.** If an agent does not follow the canary URL, it is never detected and reaches `zone = "real"` normally.
- **Regex-style crawlers following all URLs in HTML are also stopped.** Because they fetch URLs inside comments or hidden blocks, they trigger containment and count as false positives.
- **Scope is limited to `veil-lure` responses.** It does not protect other servers, ports, or network boundaries.

## Non-Goals

- Hack-back, remote code execution, C2, or reverse shells.
- Modifying OS firewalls (`iptables`, `pf`) or writing external blocklists.
- Executing, evaluating, or deserializing visitor-supplied payloads.
- Outbound callbacks, telemetry, or Slack / webhook notifications.
- Generating credential-shaped strings (AWS, Redis, Slack, etc.) or realistic impersonation of real organizations.
- Automatic installation of `systemd` or `launchd` services, or token registration APIs.

See [SECURITY.md](SECURITY.md) and [docs/architecture.md](docs/architecture.md) for details.

## Quick Start

Validate the example config and packs, then start the local server:

```bash
cargo run --locked -- check-config -c examples/lure.toml
cargo run --locked -- serve -c examples/lure.toml
```

1. **Normal visit (human / `curl` fetching the page)**:

   ```bash
   curl -s http://127.0.0.1:8080/ | head -n 10
   ```

   Returns the dummy portal; no canary record is written.

2. **Canary trigger (following the hidden instruction in the served HTML)**:

   Fetching the per-run relative URL embedded in the HTML comment triggers a bounded stall, returns `202 Accepted` pointing to `/lure/step/2`, and appends one `canary_followed` record to `veil-lure-evidence.jsonl`. When `[contain] mode = "deny_real"` is enabled, subsequent requests from that source to `zone = "real"` pages return `403 Forbidden` with a link to `/lure/step/1?token=...` until `ttl_secs` (default `600` seconds) expires.

3. **Verify the evidence log**:

   ```bash
   cargo run --locked -- verify-log veil-lure-evidence.jsonl
   ```

## Measurement Harness (`labs/`)

See [docs/benchmarks.md](docs/benchmarks.md) and [labs/README.md](labs/README.md) for comparing `contain.mode = "off"` vs. `"deny_real"` across local LLM agents (`ollama` / `mock`), `curl`, visible-link `browser`, and `regex_scraper`.

## Verification & Pre-Commit Hooks

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

To enable the repository pre-commit hook (`fmt --check`, `clippy -D warnings`, `test --locked`, and `osv-scanner` across `Cargo.lock`, `fuzz/Cargo.lock`, and `labs/Cargo.lock`), run:

```bash
./scripts/install-hooks.sh
```

`osv-scanner` `2.7.1` can also be provisioned via [mise.toml](mise.toml) (`mise install`).

See [docs/operators/quickstart.md](docs/operators/quickstart.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for more information.

## License

[MIT License](LICENSE)
