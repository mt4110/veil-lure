# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Scope and Intended Use

`veil-lure` is a local-first HTTP decoy server for defensive research, learning, and authorized testing on systems you own or have explicit permission to test.

- **Default bind**: Strictly `127.0.0.1` (`localhost`). Binding to non-loopback addresses requires both an explicit configuration change and the `--allow-non-local` CLI flag.
- **No hack-back / no code execution**: `veil-lure` never executes visitor-supplied payloads, never runs dynamic plugins, never connects back to visitor infrastructure, and sends zero telemetry.
- **No real secrets**: All decoy placeholders in examples and built-in lures are clearly dummy markers (`EXAMPLE-*`). Lure pack linting rejects unmarked credential-shaped strings.
- **No absolute guarantees**: Canary logging records factual `canary_followed` events and non-definitive clues; agents that ignore hidden instructions are not detected.

## Non-Goals (Out of Scope)

- Offensive capabilities, loaders, C2, or reverse shells.
- Automatic installation as a system service (`systemd`, `launchd`).
- Collecting or transmitting logs to external endpoints.

## Reporting a Vulnerability

If you discover a security issue in `veil-lure` (for example, a parser panic, unbounded memory or connection consumption, log injection, or unintended non-local exposure), please report it privately via GitHub Private Vulnerability Reporting on the `mt4110/veil-lure` repository before public disclosure.

- **Target response time**: Initial acknowledgment within 72 hours; triage and remediation plan within 7 days.

Please include:

- Version or commit hash (`Cargo.lock` / `rustc --version`).
- Minimal reproduction steps or input payload.
- Observed impact.
