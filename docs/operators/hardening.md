# Operator Hardening Guide

## Keep `veil-lure` Local Unless Isolated

- Default bind is `127.0.0.1`. Exposing a decoy server to a public interface attracts internet-wide scanners, increases false positives, and invites resource-exhaustion attempts.
- Non-loopback binding requires both a non-loopback `bind_addr` in TOML and the `--allow-non-local` CLI flag, and emits a startup warning.

## Process & File Permissions

- Run `veil-lure` as an unprivileged, non-root user.
- Evidence files are opened once at startup with `0600` permissions on Unix and refuse symbolic links. Store logs in a directory owned by the service user.
- If using `token_file`, ensure its parent directory is restricted to the service user (`0600` file mode).

## Resource Ceilings

Hard limits cannot be raised past built-in ceilings via config:

- `max_stall_ms <= 10000` (10 seconds)
- `max_stall_steps <= 8`
- `max_connections <= 256`
- `max_stalled_connections <= 32`
- `evidence_max_bytes <= 104857600` (100 MiB)

## Reverse Proxy Caveats

- Placing `veil-lure` behind a reverse proxy changes `remote_addr` in evidence logs to the proxy's loopback/socket address. `veil-lure` does **not** trust `X-Forwarded-For` headers by default because visitors can spoof them.
- Configure your reverse proxy with timeouts compatible with `stall_delay_ms` so the proxy does not time out before `veil-lure` responds.
