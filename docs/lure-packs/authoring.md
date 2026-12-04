# Authoring Lure Packs

## Safety Rules

1. **No real or realistic credentials**: Do not place realistic key prefixes (`AKIA...`, `ghp_...`, `xoxb-...`, DSN passwords, etc.) in templates or `[vars]`. `check-config` rejects credential-shaped strings unless an explicit `EXAMPLE`, `DUMMY`, or `PLACEHOLDER` marker appears on the same line (and still warns).
2. **Use `veil-decoy` via `[vars]` only if needed**: To place an external `veil-decoy` URL string inside a page, define it under `[vars]` (for example, `external_ping_url = "..."`). `veil-lure` treats it as static template text and never calls it.
3. **Validate before running**:

```bash
cargo run --locked -- check-config -c examples/lure.toml
```

See `examples/packs/diagnostic-portal/` and `examples/packs/api-docs-minimal/` for working examples.
