# Pull Request

## Summary

- Describe what changed and why.

## Checklist

- [ ] No hack-back, payload execution, telemetry, outbound alerts, or credential generators added.
- [ ] Dependencies flow strictly inward (`adapter -> usecase -> domain -> core`); no I/O in `domain`/`core`.
- [ ] Hard limits and localhost-by-default invariants preserved.
- [ ] Any new dependency, module, or `pub` expansion has an ADR under `docs/adr/` and an entry in `CHANGELOG.md`.
- [ ] Public docs avoid unhedged/absolute claims ("always detects", "stops all attacks", "certified").
- [ ] `./scripts/ci-local.sh` passes locally.
