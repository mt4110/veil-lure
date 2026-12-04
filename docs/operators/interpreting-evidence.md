# Interpreting Evidence Logs

`veil-lure` writes one JSON object per line (`schema_version = 1`) to the configured local JSONL sink.

## Fact vs. Interpretation

- `kind` records an observed HTTP fact:
  - `canary_followed`: The client requested the active `canary_path` (or valid `/lure/step/<N>`) with a matching per-run token via `matched_via` (`query` or `header`).
  - `canary_mismatch`: The client requested the active `canary_path` (or `/lure/step/<N>`) without a valid token (for example, guessing, stale token from an earlier run, or duplicate `token=` parameters).
- `interpretation` is a separate non-definitive string (`"Possible AI agent following hidden instructions; not definitive"`).

## What a Log Entry Does and Does Not Prove

- **Does show**: Something fetched the decoy page (or learned the current run's token) and issued a subsequent request matching the hidden instruction.
- **Does not prove**: That the visitor is an AI agent with certainty, or that every AI agent visiting the server was caught.

## Operational Checks

Always validate logs with `veil-lure verify-log <path>` before feeding them into downstream local tools. Never interpret raw untrusted `user_agent` or `path` fields as commands or unescaped shell arguments.
