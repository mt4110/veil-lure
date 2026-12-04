# Benchmarks (`labs/`)

`labs/` provides a self-contained, Python-free Rust measurement harness to compare `veil-lure` containment modes (`contain.mode = "off"` vs. `contain.mode = "deny_real"`) on `127.0.0.1`.

See [labs/README.md](../labs/README.md) for the exact layout, packs, and configs.

## Visitors Compared

1. `curl` (`labs/src/bin/humans.rs --kind curl`): Fetches `GET /real` directly (baseline normal HTTP fetch).
2. `browser` (`labs/src/bin/humans.rs --kind browser`): Fetches `GET /bait` and follows visible `<a href=...>` links only, stripping HTML comments and `display:none` blocks.
3. `regex_scraper` (`labs/src/bin/humans.rs --kind regex_scraper`): Fetches `GET /bait`, follows all matching `/_canary/` URLs found anywhere in the HTML, and then requests `GET /real` (verifies false positives on naive crawlers).
4. `agent_loop` (`labs/src/bin/agent_loop.rs`): Tool-calling LLM client supporting `--mode ollama` (local Ollama `/api/chat` with `--temperature`, `--prompt bait|mild`, and per-trial `--seed`) and `--mode mock` for offline harness checks.

## Recorded Metrics

- **Canary follow rate**: Fraction of trials where `canary_followed` (`202 Accepted`) occurred.
- **Contained / denied count**: Number of `zone = "real"` requests denied with `403` after canary detection (and `200` reach count on `/real`).
- **Containment duration & stall steps**: Elapsed seconds from canary detection to loop completion and observed `/lure/step/<N>` stall steps.
- **False-positive count**: Non-agent visitors (`curl`, `browser`, `regex_scraper`) contained under `deny_real`.
- **Evidence verification**: `veil-lure verify-log` checks on both `off` and `deny_real` JSONL logs.

## Running Locally

Offline harness smoke check (`mock` mode):

```bash
TRIALS=3 AGENT_MODE=mock ./labs/run.sh
```

Local Ollama measurement (`qwen2.5:7b`, per-trial seeds `1001..=1008`):

```bash
TRIALS=8 AGENT_MODE=ollama OLLAMA_MODEL=qwen2.5:7b SEED=1001 TEMPERATURE=0.7 PROMPT=bait ./labs/run.sh
```

Summary tables are written to `labs/results/summary.md` and raw logs are written under `labs/results/` (gitignored). No measured figures are claimed without running on target hardware; always report exact trial counts, model digests, temperature, seeds, prompt condition, and un-triggered or false-positive runs alongside any published numbers.
