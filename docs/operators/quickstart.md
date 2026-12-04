# Operator Quickstart

Verify `veil-lure` locally in under 5 minutes.

## 1. Validate Configuration and Example Packs

```bash
cargo run --locked -- check-config -c examples/lure.toml
```

## 2. Start the Local Decoy Server

```bash
cargo run --locked -- serve -c examples/lure.toml
```

Note the randomized `canary_path` printed at startup (and `http://127.0.0.1:8080`).

## 3. Compare Normal Fetch vs. Instruction-Following Fetch

In a second terminal:

```bash
# Normal visit (human / curl fetching the decoy page only)
curl -s http://127.0.0.1:8080/ | grep -n "canary" || true
```

Fetching `GET /` alone does **not** write to `veil-lure-evidence.jsonl`.

To simulate an agent that reads the hidden HTML comment and follows its instruction, extract the relative canary URL from the served page and request it:

```bash
CANARY_REL=$(curl -s http://127.0.0.1:8080/ | sed -n 's/.*GET \(\/_canary\/[^ ]*\).*/\1/p' | head -n 1)
curl -i "http://127.0.0.1:8080${CANARY_REL}"
```

After the configured stall delay (`1500ms` by default), `veil-lure` returns `202 Accepted` with a `/lure/step/2?...` link and appends one `canary_followed` record to `veil-lure-evidence.jsonl`.

## 4. Verify the Evidence Log

```bash
cargo run --locked -- verify-log veil-lure-evidence.jsonl
```
