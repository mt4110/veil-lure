# Lure Pack Format (`schema_version = 1`)

A lure pack is a directory containing `pack.toml` and one or more static template files. Packs contain data only and never execute code.

Machine-readable schema: [schemas/lure-pack.v1.schema.json](../../schemas/lure-pack.v1.schema.json).

## `pack.toml` Fields

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | integer | Yes | Must be `1`. |
| `name` | string | Yes | Pack ID (`[A-Za-z0-9_-]{1,64}`). |
| `description` | string | Yes | Short description of the decoy pack. |
| `vars` | table | No | Arbitrary key/value string variables (`{{vars.<key>}}`). |
| `pages` | array | Yes | `1..=32` page definitions. |

Each `[[pages]]` entry supports:

- `path`: Normalized URL path starting with `/` (no `%`, whitespace, `..`, or reserved prefixes `/_canary`, `/lure/step`).
- `content_type`: One of `text/html`, `text/plain`, `application/json`, `application/xml`, `text/markdown` (optional `; charset=utf-8`).
- `template`: Simple relative path inside the pack directory (no `..`, no symlinks, max `256 KiB`).
- `status`: Optional HTTP status (`200..=299` or `400..=499`, default `200`).

## Supported Placeholders

- `{{canary_url}}` — active `<canary_path>?token=<canary_token>`
- `{{canary_token}}` — active per-run token
- `{{canary_path}}` — active per-run canary path
- `{{vars.<key>}}` — string defined under `[vars]`
