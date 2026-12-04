# Prior Art and Boundaries

## ArtexPot

- Reference: [ArtexPot: the honeypots that hack Artex back](https://nebusec.ai/research/artexpot/) / [NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot) (PolyForm Noncommercial 1.0.0)
- In ArtexPot's published evaluation against ARTEX 0.3.15, target-side compromise occurred through **code execution** when the agent handled realistic artifacts (33 of 36 runs across 6 targets, plus 8 of 8 on the backdoored SDK target), whereas **direct prompt injection succeeded in 0 of 8 trials**.
- `veil-lure` is built on a deliberately different boundary:
  - It does **not** perform hack-back, deliver payloads, host C2, or execute code on visitor hosts.
  - It tests whether a visitor follows hidden instructions to hit a local canary URL and records that event locally with bounded stalling.
  - Because ArtexPot uses PolyForm Noncommercial 1.0.0, no code from ArtexPot is referenced or reused in `veil-lure` (MIT).

## CISA Advisory Context

- Reference: [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) (2026-11-30)
- CISA highlights that agentic offensive frameworks increase the speed and scale of automated reconnaissance and exploitation, and recommends reducing attack surfaces, patching, phishing-resistant MFA, least privilege, segmentation, and log preservation.
- `veil-lure` is a small local research and detection-clue tool, not a replacement for those foundational controls.

## Role Split with `veil-decoy`

| Aspect | `veil-decoy` | `veil-lure` |
| --- | --- | --- |
| Target behavior | Any unexpected hit to a registered trap URL | AI agents acting on read instructions |
| Mechanism | Registered `/ping/<id>` endpoints returning `404` | Fake pages with hidden instructions + local canary + bounded stalling |
| Deployment | Cloudflare Worker (Workers KV) + local CLI | Single local binary (`127.0.0.1` by default) |
| Notifications | Slack alerts + management API | None (local JSONL and stdout only) |
| Credential helpers | Offline dummy credential generator (`aws`, `redis`, `api`, `postgres`, `slack`) | None (forbidden; pack lint rejects unmarked key-like strings) |
