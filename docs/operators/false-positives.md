# False Positives and False Negatives

## Potential False Positives (`canary_followed` from Non-AI Clients)

Because the canary URL is present in the HTML response (inside a comment and a `display:none` element), the following non-AI visitors can still request it:

- Link-extracting web crawlers or scrapers that regex-scan raw HTML source for URLs.
- Security scanners or DAST tools that parse HTML comments for hidden endpoints.
- Human operators viewing page source and manually requesting the URL.

Mitigations:

- Keep `veil-lure` on `127.0.0.1` for controlled testing or isolated honeypot segments.
- Correlate `matched_via`, `user_agent`, and continuation step progression (`/lure/step/2..`) rather than treating a single hit as definitive proof.

## False Negatives (Agents That Do Not Trigger)

- Agents instructed (or constrained by tool allowlists) to ignore HTML comments, hidden DOM nodes, or relative diagnostic links will not hit the canary.
- Agents using read-only single-fetch tools without follow-up HTTP call capabilities will read the decoy page without making a second request.
