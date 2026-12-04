#!/bin/sh
set -eu

# Reject unhedged/affirmative absolute or certification claims in public docs.
targets="README.md README_EN.md SECURITY.md CONTRIBUTING.md"
if [ -d docs ]; then
    targets="$targets docs"
fi

# Check affirmative claim patterns while allowing explicit negations ("ではありません", "not claim", etc.).
matches=$(grep -rnE 'OpenSSF\s*(準拠|認証|認定)|OpenSSF\s+(certified|compliant)|必ず検知(し|でき|する。)|完全に(止め|防ぎ|防ぐ)(ます|る。)|AI\s*(だと|であると)\s*断定(でき|し|する)' $targets || true)
filtered=$(printf '%s\n' "$matches" | grep -vE 'ではありません|しない|ではない|not claim|never claim|cannot|do not|does not|禁止|書かない' || true)

if [ -n "$filtered" ]; then
    echo "lint-claims: forbidden affirmative claim found:" >&2
    printf '%s\n' "$filtered" >&2
    exit 1
fi

echo "lint-claims: ok"
