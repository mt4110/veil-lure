#!/bin/sh
set -eu

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

if [ -f labs/Cargo.toml ]; then
    cargo fmt --manifest-path labs/Cargo.toml --check
    cargo clippy --manifest-path labs/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path labs/Cargo.toml --locked
fi

if [ -f fuzz/Cargo.toml ]; then
    cargo metadata --format-version 1 --locked --offline --manifest-path fuzz/Cargo.toml >/dev/null
fi

if command -v cargo-deny >/dev/null 2>&1; then
    cargo-deny check licenses bans sources
elif [ -x "$HOME/.cargo/bin/cargo-deny" ]; then
    "$HOME/.cargo/bin/cargo-deny" --offline check licenses bans sources
fi

if command -v osv-scanner >/dev/null 2>&1; then
    osv-scanner scan source --all-vulns --lockfile=Cargo.lock
    if [ -f fuzz/Cargo.lock ]; then
        osv-scanner scan source --all-vulns --lockfile=fuzz/Cargo.lock
    fi
    if [ -f labs/Cargo.lock ]; then
        osv-scanner scan source --all-vulns --lockfile=labs/Cargo.lock
    fi
fi

if command -v cspell >/dev/null 2>&1; then
    cspell --no-progress "**"
fi

if command -v markdownlint-cli2 >/dev/null 2>&1; then
    markdownlint-cli2 "**/*.md"
fi

./scripts/lint-claims.sh
./scripts/check-readme-commands.sh
echo "ci-local: all checks passed"
