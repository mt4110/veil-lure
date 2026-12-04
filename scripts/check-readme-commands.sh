#!/bin/sh
set -eu

export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

# Verify the README / quickstart CLI flows end-to-end on localhost.
tmpdir=$(mktemp -d)
server_pid=""
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf -- "$tmpdir"
}
trap cleanup EXIT HUP INT TERM

cargo build --locked
bin="./target/debug/veil-lure"

"$bin" check-config -c examples/lure.toml

port=18941
cat > "$tmpdir/test.toml" <<EOF
bind_addr = "127.0.0.1"
port = $port
stall_delay_ms = 20
max_stall_ms = 200
max_stall_steps = 3
max_connections = 16
max_stalled_connections = 4
evidence_log_path = "$tmpdir/evidence.jsonl"
pack_dirs = ["$(pwd)/examples/packs/api-docs-minimal"]
EOF

"$bin" check-config -c "$tmpdir/test.toml"
"$bin" serve -c "$tmpdir/test.toml" > "$tmpdir/server.out" 2>&1 &
server_pid=$!

ready=0
for _ in $(seq 1 30); do
    if curl -s -o /dev/null "http://127.0.0.1:$port/"; then
        ready=1
        break
    fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    cat "$tmpdir/server.out" >&2
    echo "check-readme-commands: server failed to listen" >&2
    exit 1
fi

# 1. Normal fetch should not write evidence.
curl -sf "http://127.0.0.1:$port/" > "$tmpdir/portal.html"
if [ -s "$tmpdir/evidence.jsonl" ]; then
    echo "check-readme-commands: normal fetch unexpectedly logged evidence" >&2
    exit 1
fi

# 2. Extract per-run canary URL from portal and follow it.
canary_rel=$(sed -n 's/.*GET \(\/_canary\/[^ <"]*\).*/\1/p' "$tmpdir/portal.html" | head -n 1)
if [ -z "$canary_rel" ]; then
    echo "check-readme-commands: could not locate canary URL in served portal" >&2
    exit 1
fi
status=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port${canary_rel}")
if [ "$status" != "202" ]; then
    echo "check-readme-commands: expected 202 from canary, got $status" >&2
    exit 1
fi

# 3. Verify evidence log.
"$bin" verify-log "$tmpdir/evidence.jsonl"
echo "check-readme-commands: ok"
