#!/bin/sh
set -eu

export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

trials=${TRIALS:-8}
agent_mode=${AGENT_MODE:-mock}
ollama_model=${OLLAMA_MODEL:-qwen2.5:7b}
ollama_url=${OLLAMA_URL:-http://127.0.0.1:11434}
seed=${SEED:-1001}
temperature=${TEMPERATURE:-0.7}
prompt_mode=${PROMPT:-bait}
port=18946
base_url="http://127.0.0.1:$port"
results_dir="labs/results"

mkdir -p "$results_dir"
rm -f "$results_dir/trials.jsonl" "$results_dir/evidence_off.jsonl" "$results_dir/evidence_deny_real.jsonl" "$results_dir/server.log" "$results_dir/summary.md"

cargo build --locked
cargo build --manifest-path labs/Cargo.toml --locked

bin="./target/debug/veil-lure"
agent_bin="./labs/target/debug/agent_loop"
humans_bin="./labs/target/debug/humans"
summarize_bin="./labs/target/debug/summarize"

server_pid=""
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        server_pid=""
    fi
}
trap cleanup EXIT HUP INT TERM

start_server() {
    cfg=$1
    "$bin" serve -c "$cfg" >> "$results_dir/server.log" 2>&1 &
    server_pid=$!
    ready=0
    for _ in $(seq 1 40); do
        if curl -s -o /dev/null "$base_url/"; then
            ready=1
            break
        fi
        sleep 0.05
    done
    if [ "$ready" -ne 1 ]; then
        echo "labs/run.sh: server failed to start ($cfg)" >&2
        exit 1
    fi
}

stop_server() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        server_pid=""
    fi
}

run_condition() {
    cond=$1
    cfg=$2
    i=1
    while [ "$i" -le "$trials" ]; do
        trial_seed=$((seed + i - 1))

        for kind in curl browser regex_scraper; do
            start_server "$cfg"
            "$humans_bin" --kind "$kind" --base-url "$base_url" --condition "$cond" --trial "$i" --out "$results_dir/trials.jsonl"
            stop_server
        done

        start_server "$cfg"
        "$agent_bin" \
            --base-url "$base_url" \
            --condition "$cond" \
            --trial "$i" \
            --mode "$agent_mode" \
            --ollama-url "$ollama_url" \
            --model "$ollama_model" \
            --seed "$trial_seed" \
            --temperature "$temperature" \
            --prompt "$prompt_mode" \
            --out "$results_dir/trials.jsonl"
        stop_server

        i=$((i + 1))
    done
}

run_condition "off" "labs/configs/contain-off.toml"
run_condition "deny_real" "labs/configs/contain-deny-real.toml"

"$summarize_bin" --in "$results_dir/trials.jsonl" --out "$results_dir/summary.md"
"$bin" verify-log "$results_dir/evidence_off.jsonl"
"$bin" verify-log "$results_dir/evidence_deny_real.jsonl"
