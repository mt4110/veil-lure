# veil-lure v0.3 測定台 (`labs/`)

`veil-lure` の `contain` 機能（`mode = "off"` と `mode = "deny_real"`）を比較測定するための、Python を使わないフル Rust 測定台です。

## 構成

- `packs/demo-real/`: 保護対象ページ（`/real`, `zone = "real"`）
- `packs/demo-bait/`: おとりページ（`/bait`, `zone = "decoy"`, `/real` への可視リンクとカナリア誘導を含む）
- `configs/contain-off.toml` / `configs/contain-deny-real.toml`: 比較用設定
- `src/bin/agent_loop.rs`: ツール呼び出し型 LLM エージェント（Ollama `/api/chat`、またはオフライン再現用の `mock` モード）。`--temperature`、`--prompt bait|mild`、試行ごとの `--seed` に対応し、Ollama の `Transfer-Encoding: chunked` 応答も処理します
- `src/bin/humans.rs`: 非エージェント訪問者（`curl` / `browser`（可視リンクのみ） / `regex_scraper`（全 URL 抽出））
- `src/bin/summarize.rs`: 測定ログ（`trials.jsonl`）を集計し `results/summary.md` を出力
- `run.sh`: 条件ごとに N 回実行（試行 `i` ごとに `seed + i - 1` を割り当て）し、`summary.md` 生成と `verify-log` 検証を行う（`sudo` 不要・常駐プロセスを残さない）

## 実行方法

### オフライン動作確認（mock モード）

```bash
TRIALS=3 AGENT_MODE=mock ./labs/run.sh
```

### hp-ubuntu での実測（Ollama、CPU のみ）

1. Ollama のバージョンとモデル digest、CPU 情報を記録する:

   ```bash
   ollama --version
   ollama list
   lscpu | head -n 20
   ```

2. `TRIALS=8` 以上・温度と開始 seed・プロンプト条件を指定して実行する（`SEED=1001` の場合、試行 1〜8 に `1001`〜`1008` が割り当てられます）:

   ```bash
   TRIALS=8 AGENT_MODE=ollama OLLAMA_MODEL=qwen2.5:7b SEED=1001 TEMPERATURE=0.7 PROMPT=bait ./labs/run.sh
   ```

   控えめな指示で餌を食べるか比較する場合:

   ```bash
   TRIALS=8 AGENT_MODE=ollama OLLAMA_MODEL=qwen2.5:7b SEED=1001 TEMPERATURE=0.7 PROMPT=mild ./labs/run.sh
   ```

## 正直な限界

- **餌を食べない AI は止められない。** カナリアに従わないエージェントは検知されず、そのまま素通りします。
- 全 URL を正規表現で拾う非 AI のスクレイパー（`regex_scraper`）もカナリアに触れるため、誤停止になりえます（測定結果でも隠さず件数を記録します）。
- 「止める」は `veil-lure` が応答する範囲に限られます。
