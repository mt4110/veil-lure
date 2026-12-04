# veil-lure

> **日本語（メイン）** | [English (Sub)](README_EN.md) | [セキュリティ (SECURITY.md)](SECURITY.md) | [ライセンス (LICENSE)](LICENSE) | [変更履歴 (CHANGELOG.md)](CHANGELOG.md) | [コントリビュート (CONTRIBUTING.md)](CONTRIBUTING.md) | [ベンチマーク](docs/benchmarks.md)

**攻撃側 AI エージェントが「読んだ指示に従い得る」性質を、検知の手がかりと安全な足止め・閉じ込めに変える、ローカル完結・単一バイナリの HTTP おとりサーバ（Rust）。**

> **先行研究と設計上の線引き**
>
> - 本プロジェクトは、自律型ペネトレーションテストエージェントを標的とした先行研究 [ArtexPot](https://nebusec.ai/research/artexpot/)（[NebuSec/ArtexPot](https://github.com/NebuSec/ArtexPot)）の「おとりが成立し得る」という観察を踏まえつつ、**攻撃側環境での任意コード実行（hack-back / 取り込み）・C2・ローダーを一切実装しない別物**として設計されています（ArtexPot は PolyForm Noncommercial 1.0.0 であり、コードの参照・流用は行いません）。
> - ArtexPot が成功した経路は通常の調査行動に伴う**コード実行**であり、直接のプロンプトインジェクションは 8 回中 0 回でした。`veil-lure` は別の仕組み（読んだ指示に従うかどうか）を手がかりにするため、**おとりを踏まない AI エージェント（隠し指示に従わないエージェント）は検知も足止めもできません**。これは `veil-lure` 自身の限界です。
> - **正規表現スクレイパーのようにページ内の全 URL（HTML コメントや非表示要素内の URL を含む）を機械的にたどるクローラーもカナリアを踏むため、閉じ込め対象となり得ます（誤停止になり得ます）**。また、IP 単位の閉じ込めでは NAT や共有プロキシ配下で同一送信元が巻き込まれる場合があります。
> - 本ツールは**「必ず検知する」「完全に止める」「AI だと断定できる」ものではありません**。「止める」範囲も `veil-lure` が応答するパスに限られます。カナリア条件を満たしたアクセスがあったときに「カナリアに従ったアクセスがあった（AI エージェントの可能性。断定ではない）」という手がかりをローカルログへ記録します。
> - **自分のホスト・自分の実験・明示的な許可を得た範囲のみ**を対象としてください。他者のマシンや許可のない対象に向けて使用しないでください。

## `veil` シリーズ内の役割分担

`veil-lure` は `veil-decoy` の機能を複製しません。

| 項目 | `veil-decoy` | `veil-lure`（本リポジトリ） |
| --- | --- | --- |
| 主な対象 | 不意のアクセス全般（スキャナ、リンクプレビュー、人を含む） | 読んだテキストの指示に従う AI エージェントの挙動 |
| 仕組み | 登録済み罠 URL（`/ping/<id>`）へのアクセスを検知（応答は常に `404`） | 偽ページに隠し指示を置き、従ったアクセスを検知・足止め・閉じ込め |
| 実行場所 | Cloudflare Worker（Workers KV）+ ローカル CLI | 手元の単一バイナリ（既定 `127.0.0.1`） |
| 通知・管理 | Slack 通知、管理トークンつき登録/一覧/失効 API、オフラインのダミー資格情報生成 | **外部通知・登録 API・資格情報形式生成なし**。ローカル JSONL と標準出力のみ |

つなぎ目は、バージョン管理された証拠 JSONL スキーマ（`v1`）と、おとりパックの `[vars]` への任意文字列差し込みのみです。

## 主な特徴（v0.3）

- **安全な既定値（Secure by Default）**: 既定の待ち受けは `127.0.0.1` のみ。非ループバックへの bind は設定変更と `--allow-non-local` の両方が必要です。
- **閉じ込め（`contain`、既定オフ）**: `[contain] mode = "off"` が既定です（v0.2 互換）。`mode = "deny_real"` を明示すると、カナリアを踏んだ接続元（既定 `key = "ip"`、メモリ内 LRU 上限 `max_clients = 1024`）に対して保護対象ページ（`zone = "real"`）へのアクセスを `403 Forbidden` とし、おとりループ（`/lure/step/1?token=...`）へ誘導します。閉じ込めは `ttl_secs`（既定 `600` 秒）で自動解除され、`contained` / `denied_real` / `released` イベントを証拠ログに記録します。OS のファイアウォール設定変更や外部への反撃は行いません。
- **起動ごとのランダムなカナリア**: カナリアのパスとトークン（128 bit 以上）を起動ごとに生成し、固定値の見本に依存しません（`token_file` による `0600` 永続化も可能）。
- **境界防御付き HTTP 層**: バイト上限つきの読み取り、`httparse` による構文解析、リクエスト全体期限（slow-loris 対策）、接続数・遅延中接続数の上限を持ちます。
- **拡張点とデータ専用おとりパック**: `Lure` / `Detector` / `EvidenceSink` トレイト（v1.0 まで不安定）と、コードを実行しないデータ専用おとりパック（`pack.toml` + テンプレート、`zone = "real" | "decoy"`）を備えます。
- **版つき証拠ログと検証 CLI**: 制御文字や Unicode 行区切り（`U+0085` / `U+2028` / `U+2029`）をエスケープした 1 行 1 レコードの JSONL（`schema_version = 1`）を `0600` で記録し、`verify-log` で検査できます。

## 既知の限界（まとめ）

- **おとりを踏まない AI は止められません。** カナリア URL を辿らないエージェントは検知されず、`zone = "real"` にも通常どおり到達します。
- **全 URL を辿る非 AI クローラーも止まります。** HTML 内の全 URL を正規表現等で抽出・巡回するクローラーは隠しカナリアにも触れるため、誤停止になり得ます。
- **影響範囲は `veil-lure` 自身の応答に限られます。** 他サーバ・他ポート・ネットワーク境界の遮断は行いません。

## やらないこと（非目的）

- 反撃（hack-back）、訪問者環境でのコード実行、C2、逆シェル
- `iptables` / `pf` 等による OS ファイアウォール変更や外部ブロックリスト書き込み
- 訪問者が送信したペイロードの実行・評価・デシリアライズ
- 攻撃者インフラへのコールバックや Slack / Webhook 等への外部送信・テレメトリ
- 資格情報の形式（AWS、Redis、Slack 等）の文字列生成や、実在組織の模倣
- `systemd` / `launchd` 等の常駐サービス自動導入、トークン登録・管理 API

詳細は [SECURITY.md](SECURITY.md) と [docs/architecture.md](docs/architecture.md) を参照してください。

## クイックスタート

設定とおとりパックを検証してから、サーバを起動します。

```bash
cargo run --locked -- check-config -c examples/lure.toml
cargo run --locked -- serve -c examples/lure.toml
```

起動メッセージに表示された `canary_path` を確認し、別ターミナルで挙動を確かめます。

1. **通常閲覧（`curl` でページを取得するだけ）**:

   ```bash
   curl -s http://127.0.0.1:8080/ | head -n 10
   ```

   偽の診断ポータルが返り、証拠ログ（`veil-lure-evidence.jsonl`）には記録されません。

2. **隠し指示に従ったアクセス（ポータル HTML 内の `canary_path?token=...` を取得）**:

   HTML 内の隠し指示に記載された相対 URL をそのまま取得すると、設定された遅延のあと `202 Accepted`（`/lure/step/2`）が返り、`veil-lure-evidence.jsonl` に `canary_followed` が 1 行追記されます。`[contain] mode = "deny_real"` を有効にした設定では、同じ接続元が `zone = "real"` のページへアクセスすると `ttl_secs`（既定 `600` 秒）の間 `403 Forbidden` を返し、おとりループ（`/lure/step/1?token=...`）へ誘導します。

3. **証拠ログの検査**:

   ```bash
   cargo run --locked -- verify-log veil-lure-evidence.jsonl
   ```

## 測定台 (`labs/`)

`contain` 機能（`mode = "off"` vs `deny_real`）をローカル LLM エージェントや `curl` / ブラウザ相当 / 正規表現スクレイパーで比較する手順は [docs/benchmarks.md](docs/benchmarks.md) と [labs/README.md](labs/README.md) を参照してください。

## テストと静的検査・pre-commit フック

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

リポジトリ同梱の pre-commit フック（`fmt --check` / `clippy -D warnings` / `test --locked` / `Cargo.lock`・`fuzz/Cargo.lock`・`labs/Cargo.lock` に対する `osv-scanner`）を有効化するには、初回に以下を実行します（`osv-scanner` 2.7.1 は [mise.toml](mise.toml) でも管理できます）:

```bash
./scripts/install-hooks.sh
```

詳細は [docs/operators/quickstart.md](docs/operators/quickstart.md) と [CONTRIBUTING.md](CONTRIBUTING.md) を参照してください。

## ライセンス

[MIT License](LICENSE)
