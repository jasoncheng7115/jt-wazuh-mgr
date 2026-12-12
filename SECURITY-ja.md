# セキュリティポリシー

[English](SECURITY.md) | [繁體中文](SECURITY-zh-TW.md) | [日本語](SECURITY-ja.md)

## サポート対象バージョン

セキュリティ更新の対象は、**jt-wazuh-mgr** の最新リリースのみです。
問題を報告される前に、必ず最新版でご確認ください。

| バージョン | サポート |
|---------|--------------------|
| 1.8.x   | :white_check_mark: |
| < 1.8   | :x:                |

## 脆弱性の報告

脆弱性を発見された場合は、**公開の GitHub issue を作成しないでください。**
GitHub の[非公開の脆弱性報告](https://github.com/jasoncheng7115/jt-wazuh-mgr/security/advisories/new)
（Security → Report a vulnerability）からご報告いただくか、メンテナー
[@jasoncheng7115](https://github.com/jasoncheng7115) までご連絡ください。

次の内容を添えてください:
- 脆弱性の説明と、その影響
- 再現手順（可能であれば PoC も）
- 影響を受けるバージョン
- 想定される修正案があればその内容

数営業日以内に一次回答を差し上げます。問題が確認できしだい修正を準備してリリースし、
匿名をご希望でない限り、リリースノートにお名前を記載します。

## 適用範囲と配備に関する注意

本ツールは **Wazuh Manager の管理インターフェース**であり、
**Wazuh Manager 本体**（クラスタ構成ではマスターノード）にインストールすることを前提としています。
エージェントの再起動・削除・アップグレードやノード設定の編集ができるため、
特権を持つ管理アプリケーションとして扱ってください:

- **信頼できる管理ネットワーク内でのみ運用してください。** ポート `5000` を
  インターネットへ直接公開しないでください。VPN、ファイアウォール、
  またはアクセス制御を備えたリバースプロキシの背後に配置してください。
- **必ず HTTPS を使用してください。** 同梱の `--ssl-auto` は、Wazuh Dashboard が同じホストに
  ある場合は Dashboard の証明書を使い、それ以外は自己署名証明書を生成します。
  本番環境ではブラウザーが信頼する証明書をご利用ください。
- **認証**は Wazuh API に委譲しています。利用者は Wazuh API の認証情報でログインし、
  取得した JWT はセッション Cookie に入ります。この Cookie は署名されていますが暗号化はされて
  いないため、HttpOnly・SameSite=Lax とし、HTTPS では Secure と `__Host-` 接頭辞を付けています。
  ブラウザーは Cookie を同じホストのすべての port へ送り、Dashboard は通常同じホストにあるためです。
  Web UI モードでは Wazuh のパスワードが `config.yaml` に書き込まれることはありません。
- **総当たり攻撃への対策:** 同一 IP からのログイン失敗が続くと一時的にロックされます
  （既定: 3 回失敗で 30 分）。
- **最小権限:** 運用者に必要な権限だけを持つ専用の Wazuh API ユーザーとロールを
  作成してください（`create_api_user.py` を参照）。

## 組み込みの堅牢化

本アプリケーションには、入力検証とインジェクション対策が組み込まれています:

- エージェント ID、グループ名、ノード名、ユーザー名に対する厳密な検証
- パストラバーサルを防ぐためのパスのホワイトリスト検証
- すべての CLI 呼び出しにおけるシェル引数のエスケープ（`shlex.quote`）
- WPK アップロードにおける安全なファイル処理（`werkzeug.utils.secure_filename`）
- ログインジェクションを防ぐためのログのサニタイズ
- 管理操作の操作ログと監査証跡

## ソフトウェア部品表（SBOM）

各リリースの最上位に `sbom.cdx.json`（CycloneDX 1.5）を同梱しています。jt-wazuh-mgr のビルドとテストに使った Python パッケージの
バージョン（オフラインインストール用 wheel と SHA-256）、インターフェースが cdnjs から読み込むブラウザーライブラリとその SRI ハッシュ、
jt-container-vuln パックが実行する Trivy イメージ（ダイジェストで固定）を記載しています。オンラインインストールは実行時に
`requirements.txt` を解決するため、より新しいバージョンが入ることがあります。`tools/make_sbom.py` で再生成でき、古くなるとテストが失敗します。

## ソースコードスキャンの範囲

第三者がソースコード検査（SAST）を行う場合、**次をスキャンしてください**：

- `lib/`：サービス本体と Web インターフェース（`lib/web_ui.py`、`lib/static/`、`lib/ai_assets/mermaid_run.js`）
- `wazuh_agent_mgr.py`、`create_api_user.py`
- `packs/`、`packs5-base/`：ルールパック（パックが manager とエージェントにインストールするスクリプトを含む）
- インストールとサービスのファイル：`install.sh`、`uninstall.sh`、`jt-wazuh-mgr.service`

**次は除外してください**：

| パス | 内容 | 除外の理由 |
|---|---|---|
| `tests/` | 単体テスト、E2E テスト、パックのテストケース | 出荷しません。防御を検証するためにダミーの認証情報、トークン、攻撃文字列、マルウェアに似たコマンドラインを意図的に含んでおり、大量の誤検知になります |
| `tools/` | リリースチェック、SBOM・翻訳・ダッシュボードの生成、パックのサンドボックスとリリースゲート | 開発マシンでのみ実行し、サービスは読み込みません |
| `docs/` | プロジェクトのウェブサイト（GitHub Pages） | 生成された静的サイトで、製品には含まれません |
| `lib/vendor/` | 変更せずに同梱した mcp_wazuh | 作者が別途公開しているプロジェクト（MIT）で、そのリポジトリでスキャンしています。SBOM に記載 |
| `lib/ai_assets/mermaid.min.js`、`lib/ai_assets/chart.umd.min.js` | Mermaid、Chart.js（圧縮版） | サードパーティのライブラリで、SBOM でバージョンを確認します |
| `packs/*/dashboards/*.ndjson`、`packs/INDEX` | Wazuh ダッシュボードとパックのファイル一覧 | パックの manifest から生成 |
| `sbom.cdx.json`、`requirements.txt` | 依存関係の一覧 | コンポーネント（SCA）の検査対象で、ソースコードスキャンの対象ではありません |

各ツールの設定はリポジトリ最上位にあります：`sonar-project.properties`（SonarQube／SonarCloud）、`.semgrepignore`（Semgrep）、
`.snyk`（Snyk Code）、`pyproject.toml` の `[tool.bandit]`（Bandit、`-c pyproject.toml` を付けて実行）、`.gitattributes`（GitHub の言語統計）、
`.github/codeql/codeql-config.yml`（CodeQL。生成ファイルとサードパーティのコードのみ除外）。Checkmarx、Fortify などはスキャナー側で上の表のとおり設定してください。
これらの設定ファイルが同じ一覧を持つことはテストで確認しています。

## 免責事項

本ソフトウェアは、いかなる保証もなく「現状のまま」提供されます。
破壊的な操作（削除、再起動、アップグレード）を行う前には、重要な設定をバックアップし、
まず本番以外の環境で試してください。ご自身の責任においてご使用ください。
