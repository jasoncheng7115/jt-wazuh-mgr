# jt-wazuh-mgr v1.77.0

[English](README.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md)

クラスタ環境の Wazuh エージェントを管理するための、強力な Web ベース管理ツールです。

> **目的**: このツールは、Wazuh Dashboard に不足している、あるいは使いにくい管理機能を**補う**ために作られています。Wazuh Dashboard を**置き換えるものではなく**、補完するものです。

> **推奨**: Web UI を主なインターフェースとしてお使いください。本ツールの中心となる機能であり、すべての機能が利用できます。

![Version](https://img.shields.io/badge/version-1.77.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-AGPL--3.0-orange)
![Languages](https://img.shields.io/badge/UI-English%20%7C%20%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%20%7C%20%E6%97%A5%E6%9C%AC%E8%AA%9E-blueviolet)

🌐 **プロジェクトサイト:** https://jasoncheng7115.github.io/jt-wazuh-mgr/

---

## ⚡ ワンライナーでのインストール / アップグレード / アンインストール

Wazuh Manager 上（クラスタ構成ではマスターノード）で **root** として実行します:

```bash
# インストール
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# アップグレード（インストーラーを再実行するだけ。config.yaml は保持されます）
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# アンインストール
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/uninstall.sh | sudo bash
```

インストーラーは `/opt/jt-wazuh-mgr` にアプリケーションを配置し、Python の依存パッケージをインストールしたうえで、`systemd` サービス（`jt-wazuh-mgr`）を登録・起動します。完了後、**https://お使いの_WAZUH_MANAGER_の_IP:5000** を開き、Wazuh API の認証情報でログインしてください。

> インストール失敗やアップグレードがうまくいかない場合は、**[インストール／アップグレードのトラブルシューティング](https://jasoncheng7115.github.io/jt-wazuh-mgr/troubleshooting.html)**（検索可能）をご覧ください。

> すでにインストール済みの場合、ローカルでもアップグレード／アンインストールできます:
> ```bash
> curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash   # アップグレード
> sudo bash /opt/jt-wazuh-mgr/uninstall.sh                                                                # アンインストール
> ```

### 📦 オフラインでのインストール / アップグレード（Manager がインターネットに接続できない場合）

インターネットに**接続できる**マシンで、リリースと **Manager の** Python バージョンに合う wheel をダウンロードします（Manager で `/usr/bin/python3 -V`。以下の例は `3.9`）:

```bash
VER=X.Y.Z    # https://github.com/jasoncheng7115/jt-wazuh-mgr/releases のバージョン（先頭の "v" なし）
curl -fsSLO https://github.com/jasoncheng7115/jt-wazuh-mgr/archive/refs/tags/v$VER.tar.gz
tar xzf v$VER.tar.gz
docker run --rm -v "$PWD":/w -w /w python:3.9-slim \
    pip download --only-binary=:all: -r jt-wazuh-mgr-$VER/requirements.txt -d jt-wazuh-mgr-$VER/wheels
tar czf jt-wazuh-mgr-$VER-offline.tar.gz jt-wazuh-mgr-$VER
```

アーカイブを Manager にコピーし、root で実行します（インストールもアップグレードもこの 2 行で、`config.yaml` は保持されます）:

```bash
tar xzf /root/jt-wazuh-mgr-X.Y.Z-offline.tar.gz -C /root
bash /root/jt-wazuh-mgr-X.Y.Z/install.sh --offline
grep __version__ /opt/jt-wazuh-mgr/lib/__init__.py && systemctl is-active jt-wazuh-mgr
```

`--offline` はネットワークに一切接続せず、Manager に pip も不要です。詳しい手順（Docker が無い場合、バックアップと切り戻し、v1.19.0 以前向けの手動の手順、wheel が合わない場合）は **[オフラインでのインストールとアップグレード](https://jasoncheng7115.github.io/jt-wazuh-mgr/offline-install-ja.html)** を参照してください。

---

## 機能

### 表示言語
- **English / 繁體中文 / 日本語** をヘッダーの言語メニューから選べます。各言語はその言語自身の表記で並びます。選択した言語はブラウザーごとに保存されます。

### エージェント管理
- すべてのエージェントの状態をリアルタイムで表示
- 高度な絞り込み（状態、グループ、ノード、OS、バージョン、IP、名前、同期状態）
- 一括操作のための**便利な複数選択**
- **分布バー**: 状態・OS・バージョン・グループ・ノード・同期状態ごとのエージェント分布を視覚的に表示
  - セグメントをクリックするとエージェントを絞り込み
  - 表示切り替え時のアニメーション
- **統計の自動更新**: 上部の統計が 10 秒ごとにスライドアニメーション付きで更新
- **グループ操作**: グループへの追加／削除、別グループへの統合、特定グループのみに限定、グループ名の変更、**CSV からのインポート**（プレビュー付き）、**CSV へのエクスポート**
- 一括操作: 再起動、再接続、削除、アップグレード
- **ノードへ移動**（予定）: HAProxy 連携により特定ノードへエージェントを移行（開発中）
- ヘルスチェックと重複エージェントの検出（CLI：`agent health`、`agent duplicate --by=ip|name`）
- **Queue DB サイズの確認**: エージェントのキューデータベース使用量を監視し、一括クリアにも対応
- リアルタイムな進捗表示付きのエージェントアップグレードと、ここから開始したアップグレードのその後の一覧：アップグレード済み、旧バージョンのまま、戻ってきていない（5.x でも利用可）

### クラスタ対応
- マスター／ワーカー構成に完全対応
- ノードのサービス状態の監視
- マスター・ワーカー両ノードの **ossec.conf の編集**
- 任意のノードでの**サービス再起動**
- マスターノードからの **cluster.key のダウンロード**
- **WPK ファイル管理**: アップグレード用 WPK ファイルのアップロードと削除
- マスターとワーカー間の**同期状態の確認**（ルール、デコーダー、グループ、キー、リスト、SCA）。ノード間で差異のあるファイルの表示も含みます
- ワーカーノードの SSH によるリモート管理
- **HAProxy による agent の振り分け**：グループまたは個別の agent ごとに接続先ノードと、そのノードの停止時に別のノードを使うか待機するかを選べます。HAProxy ホスト用のセットアップスクリプトを生成し、変更は再起動なしで反映され、各 agent の現在のノードを表示します（4.x）
- **メール通知の管理**: `ossec.conf` の `<email_alerts>` ルールをフォームで管理。XML を手で編集せずに追加・編集・削除でき、すべてのワーカーノードへワンクリックで同期、変更前には自動バックアップ

### 統計とレポート
- 状態、グループ、ノード、OS、バージョン、ネットワークセグメント別の統計
- すべての統計表で列のソートが可能
- JSON／CSV へのエクスポート

### ルールビューアー
- **すべてのルールの一覧**（ソート・検索・ページ送り対応）。レベル範囲、ファイル、種類（カスタム／組み込み）で絞り込み
- **ルール階層の可視化**（`if_sid`、`if_matched_sid` による親子関係を折りたたみ可能なツリーで表示）
- ルール ID をクリックすると階層表示へ移動。展開するとシンタックスハイライト付きでルールの XML 全体を確認できます
- 同じ画面の**デコーダー階層**：ルートデコーダーとその下のデコーダーを表示し、デコーダー名またはファイル名で検索
- **大きさを問わない CDB リスト**：ページごとに表示し、キーと値を検索、1 件ずつ追加・変更・削除

### リスク、監視の空白、ケース
- **すべてのホストとアカウントにリスクスコア（0～100）**が付き、先に確認すべきものが分かります。スコアは言語モデルではなく、プログラムがここ数日のアラートから固定の規則で計算します。レベル、経過時間、そのルールがそのホストで通常かどうか、過去の分析、インターネットへの公開、CISA KEV の脆弱性、設定した重要度を使います。各スコアには元になったルールと変化が表示されます
- **監視の空白**：過去数日の同じ時間帯と比べて止まった、または大きく減ったログ、キューが満杯で失われたイベント、届いているのにアラートが出なくなったログ、不在のエージェント、書き込みが止まったマネージャーノード、古くなった脅威リスト、届かなかったアラートメール。1 時間ごとに確認します
- **ケースの対応**：担当者、優先度、段階、担当と完了の期限、タスク（完了前に必須にできます）、メモ、完了時の結果、かかった時間。ケースはプログラムがまとめるほか、手動でも開けます
- **対応計画**：ある種類のケースが開いたときに必ず行うことを決めます。タスク、メモ、担当者、優先度、通知、AI 調査、外部アドレスの遮断の提案です。計画がホストを変更することはなく、遮断は 1 件ずつ人が承認します（Wazuh 4.x）
- **影響範囲**：1 台のホストについて、30 日間にログインしたアカウント、そこから接続したホスト、そのアカウントが使われたほかの場所を表示します。jt-ipam を接続すると（任意）、名前、外部に開いているポート、仮想マシンも表示します
- **顧客**：顧客、部署、拠点ごとに agent グループを指定すると、上の各画面を 1 つだけで表示でき、セキュリティレポートも作成できます。表示を分けるだけで、アクセス制限ではありません
- **モデルの評価**：答えのわかっている 12 件の架空のインシデントで、言語モデルの判断の正確さを使う前に確かめられます
- 3,000 台の agent で測定済みです（Wazuh 4.x と 5.x（beta）の記録形式）

### 普段と異なる動作、攻撃経路、脅威ハンティング
- **普段と異なる動作**：すべてのアカウントと内部アドレスを、その前の 14 日間と比べます。新しい国・ネットワーク・アドレス・ホスト、普段と違う時間帯、多数のホスト、多数の失敗、sudo で初めて実行したプログラム、機密ファイルの少しずつのコピー。各項目に、今回の内容、普段の内容、元になったアラートを表示します
- **攻撃者**：似た動きをする外部アドレスを 1 つのグループにまとめ、何を試し、拒否後に手口を変えたかを示します。ローカルモデルが狙いを説明し、ブロックを提案することもあります。ブロックは人が承認します。設定でオンにすると、モデルの確信度が高い攻撃は自動で一時的にブロックされます（Wazuh 4.x）
- **攻撃経路**：複数のホストの普段と異なるアラートを、ログインまたは共通の送信元でつながる場合に時間順に並べ、ATT&CK の段階を示します。アドレス、アカウント、ホストを指定した追跡もできます
- **脅威ハンティング**：17 種類を 1 日 1 回、または必要なときに実行します（認証情報の窃取、セキュリティツールの停止、ログの消去など）。モデルに提案させることも、自分の考えを調べさせることもできます。モデルは読み取りだけを行います
- **過去の記録から指標を検索**：注意喚起を貼り付けると、アドレス、ドメイン、ファイルハッシュ、メールアドレスを取り出し、保存されている記録から 1 回または毎日検索します。モデルは不要で、外部には何も送信しません
- **ルールの調整**：新しい情報がないのに最も手間を取るルールと、そのアラートの共通点を示し、確認してコピーできる例外を作成します。ルールを自動で変更することはなく、例外が適切でない場合は理由を表示します
- **ATT&CK カバー状況**：agent の OS ごとに、読み込まれたルールが気付ける攻撃手法、対応するログが見当たらず機能していない可能性があるルール、該当するルールのない手法を示し、補えるルールパックも表示します

### AI チャット
- **AI チャット**：アラート、脆弱性、インベントリ、Wazuh 自体の状態を普通の言葉で質問できます。ツールはすべて読み取り専用で、実行したクエリはすべて表示します。回答からダッシュボード、アラートの監視、以前の期間との比較、ブロックリスト、ケース、印刷用レポート、定期質問を作れます。OpenAI API 互換のサーバーと Claude API に対応（実際のサービスではまだ検証していません）

### ルールパック
- Jason Tools が保守する**検知ルール群のカタログ**。UI からインストールできます
- 各パックはマニフェストのもとにルール・デコーダー・CDB リストをまとめています。開くとインストールされるファイル、その配置先、使用するルール ID を確認できます
- インストールは保護されています: **ルール ID の重複検出**、上書きされるファイルのバックアップ、`wazuh-analysisd -t` による検証、そして**いずれかの手順が失敗した場合の完全なロールバック**
- 一覧には**この Wazuh マネージャーにインストールされているバージョン**と**この jt-wazuh-mgr に同梱のバージョン**が並び、更新できるパックに印を付けて件数も表示します。マネージャー側のほうが新しい場合は「更新」としてダウングレードを勧めません
- 新しいリリースで新しいバージョンが出たら、インストール済みのパックをそのまま**更新**できます。まず計画を表示し、各ファイルが追加・更新・削除されるのか、変更済みのためそのまま残すのかを示したうえで、同じバックアップ・検証・ロールバックで実行します。サイトが管理するリスト（承認リスト、内部ネットワーク、更新プログラムが書き込むリスト）は置き換えません。新しいファイルは既存のエージェントグループにも届き、お使いのバージョン以降に追加されたエージェント側の手順も一覧表示します
- 削除時は置き換えられたファイルを復元し、**編集されたルールファイルの破棄を拒否**し、サイトが管理するリストは残します
- マネージャー以外での設定（Sysmon のフィルター、auditd、エージェントグループ、syslog 転送）が必要なパックには**セットアップガイド**を同梱：番号付きの手順、コピーできるコマンド、各手順の確認方法、表示・ダウンロードできるエージェント側ファイル
- 手作業でファイルを配置したパックは**インストール済み（未登録）**として認識し、自分自身との競合とは報告しません
- **「アクティブレスポンス」タブ：** 何を保護しているか（レスポンスごとのカードで、きっかけ、動作、期間、実行ホスト、発動回数を分かりやすく表示）、現在ブロック中のアドレスと残り時間、1 日あたりのブロックと隔離ファイルの数、最近のアクションを 1 ページで確認できます。jt-waf-mgr のブロックと YARA の隔離も含み、AI の読み取り専用 indexer 接続があればクラスターの全ノードの履歴を表示します。「ブロックしない（例外）」で例外（脆弱性スキャナー、監視ホスト）を一か所で管理し、全ノードの `white_list` と AI のブロック禁止リストにメモ付きで登録します
- **「syslog 中継」タブ（エージェントを導入できない機器向け）**（ファイアウォール、スイッチ、NAS）：Wazuh エージェントを導入した Linux ホスト 1 台が syslog を受信し、機器ごとに 1 つのファイルに書き込み、エージェントがマネージャーに送ります。このページで機器の一覧（アドレス、名前、ログの形式）を管理し、rsyslog、ファイルのローテーション、5 分ごとの確認を設定するスクリプトを作成し、各機器の記録が届いているかを表示します。機器ごとにテスト記録を送って ID で検索でき、設定を始める前に機器のログ行を貼り付けて、中継ホストが何を書き込み、Wazuh が認識するかを確認することもできます。機器の送信停止、一覧にない送信元、ディスク残量の不足はアラートになります。Wazuh 5.x 自体は syslog を受信しなくなったため、中継ホストで収集します。機器に必要な Wazuh 5.x の統合（初期状態では無効）を有効にすることもできます
- **アクティブレスポンス（任意）：** パックはレスポンス（例：ブルートフォースの送信元をブロック）を提供できます。インストールしても有効にはならず、それぞれ何をどこでブロックするか、リスクを明記しています。有効にすると印を付けたブロックをクラスターの全ノードの `ossec.conf` に書き込み、ノードごとに検証し、いずれかが受け付けなければ全ノードを元に戻します。無効にするとファイルは完全に元どおりになります。各ノードの `white_list` と、再起動が必要なマネージャーも表示します
- **インストール直後から静か：** 大量のアラートを止めるためにサイトのリストを登録する必要のあるパックはありません。ログインの成功は意味のあるときだけアラートにします（組み込みの管理者、パブリックアドレス、失敗直後の成功、あるアカウントがあるアドレスから初めて現れたとき）。許可リストは任意の調整です
- **サービスをまたぐアカウントの安全：** 各パックがログインの試行を同じ方法でタグ付けするため、1 つのアドレスが SSO・メールサーバー・Nextcloud に同時にパスワードスプレーを行い、直後にログインしても、無関係な 3 件ではなく 1 件のアラートになります。メールアカウントには乗っ取りの連鎖（新しいアドレスからのログイン後の転送設定、パスワードや二要素認証の変更）、SMTP／ActiveSync のパスワードスプレー、メールボックスの吸い出しの検知もあります
- **すべてのパックに Wazuh ダッシュボード**（Explore → Dashboards）：アラート数、レベル別の推移、上位のルール、エージェント、送信元アドレスとアカウント、最新のアラートを、そのパックのルール ID に絞って表示。パックのダイアログからダッシュボードのユーザーでインポートするか、ファイルをダウンロードして Saved objects でインポートします（オフライン可）
- 同梱パック 46 個: Wazuh の評価が低すぎる、または通知されない脆弱性（CISA KEV に載る脆弱性をレベル 12 に、未評価の脆弱性も通知）と、nodejs.org・python.org と照合する Node.js／Python のバージョン、サービスをまたぐアカウントの安全、Web の探索と露出（機密ファイルや脆弱性エンドポイント、実際に取得されたか。Apache、nginx、IIS に対応し、IIS／ASP.NET の攻撃手法も検知）、PHP（CVE フィードを待たずに php.net のセキュリティリリースが未適用、またはサポート終了ブランチのホストを検出。ワーカーのクラッシュ、設定のバックドア、アップロードディレクトリの Web シェル、PHP が起動したコマンド）、Linux ホストの完全性（アカウント、sudo、すべてのスケジュール場所、systemd、PAM、preload、SSH 鍵）、稼働中の Docker コンテナのイメージの脆弱性（Trivy、毎日、CISA KEV 付き）、可搬実行ファイルの検知（Windows／Linux／macOS）、IP 脅威インテリジェンス、マルウェアのハッシュ照合、読みやすいアラート要約メール、Zimbra、Z-Push、Proxmox VE と Ceph、Proxmox Backup Server、Proxmox Mail Gateway、OPNsense、ShareTech（眾至）防火牆、ModSecurity WAF 監査ログ、OpenVPN、言語モデルを動かすサーバー（Ollama、vLLM、LiteLLM、Strata）、jt-doc-tools、jt-glogarch、jt-live-whisper、jt-waf-mgr、Zenarmor、AdGuard Home、fail2ban、Keycloak、Univention Corporate Server／Samba AD、Nextcloud、LibreNMS、Oxidized、Synology DSM、Odoo、Jitsi Meet、Zulip（送信できなかったメール）、Docker、RustDesk サーバー、jt-ipam、jt-vc-portal、FIM が Web と一時パスで報告したファイルの YARA-X スキャン（隔離と、ホストごとの毎日の稼働報告付き）、機密フォルダーのアクセス記録（誰がどのプログラムでどのファイルを読み、変更し、削除したか。Linux の auditd と Windows のオブジェクトアクセス監査）、Sysmon と Defender には見えるのに Wazuh の標準ルールでは通知されない Windows の攻撃手法（シャドウコピー削除、イベントログ消去、LSASS ダンプ、セキュリティツール停止、Defender 除外の追加、LOLBin による代理実行、Office からのシェル起動、C2 の既定のパイプ名、未署名ドライバー、探索コマンドの連続実行）、Wazuh 自体の健全性（重要なエージェントのオフライン、1 日報告のないエージェント、イベントキューのあふれ）、そして AI コーディングエージェント（Claude Code、Codex、opencode、Gemini CLI、Cursor、GitHub Copilot）がホスト上で行った操作の監査記録、上記の syslog 中継ホスト。どのパックも、ベンダーのドキュメント、製品のソースコードにある実際のログ形式、セキュリティアドバイザリ（CISA KEV を含む）、MITRE ATT&CK と照らし合わせ、使い捨ての Wazuh マネージャーコンテナで 1 件ずつテストしています

### セキュリティ
- すべてのパラメーターに対する入力検証。コマンドインジェクションとパストラバーサルへの対策
- 安全なファイルアップロード処理
- 操作の**完全なログ記録と監査**
- **API ユーザー管理**: Wazuh API のユーザーとロールの作成・変更・管理
- 総当たり攻撃への対策（IP ロックアウト: ログイン 3 回失敗で 30 分間ロック）
- セキュリティ方針と堅牢化については [SECURITY.md](SECURITY.md) を参照してください
- リリース前に何を検証しているか（および何を検証していないか）は [TEST-PLAN.md](TEST-PLAN.md) を参照してください

## スクリーンショット

| | |
|---|---|
| ログイン | ![Login](screenshots/1_login.png) |
| エージェント一覧 | ![Agents](screenshots/2_agents.png) |
| エージェント操作と Queue DB | ![Agent Actions](screenshots/3_selected_action_queuedb.png) |
| グループ | ![Groups](screenshots/4_groups.png) |
| ノード | ![Nodes](screenshots/5_nodes.png) |
| agent の振り分け（HAProxy） | ![agent の振り分け（HAProxy）](screenshots/32_agent_routing.png) |
| WPK ファイル管理 | ![WPK Files](screenshots/6_nodes_wpkfiles.png) |
| ルールビューアー | ![Rules](screenshots/7_rule.png) |
| API ユーザー | ![API Users](screenshots/8_apiusers.png) |
| ログビューアー | ![Logs](screenshots/9_logs.png) |
| ossec.conf の編集 | ![Edit Config](screenshots/10_node_editconfig.png) |
| エージェントのアップグレード | ![Upgrade 1](screenshots/11_upgrade_agent_1.png) ![Upgrade 2](screenshots/11.5_upgrade_agent_2.png) ![Upgrade 3](screenshots/12_upgrade_agent_3.png) |
| エージェントの詳細 | ![Agent Detail](screenshots/13_agent_detail.png) |
| インベントリ（全エージェント横断検索） | ![Inventory](screenshots/14_inventory.png) |
| syslog 中継（エージェントを導入できない機器） | ![Syslog relay](screenshots/22_syslog_relay.png) |
| ホストとアカウントのリスク | ![リスク](screenshots/23_risk.png) |
| 監視の空白 | ![監視の空白](screenshots/24_monitoring_gaps.png) |
| 普段と異なる動作 | ![普段と異なる動作](screenshots/26_unusual_behaviour.png) |
| 攻撃者 | ![攻撃者](screenshots/36_attackers.png) |
| 攻撃経路 | ![攻撃経路](screenshots/27_attack_paths.png) |
| 脅威ハンティング | ![脅威ハンティング](screenshots/28_threat_hunting.png) |
| ルールの調整 | ![ルールの調整](screenshots/29_rule_tuning.png) |
| ATT&CK カバー状況 | ![ATT&CK カバー状況](screenshots/31_attack_coverage.png) |
| 過去の記録から指標を検索 | ![過去の記録から指標を検索](screenshots/30_indicators.png) |
| ケースの対応 | ![ケース](screenshots/25_case.png) |
| 顧客 | ![顧客](screenshots/33_customers.png) |
| 影響範囲 | ![影響範囲](screenshots/34_blast_radius.png) |
| 対応計画 | ![対応計画](screenshots/35_response_plan.png) |
| ルールパック | ![Rule Packs](screenshots/15_rule_packs.png) |
| ルールパックの詳細 | ![Rule Pack Detail](screenshots/16_rule_pack_detail.png) |
| ファイル名別のルール | ![Rules by file](screenshots/17_rules_by_file.png) |
| 統計 | ![Statistics](screenshots/18_statistics.png) |

## クイックスタート

### 動作要件
- Python 3.8 以上
- Wazuh Manager 4.x（4.14.7〜4.14.10 で動作確認）、または **Wazuh 5.0（ベータ）**：下記参照
- インストーラーは Python の依存パッケージをシステムの Python ではなく `/opt/jt-wazuh-mgr/vendor` に入れます。システムへの pip を拒否するディストリビューション（Ubuntu 24.04、Debian 12）でも動作し、OS アップグレードで Python のバージョンが変わっても動き続けます
- **Wazuh Manager 上にインストールすること**（クラスタ構成ではマスターノード）

### Wazuh 5.0（ベータ）
Wazuh 5.0 のマネージャーに接続できます。5.0 がしばらく使われるまでは **ベータ** と表示します。ログイン時にサーバーのバージョンを読み取り、画面がそれに合わせます：
- **5.0 で使えるもの：** エージェント、グループ、ノード（デーモンの状態、ログ、`/etc/wazuh-manager/wazuh-manager.conf` の設定）、API ユーザー、統計。5.0 で追加：**登録トークン**（作成、一覧、取り消し）、エージェントまたはマネージャーの**再読み込み**、**即時の脆弱性スキャン**。
- **インベントリ：** 5.0 では Wazuh indexer にのみあります。インベントリタブは読み取り専用の indexer 接続（`/etc/jt-wazuh-mgr/indexer-ai.json`）で `wazuh-states-inventory-*` を読みます。4.x はこれまでどおり API を使います。
- **5.0 のルールは indexer にあります：** ルールタブはそこにある Sigma ルールとデコーダーを一覧し、ログテストは選んだスペースに対して実行します。すべてのルールパックに 5.x の内容（ベータ）があり、ルールパックタブから導入・更新・削除できます。毎回 indexer 管理者の認証情報が必要で、その場限りで使い、保存しません。移植していない一部のルールは各パックの `v5/PORTING.md` に記載しています。Wazuh 5.0 は「初めて見た」ことを判定できないため、必要なパックには master ノードの小さなスクリプトで補います。
- **AI 対応と AI チャット** は 5.0 でも使えます。検知結果（`wazuh-findings-v5-*`）とイベント（`wazuh-events-v5-*`）を読みます。
- **5.0 で使えないもの：** CDB リスト、メールアラート、エージェントの再接続（いずれも Wazuh 5.0 で廃止）と、本ツールからのアドレス遮断。5.0 のアクティブレスポンスは Wazuh Dashboard で設定し、ここでは表示だけです。
- 5.0.0 の API 仕様と、トークンでエージェントを登録した 5.0.0 シングルノードのマネージャーで確認しました。

### インストール

上記の[ワンライナーインストーラー](#-ワンライナーでのインストール--アップグレード--アンインストール)を使うか、クローン後に手動で実行します:

```bash
python3 -m pip install --target vendor -r requirements.txt
./wazuh_agent_mgr.py --web --ssl-auto
```

**https://お使いの_WAZUH_MANAGER_の_IP:5000** を開き、Wazuh API の認証情報でログインします。

> **補足**: 本ツール専用の API ユーザー（一度 `wazuh` でログインして「API ユーザー」タブで作成するか、`create_api_user.py` を使用）、または `wazuh` でログインしてください。`wazuh-wui` は Dashboard 自身のアカウントのため避けてください。Dashboard 側でそのトークンが取り消されると、本ツールも一緒にログアウトされます。既定アカウントのパスワードはインストール時に生成される `wazuh-install-files.tar` の中、またはインストール記録に記載されています。
>
> `--ssl-auto` は、Wazuh Dashboard が同じホストにある場合は Dashboard の証明書を使い、それ以外は自己署名証明書を生成します。

### その他のオプション

```bash
# ポートを変更する
./wazuh_agent_mgr.py --web --port 8443 --ssl-auto

# 独自の SSL 証明書を使う
./wazuh_agent_mgr.py --web --ssl-cert /path/to/cert.pem --ssl-key /path/to/key.pem
```

### systemd サービス

インストーラーが systemd サービスを自動的に登録・起動します。管理用コマンド:

```bash
systemctl status jt-wazuh-mgr       # 状態を確認
systemctl restart jt-wazuh-mgr      # サービスを再起動
journalctl -u jt-wazuh-mgr -f       # ログを表示
```

## CLI の使い方

```bash
# すべてのエージェントを一覧表示
./wazuh_agent_mgr.py agent list

# エージェントを絞り込む
./wazuh_agent_mgr.py agent list --status=Active --group=production

# 状態のクイック照会
./wazuh_agent_mgr.py agent disconnected
./wazuh_agent_mgr.py agent pending

# グループ管理
./wazuh_agent_mgr.py group list
./wazuh_agent_mgr.py group add-agent webservers 001 002 003

# ノード管理
./wazuh_agent_mgr.py node list
./wazuh_agent_mgr.py node reconnect 001 002

# 統計
./wazuh_agent_mgr.py stats report
```

### 出力形式

`table`（既定）、`json`、`csv` の 3 種類に対応しています。

```bash
./wazuh_agent_mgr.py agent list --format=json
./wazuh_agent_mgr.py agent list --format=csv > agents.csv
./wazuh_agent_mgr.py stats report --format=json > report.json
```

### ドライランモード

すべての書き込み操作は `--dry-run` に対応しており、実行せずに内容を確認できます:

```bash
./wazuh_agent_mgr.py agent delete 001 --dry-run
# 出力: [DRY-RUN] Would execute: /var/ossec/bin/manage_agents -r 001
```

## 設定

`config.yaml`（テンプレートが同梱されています。**Web UI モードでは認証情報の設定は不要です**）:

```yaml
wazuh_path: /var/ossec

# API 設定
# Web UI モード: username／password は不要（ブラウザーからログインします）
# CLI モード:    ./wazuh_agent_mgr.py agent list のようなコマンドには username／password が必要です
api:
  enabled: false           # CLI モードで使う場合は true
  host: localhost
  port: 55000
  username: wazuh          # CLI モードのみ
  password: ""             # CLI モードのみ。wazuh-install-files.tar を参照
  verify_ssl: false

# Web UI の設定
web:
  session_timeout: 120     # 分
  trusted_proxies: []    # X-Forwarded-For を信頼する他ホストのリバースプロキシ

# 任意: ワーカーノードをリモート管理するための SSH 設定
# ssh:
#   enabled: true
#   key_file: /root/.ssh/wazuh_cluster_key
#   nodes:
#     worker01:
#       host: 192.168.1.100
#       port: 22
#       user: root
```

### Web UI と CLI の設定の違い

| 設定項目 | Web UI | CLI |
|---------|--------|-----|
| `api.enabled` | 不要 | `true` |
| `api.username` | 不要（ブラウザーからログイン） | 必要 |
| `api.password` | 不要（ブラウザーからログイン） | 必要 |
| `ssh.*` | 任意（リモートノード管理用） | 任意 |

## 国際化（i18n）

UI は英語で書かれており、繁體中文と日本語へはすべてクライアント側で翻訳されます。
UI の文字列は `lib/i18n_engine.js` にあり、`tools/build_i18n.py` によって
`lib/web_ui.py` に埋め込まれます。翻訳を追加・修正する手順:

```bash
# lib/i18n_engine.js を編集してから、web_ui.py に埋め込み直す
python3 tools/build_i18n.py
```

言語を増やす場合は、`I18N` と `I18N_PATTERNS` にその言語のキーを追加し、
`SUPPORTED` に言語コードを加えるだけです。それ以外に言語固有の箇所はありません。

## 技術スタック

- **バックエンド**: Python、Flask
- **フロントエンド**: 素の JavaScript と CSS（フレームワークなし）
- **Wazuh 連携**: CLI コマンド ＋ REST API

## 免責事項

本ソフトウェアは明示・黙示を問わずいかなる保証もなく「現状のまま」提供されます。本ソフトウェアの使用によって生じたいかなる損害・損失についても、作者は責任を負いません。ご自身の責任においてご使用ください。

操作（特に削除・再起動・アップグレード）を行う前に、次のことを強く推奨します:
- `--dry-run` モードで実行内容を事前に確認する
- 重要な設定をバックアップする
- まず本番以外の環境で試す

## ライセンス

[GNU Affero General Public License v3.0](LICENSE) のもとで提供されています。

## 作者

Jason Cheng (Jason Tools)
