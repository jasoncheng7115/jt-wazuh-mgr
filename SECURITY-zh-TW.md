# 安全政策

[English](SECURITY.md) | [繁體中文](SECURITY-zh-TW.md) | [日本語](SECURITY-ja.md)

## 支援的版本

只有 **jt-wazuh-mgr** 的最新發行版本會收到安全性更新。
回報問題之前，請先確認你執行的是最新版。

| 版本 | 支援狀態 |
|---------|--------------------|
| 1.8.x   | :white_check_mark: |
| < 1.8   | :x:                |

## 回報弱點

若你發現安全性弱點，**請不要開公開的 GitHub issue**。
請改用 GitHub 的[私密弱點回報](https://github.com/jasoncheng7115/jt-wazuh-mgr/security/advisories/new)
（Security → Report a vulnerability），或直接聯繫維護者
[@jasoncheng7115](https://github.com/jasoncheng7115)。

請一併提供：
- 弱點的描述與其影響
- 重現步驟（若可行，附上概念驗證）
- 受影響的版本
- 若有建議的修補方式

我們會在數個工作天內給予初步回覆。問題確認後會準備修補並發行，
除非你希望匿名，否則會在發行說明中具名致謝。

## 適用範圍與部署注意事項

本工具是 **Wazuh Manager 的管理介面**，設計上要安裝在
**Wazuh Manager 本機**（叢集模式則是 Master 節點）。
由於它可以重新啟動、刪除、升級代理程式並編輯節點設定，
請把它視為具有特權的管理應用程式：

- **只在受信任的管理網段上運作。** 不要把連接埠 `5000` 直接暴露到網際網路。
  請將它放在 VPN、防火牆，或具備存取控制的反向代理之後。
- **一律使用 HTTPS。** 內建的 `--ssl-auto` 在 Wazuh Dashboard 位於同一台主機時使用
  Dashboard 的憑證，否則產生自簽憑證；正式環境請改用瀏覽器信任的憑證。
- **認證委派給 Wazuh API** —— 使用者以 Wazuh API 的帳號登入，
  取得的 JWT 放在 session cookie 裡；該 cookie 有簽章但未加密，因此設為 HttpOnly、
  SameSite=Lax，並在 HTTPS 下加上 Secure 與 `__Host-` 前置字串：瀏覽器會把 cookie
  送往同一主機的每個 port，而 Dashboard 通常就在同一台主機。Web UI 模式下，
  Wazuh 的密碼不會被寫進 `config.yaml`。
- **暴力破解防護：** 同一 IP 連續登入失敗會觸發暫時鎖定
  （預設：3 次失敗鎖 30 分鐘）。
- **最小權限：** 請建立專用的 Wazuh API 使用者與角色，
  只給維運人員真正需要的權限（見 `create_api_user.py`）。

## 內建的強化措施

本應用程式內建輸入驗證與注入防護，包括：

- 針對代理程式 ID、群組名稱、節點名稱、使用者名稱的嚴格驗證器
- 防止路徑穿越的路徑白名單驗證
- 所有 CLI 呼叫的 shell 參數轉義（`shlex.quote`）
- WPK 上傳的安全檔案處理（`werkzeug.utils.secure_filename`）
- 防止記錄注入的記錄消毒
- 管理操作的操作記錄與稽核軌跡

## 軟體物料清單（SBOM）

每個版本的最上層都附 `sbom.cdx.json`（CycloneDX 1.5）：jt-wazuh-mgr 建置與測試時用的 Python 套件版本（離線安裝的 wheel，附
SHA-256）、介面從 cdnjs 載入的瀏覽器函式庫與其 SRI 雜湊，以及 jt-container-vuln 套件執行的 Trivy 映像（以摘要值鎖定）。線上安裝會在
安裝當下依 `requirements.txt` 解析版本，可能裝到較新的版本。`tools/make_sbom.py` 會重新產生這個檔案，檔案過期時測試會失敗。

## 原碼掃描範圍

請第三方做原碼檢測（SAST）時，**要掃這些**：

- `lib/`：服務本體與網頁介面（`lib/web_ui.py`、`lib/static/`、`lib/ai_assets/mermaid_run.js`）
- `wazuh_agent_mgr.py`、`create_api_user.py`
- `packs/`、`packs5-base/`：規則套件，包含套件安裝到 manager 與 agent 上的腳本
- 安裝與服務檔：`install.sh`、`uninstall.sh`、`jt-wazuh-mgr.service`

**排除這些**：

| 路徑 | 內容 | 排除原因 |
|---|---|---|
| `tests/` | 單元測試、端對端測試與套件測試案例 | 不出貨；刻意放了假帳密、假權杖、攻擊字串與像惡意程式的指令來驗證防護，會造成大量誤報 |
| `tools/` | 發版檢查、SBOM、翻譯與看板產生器、套件沙箱與發版關卡 | 只在開發機執行，服務不會載入 |
| `docs/` | 介紹網站（GitHub Pages） | 產生出來的靜態網站，不在產品內 |
| `lib/vendor/` | 原樣收錄的 mcp_wazuh | 作者另外發布的專案（MIT），在它自己的倉庫掃描；已列在 SBOM |
| `lib/ai_assets/mermaid.min.js`、`lib/ai_assets/chart.umd.min.js` | Mermaid、Chart.js（壓縮版） | 第三方函式庫，以 SBOM 依版本檢查 |
| `packs/*/dashboards/*.ndjson`、`packs/INDEX` | Wazuh 看板與套件檔案清單 | 由套件 manifest 產生 |
| `sbom.cdx.json`、`requirements.txt` | 相依清單 | 屬於元件弱點檢查（SCA），不是原碼掃描 |

各工具的設定檔已照這份清單放在倉庫最上層：`sonar-project.properties`（SonarQube／SonarCloud）、`.semgrepignore`（Semgrep）、
`.snyk`（Snyk Code）、`pyproject.toml` 的 `[tool.bandit]`（Bandit，執行時加 `-c pyproject.toml`）、`.gitattributes`（GitHub 語言統計）、
`.github/codeql/codeql-config.yml`（CodeQL，只排除產生的檔案與第三方程式）。Checkmarx、Fortify 等在掃描工具端設定，照上表即可。
有一項測試會確認這些設定檔列的是同一份清單。

## 免責聲明

本軟體以「現狀」提供，不附帶任何形式的保證。
進行破壞性操作（刪除、重新啟動、升級）之前，
請先備份重要設定，並在非正式環境中測試。使用風險由使用者自行承擔。
