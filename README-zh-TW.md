# jt-wazuh-mgr v1.78.0

[English](README.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md)

強大的 Wazuh Agent 網頁管理工具，專為叢集環境設計。

> **定位**：本工具用來「補強」Wazuh Dashboard，提供其缺少或操作不便的管理功能，**並非**取代 Wazuh Dashboard，而是與其互補。

> **建議**：以 Web UI 作為主要操作介面，這是本工具功能最完整的核心。

[![贊助](https://img.shields.io/badge/%E8%B4%8A%E5%8A%A9-Sponsor-e57000)](https://p.ecpay.com.tw/4CADF26)
![Version](https://img.shields.io/badge/version-1.78.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-AGPL--3.0-orange)
![Languages](https://img.shields.io/badge/UI-English%20%7C%20%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%20%7C%20%E6%97%A5%E6%9C%AC%E8%AA%9E-blueviolet)

🌐 **專案網站：** https://jasoncheng7115.github.io/jt-wazuh-mgr/

---

## ⚡ 一行安裝 / 升級 / 移除

請以 **root** 在 Wazuh Manager（叢集模式為 Master 節點）執行：

```bash
# 安裝
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# 升級（重新執行安裝腳本，會保留你的 config.yaml）
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# 移除
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/uninstall.sh | sudo bash
```

安裝腳本會把程式安裝到 `/opt/jt-wazuh-mgr`、安裝 Python 相依套件，並註冊與啟動 `systemd` 服務（`jt-wazuh-mgr`）。安裝完成後，開啟 **https://你的WazuhManager_IP:5000**，使用 Wazuh API 帳號登入即可。

> 已安裝過？也可以在本機直接升級／移除：
> ```bash
> curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash   # 升級
> sudo bash /opt/jt-wazuh-mgr/uninstall.sh                                                                # 移除
> ```

### 📦 離線安裝 / 升級（manager 沒有對外網路）

在一台**有網路**的機器上，下載程式與符合 **manager** Python 版本的 wheel（在 manager 上執行 `/usr/bin/python3 -V`；下例為 `3.9`）：

```bash
VER=X.Y.Z    # https://github.com/jasoncheng7115/jt-wazuh-mgr/releases 上的版本，不含開頭的 "v"
curl -fsSLO https://github.com/jasoncheng7115/jt-wazuh-mgr/archive/refs/tags/v$VER.tar.gz
tar xzf v$VER.tar.gz
docker run --rm -v "$PWD":/w -w /w python:3.9-slim \
    pip download --only-binary=:all: -r jt-wazuh-mgr-$VER/requirements.txt -d jt-wazuh-mgr-$VER/wheels
tar czf jt-wazuh-mgr-$VER-offline.tar.gz jt-wazuh-mgr-$VER
```

把壓縮檔複製到 manager，再以 root 執行（安裝與升級都是這兩行，`config.yaml` 會保留）：

```bash
tar xzf /root/jt-wazuh-mgr-X.Y.Z-offline.tar.gz -C /root
bash /root/jt-wazuh-mgr-X.Y.Z/install.sh --offline
grep __version__ /opt/jt-wazuh-mgr/lib/__init__.py && systemctl is-active jt-wazuh-mgr
```

`--offline` 完全不連網路，manager 上也不需要 pip。完整流程（沒有 Docker 時的做法、備份與退回、v1.19.0 以前版本的手動步驟、wheel 版本不符時）：**[離線安裝與升級](https://jasoncheng7115.github.io/jt-wazuh-mgr/offline-install-zh-TW.html)**。

---

## 功能特色

### 語言
- **英文 / 繁體中文 / 日本語**，從標題列的語言選單選擇，每種語言都以它自己的文字列出；偏好設定依瀏覽器記住。

### Agent 管理
- 即時檢視所有 Agent 狀態
- 進階篩選（狀態、群組、節點、作業系統、版本、IP、名稱、同步狀態）
- **便利的多選**批次操作
- **分布圖**：以視覺化長條呈現 Agent 依狀態／作業系統／版本／群組／節點／同步狀態的分布
  - 點選區段即可篩選 Agent
  - 切換檢視時有動畫過場
- **統計自動重新整理**：上方統計每 10 秒自動更新並帶滑入動畫
- **群組操作**：加入／移出群組、合併到其他群組、僅保留於特定群組、重新命名群組、**從 CSV 匯入**（含預覽）、**匯出為 CSV**
- 批次操作：重新啟動、重新連線、刪除、升級
- **移動到節點**（規劃中）：透過 HAProxy 整合將 Agent 遷移到指定節點（開發中）
- 健康檢查與重複 Agent 偵測（命令列：`agent health`、`agent duplicate --by=ip|name`）
- **Queue DB 容量檢查**：監控 Agent queue 資料庫使用量，支援批次清除
- Agent 升級並即時追蹤進度，並列出每次從這裡啟動的升級後來的結果：已升級、仍是舊版本，或沒有回來（5.x 也可以使用）

### 叢集支援
- 完整的 Master/Worker 叢集支援
- 節點服務狀態監控
- **編輯 ossec.conf**：編輯 Master 與 Worker 節點的設定檔
- **重新啟動服務**：在任一節點重新啟動 Wazuh 服務
- **下載 cluster.key**：從 Master 節點下載叢集金鑰
- **WPK 檔案管理**：上傳與刪除 WPK 升級檔
- **同步狀態檢查**：監控 Master 與 Worker 間的檔案同步（Rules、Decoders、Groups、Keys、Lists、SCA），並可檢視節點間差異的檔案
- Worker 節點 SSH 遠端管理
- **透過 HAProxy 分流 agent**：指定每個群組或單台 agent 要連線的節點，以及該節點故障時要改連其他節點或等待。頁面會產生 HAProxy 主機的安裝腳本，變更不必重新啟動，並顯示每台 agent 目前在哪個節點（4.x）
- **電子郵件警示管理**：以表單方式管理 `ossec.conf` 中的 `<email_alerts>` 規則 — 免手動編輯 XML 即可新增／編輯／刪除，一鍵同步到所有 Worker 節點，每次變更前自動備份

### 統計與報表
- 依狀態、群組、節點、作業系統、版本、網段統計
- 所有統計表格欄位可排序
- 匯出為 JSON/CSV

### 規則檢視器
- **瀏覽所有規則**：可排序、可搜尋、分頁的規則表格；可依等級範圍、檔案、類型（自訂／內建）篩選
- **規則階層視覺化**：以可收合的樹狀圖呈現父子關係（`if_sid`、`if_matched_sid`）
- 點選任一規則 ID 跳至其階層檢視；展開可檢視完整規則 XML 並語法上色
- **解碼器階層**在同一個檢視中：根解碼器與其下的解碼器，可用解碼器名稱或檔名搜尋
- **任何大小的 CDB 清單**：分頁顯示，可搜尋鍵與值，並可逐筆新增、修改、刪除

### 風險、監控盲點與案件
- **每台主機與帳號都有風險分數（0 到 100）**，一眼看出該先處理哪一個。分數由程式依固定規則從最近幾天的告警算出，不是語言模型：等級、多久以前、該規則在那台主機是否常見、先前的分析、是否對外開放、CISA KEV 弱點，以及你設定的重要性。每個分數都列出來自哪些規則與變化
- **監控盲點**：與前幾天同一時段相比中斷或大減的記錄、因佇列已滿而遺失的事件、仍有收集卻不再告警的記錄、離線的代理程式、停止寫入的 Manager 節點、過期的威脅清單、沒有送達的告警郵件。每小時檢查一次
- **案件處理**：負責人、優先度、階段、接手與結案期限、待辦（可設為結案前必須完成）、筆記、結案時的結果，以及各花了多少時間。案件由程式歸納，也可以手動開立
- **應變計畫**：設定某一類案件成立時固定要做的事：待辦、筆記、負責人、優先度、通知、AI 調查，或提出封鎖外部位址的建議。計畫本身不會變更任何主機；每個封鎖都要由人核准（Wazuh 4.x）
- **影響範圍**：任選一台主機，列出 30 天內哪些帳號登入過、從它連到哪些主機，以及這些帳號還用在哪裡。連接 jt-ipam 後（選用），還會列出名稱、從外部開放的連接埠與虛擬機
- **客戶**：為每個客戶、部門或據點指定 agent 群組，上面各個畫面都可以只看其中一個，也能產生資安報告。這只是分類顯示，不是權限控管
- **模型評估**：用 12 個已知答案的虛構事件，先了解語言模型判斷得準不準，再決定要不要依賴它
- 已用 3,000 台 agent 測試，涵蓋 Wazuh 4.x 與 5.x（beta）的記錄格式

### 異常行為、攻擊過程、威脅狩獵與規則調校
- **異常行為**：每個帳號與內部位址都和之前 14 天比較：新的國家、網段、位址或主機、不尋常的時段、登入多台主機、大量失敗、第一次以 sudo 執行的程式、分批慢慢複製機密檔案。每一項都顯示這次看到什麼、平常是什麼，以及背後的告警
- **攻擊者**：把行為相似的外部位址歸成一群，列出嘗試了什麼、被拒絕後有沒有改變做法。地端模型說明對方的目的，並可提議封鎖，由人逐一核准；也可以開啟自動封鎖，模型有把握的攻擊會自動暫時封鎖（Wazuh 4.x）
- **攻擊過程**：多台主機上的異常告警，由登入或相同來源連起來時，依時間排成一條過程並標出 ATT&CK 階段。也可以自行追查某個位址、帳號或主機
- **威脅狩獵**：17 項狩獵每天執行一次，也可隨時執行（憑證遭竊、資安工具被關閉、記錄被清除等）。可以請模型提出狩獵想法，或依您的想法查證；模型只能讀取
- **在過去的記錄中搜尋指標**：貼上資安通報，程式會取出位址、網域、檔案雜湊與電子郵件地址，在保留的記錄中搜尋一次，或之後每天搜尋。不需要模型，也不會送到外部
- **規則調校**：哪些規則占用最多注意力卻沒有提供新資訊、這些告警有什麼共同點，並寫好一條例外供您審閱與複製。它不會自行更改規則；不適合設例外時會說明原因
- **ATT&CK 涵蓋**：依 agent 使用的作業系統，列出已載入的規則會注意到哪些攻擊手法、哪些規則因為沒看到對應的記錄而可能無效、哪些手法沒有規則，並指出哪個規則套件可以補強

### AI 問答
- **AI 問答**：用一般的話詢問告警、弱點、資產與 Wazuh 本身的狀態；工具全部唯讀，每次查詢都會列出。回答可以做成看板、告警監控、與先前時段的比較、封鎖清單、案件、適合列印的報告或定期問答。可用相容 OpenAI API 的伺服器，也支援 Claude API（尚未以真正的服務驗證）

### 規則套件
- Jason Tools 維護的**偵測規則系列目錄**，可直接從介面安裝
- 每個套件以 manifest 打包規則、解碼器與 CDB 清單；點入可看到會安裝哪些檔案、裝到哪裡、佔用哪些規則 ID
- 安裝有保護：**規則 ID 衝突偵測**、覆蓋前先備份、`wazuh-analysisd -t` 驗證，**任一步失敗整包回滾**
- 清單同時列出**這台 Wazuh manager 已安裝的版本**與**這份 jt-wazuh-mgr 提供的版本**，標出可更新的套件並統計數量；manager 上的版本若比較新，不會被當成「更新」而降版
- 新版發布後可直接**更新**已安裝的套件：先顯示計畫，列出每個檔案會新增、更新、移除，或因為你改過而保留，再以同樣的備份、驗證與回滾執行。站台維護的清單（核准清單、內部網段、由更新程式填入的清單）永遠不會被取代；新增的檔案會送進已存在的 agent 群組；也會列出從你的版本以來新增的 agent 端步驟
- 移除會還原被覆蓋的原檔，**拒絕刪除你修改過的規則檔**，並保留站台維護的清單
- 需要管理端以外設定（Sysmon 過濾條件、auditd、agent 群組、syslog 轉送）的套件附**部署說明**：逐步編號、可複製的指令、每一步的確認方式，以及可檢視或下載的 agent 端檔案
- 檔案是手動複製進去的套件會顯示為**已安裝（未登記）**，不再被判成和自己衝突
- **「主動回應」分頁：** 一頁看到防護了哪些項目（每項一張卡片，白話寫出什麼情況會觸發、會做什麼、持續多久、在哪台主機執行、觸發了幾次）、目前封鎖中的位址與剩餘時間、每天的封鎖與隔離檔案數，以及最近的動作。jt-waf-mgr 的封鎖與 YARA 隔離也包含在內；設定 AI 唯讀 indexer 連線時，紀錄涵蓋叢集所有節點。「永不封鎖（例外）」在同一處管理例外（弱點掃描器、監控主機）：寫進每個節點的 `white_list` 與 AI 的永不封鎖清單，並可加備註
- **「syslog 中繼」分頁，給不能安裝 agent 的設備用**（防火牆、交換器、NAS）：由一台已安裝 Wazuh agent 的 Linux 主機接收 syslog，每台設備寫成一個檔案，再由 agent 送到 manager。本頁管理設備清單（位址、名稱、記錄格式），產生設定 rsyslog、檔案輪替與每五分鐘檢查一次的腳本，並顯示每台設備的記錄是否送達。可以替每台設備送出測試記錄再用代碼查詢；也可以在設定之前先貼上設備的記錄行，看中繼主機會寫成什麼、Wazuh 能否辨識。設備停止送出、出現不在清單的來源、磁碟快滿都會告警。Wazuh 5.x 本身不再接收 syslog，要透過中繼主機收集；本頁也能啟用設備需要的 Wazuh 5.x 內建整合（預設都是停用）
- **主動回應（選用）：** 套件可以提供回應（例如封鎖暴力破解的來源）。安裝時一項都不啟用；每一項都寫明封鎖什麼、在哪裡封鎖與風險。啟用會把加了標記的區塊寫進叢集每個節點的 `ossec.conf`、逐一驗證，任一節點不接受就全部還原；停用會把檔案完整還原。頁面也會顯示各節點的 `white_list`，以及哪些 manager 還需要重新啟動
- **裝上去就安靜：** 沒有任何套件需要先填站台清單才不洗版。登入成功只在有意義時告警（內建管理帳號、公開位址、多次失敗後的成功、帳號第一次從某位址出現）；允許清單只是選用的微調
- **跨服務的帳號安全：** 各套件以同一種方式標記每一次登入嘗試，所以同一個位址同時對 SSO、郵件伺服器與 Nextcloud 噴灑密碼、或緊接著登入成功，會是一則告警而不是三則互不相干的告警；郵件帳號另有接管鏈（新位址登入後設定轉寄、改密碼或關閉兩步驟驗證）、SMTP／ActiveSync 密碼噴灑與信箱被大量拉取的偵測
- **每個套件都附 Wazuh 看板**（Explore → Dashboards）：告警數、各等級趨勢、最常觸發的規則、代理程式、來源位址與帳號、最新告警，只看該套件自己的規則編號。可在套件視窗以 dashboard 使用者匯入，或下載檔案到 Saved objects 匯入（離線可用）
- 內建 46 個套件：Wazuh 評得太低或根本不告警的弱點（CISA KEV 弱點升為 level 12、未評分的弱點不再沉默）以及 Node.js／Python 版本與 nodejs.org、python.org 比對、跨服務帳號安全、網頁探測與外洩（敏感檔案與漏洞端點，以及是否真的被取走；Apache、nginx 與 IIS，含 IIS／ASP.NET 的攻擊手法）、PHP（不必等 CVE 資料，直接找出少了 php.net 安全性版本或分支已停止支援的主機；工作程序當掉、設定後門、上傳目錄的 web shell、由 PHP 啟動的指令）、Linux 主機完整性（帳號檔、sudo、所有排程位置、systemd、PAM、preload、SSH 金鑰）、執行中 Docker 容器映像的弱點（Trivy，每日掃描，含 CISA KEV）、可攜式程式偵測（Windows/Linux/macOS）、IP 威脅情資、惡意程式雜湊比對、可讀的告警摘要信、Zimbra、Z-Push、Proxmox VE 與 Ceph、Proxmox Backup Server、Proxmox Mail Gateway、OPNsense、ShareTech（眾至）防火牆、ModSecurity WAF 稽核記錄、OpenVPN、執行語言模型的伺服器（Ollama、vLLM、LiteLLM、Strata）、jt-doc-tools、jt-glogarch、jt-live-whisper、jt-waf-mgr、Zenarmor、AdGuard Home、fail2ban、Keycloak、Univention Corporate Server／Samba AD、Nextcloud、LibreNMS、Oxidized、Synology DSM、Odoo、Jitsi Meet、Zulip（寄不出去的信）、Docker、RustDesk 伺服器、jt-ipam 與 jt-vc-portal、以 YARA-X 掃描 FIM 在網站與暫存路徑回報的檔案（含隔離，以及每台主機每日的健康回報）、機密資料夾的存取軌跡（誰用什麼程式讀取、修改或刪除了哪個檔案；Linux auditd 與 Windows 物件存取稽核）、Sysmon 與 Defender 看得到但 Wazuh 內建規則不告警的 Windows 攻擊手法（刪除陰影複本、清除事件記錄、傾印 LSASS、停用安全工具、新增 Defender 排除項、LOLBin 代理執行、Office 開出 shell、C2 預設具名管道、未簽章驅動程式、偵察指令爆量）、Wazuh 自身的健康（重要代理程式離線、代理程式一天沒有回報、事件佇列溢出），以及 AI 程式代理（Claude Code、Codex、opencode、Gemini CLI、Cursor、GitHub Copilot）在主機上動作的稽核記錄，以及上述 syslog 中繼主機。每個套件都依廠商文件、產品原始碼中的實際記錄格式、資安公告（含 CISA KEV）與 MITRE ATT&CK 檢查過，並在拋棄式 Wazuh manager 容器裡逐案測試

### 安全性
- 所有參數皆做輸入驗證；防範指令注入與路徑穿越
- 安全的檔案上傳處理
- 完整的操作**記錄與稽核**
- **API 使用者管理**：建立、修改與管理 Wazuh API 使用者與角色
- 暴力破解防護（IP 鎖定：登入失敗 3 次 = 鎖定 30 分鐘）
- 安全政策與強化說明請見 [SECURITY.md](SECURITY.md)
- 發版前驗證什麼、沒驗證什麼，請見 [TEST-PLAN-zh-TW.md](TEST-PLAN-zh-TW.md)

## 螢幕截圖

| | |
|---|---|
| 登入頁面 | ![Login](screenshots/1_login.png) |
| Agent 列表 | ![Agents](screenshots/2_agents.png) |
| Agent 操作與 Queue DB | ![Agent Actions](screenshots/3_selected_action_queuedb.png) |
| 群組管理 | ![Groups](screenshots/4_groups.png) |
| 節點管理 | ![Nodes](screenshots/5_nodes.png) |
| agent 分流（HAProxy） | ![agent 分流（HAProxy）](screenshots/32_agent_routing.png) |
| WPK 檔案管理 | ![WPK Files](screenshots/6_nodes_wpkfiles.png) |
| 規則檢視器 | ![Rules](screenshots/7_rule.png) |
| API 使用者 | ![API Users](screenshots/8_apiusers.png) |
| 記錄檢視器 | ![Logs](screenshots/9_logs.png) |
| 編輯 ossec.conf | ![Edit Config](screenshots/10_node_editconfig.png) |
| Agent 升級 | ![Upgrade 1](screenshots/11_upgrade_agent_1.png) ![Upgrade 2](screenshots/11.5_upgrade_agent_2.png) ![Upgrade 3](screenshots/12_upgrade_agent_3.png) |
| Agent 詳細資訊 | ![Agent Detail](screenshots/13_agent_detail.png) |
| 資產清單（跨所有 agent 搜尋） | ![Inventory](screenshots/14_inventory.png) |
| syslog 中繼（不能安裝 agent 的設備） | ![Syslog relay](screenshots/22_syslog_relay.png) |
| 主機與帳號的風險 | ![風險](screenshots/23_risk.png) |
| 監控盲點 | ![監控盲點](screenshots/24_monitoring_gaps.png) |
| 異常行為 | ![異常行為](screenshots/26_unusual_behaviour.png) |
| 攻擊者 | ![攻擊者](screenshots/36_attackers.png) |
| 攻擊過程 | ![攻擊過程](screenshots/27_attack_paths.png) |
| 威脅狩獵 | ![威脅狩獵](screenshots/28_threat_hunting.png) |
| 規則調校 | ![規則調校](screenshots/29_rule_tuning.png) |
| ATT&CK 涵蓋 | ![ATT&CK 涵蓋](screenshots/31_attack_coverage.png) |
| 在過去的記錄中搜尋指標 | ![在過去的記錄中搜尋指標](screenshots/30_indicators.png) |
| 處理案件 | ![案件](screenshots/25_case.png) |
| 客戶 | ![客戶](screenshots/33_customers.png) |
| 影響範圍 | ![影響範圍](screenshots/34_blast_radius.png) |
| 應變計畫 | ![應變計畫](screenshots/35_response_plan.png) |
| 規則套件 | ![Rule Packs](screenshots/15_rule_packs.png) |
| 規則套件詳細 | ![Rule Pack Detail](screenshots/16_rule_pack_detail.png) |
| 依檔名檢視規則 | ![Rules by file](screenshots/17_rules_by_file.png) |
| 統計 | ![Statistics](screenshots/18_statistics.png) |

## 快速開始

### 系統需求
- Python 3.8+
- Wazuh Manager 4.x（已測試 4.14.7 至 4.14.10），或 **Wazuh 5.0（beta）**：見下方說明
- 安裝程式把 Python 相依套件裝在 `/opt/jt-wazuh-mgr/vendor`，不裝進系統 Python。因此在禁止 pip 寫入系統的發行版（Ubuntu 24.04、Debian 12）也能安裝，作業系統升級改變 Python 版本後也不會失效
- **必須安裝在 Wazuh Manager 上**（叢集模式安裝在 Master 節點）

### Wazuh 5.0（beta）
可以連線 Wazuh 5.0 的 Manager，在 5.0 使用一段時間之前標示為 **beta**。登入時讀取伺服器版本，介面依版本調整：
- **5.0 可用：** 代理程式、群組、節點（服務狀態、記錄、`/etc/wazuh-manager/wazuh-manager.conf` 設定）、API 使用者、統計；5.0 新增：**註冊權杖**（建立、列出、撤銷）、**重新載入**代理程式或 Manager、**立即弱點掃描**。
- **資產清單：** 5.0 只存在 Wazuh indexer；資產清單分頁透過唯讀的 indexer 連線（`/etc/jt-wazuh-mgr/indexer-ai.json`）讀 `wazuh-states-inventory-*`。4.x 照舊使用 API。
- **5.0 的規則在 indexer 裡：** 規則分頁列出那裡的 Sigma 規則與解碼器，記錄測試可以選擇要測哪個空間。全部規則套件都有 5.x 內容（beta），在規則套件分頁安裝、更新與移除；每次都要輸入 indexer 管理者帳密，只用這一次、不會儲存。少數沒有移植的規則列在各套件的 `v5/PORTING.md`。Wazuh 5.0 無法判斷某件事是否第一次出現，需要的套件由 master 節點上的小程式補上。
- **AI 應變與 AI 問答**可以在 5.0 使用：讀取 findings（`wazuh-findings-v5-*`）與事件（`wazuh-events-v5-*`）。
- **5.0 不可用：** CDB 清單、電子郵件告警、代理程式重新連線（Wazuh 5.0 已移除），以及由本工具封鎖位址。5.0 的主動回應要在 Wazuh Dashboard 設定，這裡只能檢視。
- 以 5.0.0 的 API 規格與一台以權杖註冊代理程式的 5.0.0 單機 Manager 驗證。

### 安裝

使用上方的[一行安裝指令](#-一行安裝--升級--移除)，或手動執行：

```bash
python3 -m pip install --target vendor -r requirements.txt
./wazuh_agent_mgr.py --web --ssl-auto
```

開啟 **https://你的WazuhManager_IP:5000**，使用 Wazuh API 帳號登入。

> **提示**：建議使用本工具專屬的 API 帳號（先以 `wazuh` 登入，在「API 使用者」分頁建立；或用 `create_api_user.py`），也可以直接用 `wazuh`。請避免 `wazuh-wui`：那是 Dashboard 自己的帳號，Dashboard 那邊撤銷它的 token 時，本工具也會一起被登出。預設帳號的密碼可於 `wazuh-install-files.tar`（安裝時產生）或你的安裝記錄中找到。
>
> `--ssl-auto` 在 Wazuh Dashboard 位於同一台主機時會直接使用 Dashboard 的憑證，否則產生自簽憑證。

### 其他選項

```bash
# 自訂連接埠
./wazuh_agent_mgr.py --web --port 8443 --ssl-auto

# 自訂 SSL 憑證
./wazuh_agent_mgr.py --web --ssl-cert /path/to/cert.pem --ssl-key /path/to/key.pem
```

### systemd 服務

安裝腳本會自動註冊並啟動 systemd 服務，管理指令：

```bash
systemctl status jt-wazuh-mgr       # 檢視狀態
systemctl restart jt-wazuh-mgr      # 重新啟動服務
journalctl -u jt-wazuh-mgr -f       # 檢視記錄
```

## CLI 使用方式

```bash
# 列出所有 Agent
./wazuh_agent_mgr.py agent list

# 篩選 Agent
./wazuh_agent_mgr.py agent list --status=Active --group=production

# 快速狀態查詢
./wazuh_agent_mgr.py agent disconnected
./wazuh_agent_mgr.py agent pending

# 群組管理
./wazuh_agent_mgr.py group list
./wazuh_agent_mgr.py group add-agent webservers 001 002 003

# 節點管理
./wazuh_agent_mgr.py node list
./wazuh_agent_mgr.py node reconnect 001 002

# 統計
./wazuh_agent_mgr.py stats report
```

### 輸出格式

支援三種輸出格式：`table`（預設）、`json`、`csv`。

```bash
./wazuh_agent_mgr.py agent list --format=json
./wazuh_agent_mgr.py agent list --format=csv > agents.csv
./wazuh_agent_mgr.py stats report --format=json > report.json
```

### 模擬執行（Dry-Run）

所有寫入操作皆支援 `--dry-run`，可預覽動作而不實際執行：

```bash
./wazuh_agent_mgr.py agent delete 001 --dry-run
# 輸出：[DRY-RUN] Would execute: /var/ossec/bin/manage_agents -r 001
```

## 設定

`config.yaml`（已附範本，**Web UI 模式不需設定帳密**）：

```yaml
wazuh_path: /var/ossec

# API 設定
# Web UI 模式：不需要設定 username/password（使用者透過瀏覽器登入）
# CLI 模式：需要設定 username/password（執行 ./wazuh_agent_mgr.py agent list 等指令）
api:
  enabled: false           # CLI 模式請設為 true
  host: localhost
  port: 55000
  username: wazuh          # 僅 CLI 模式需要
  password: ""             # 僅 CLI 模式需要，密碼請查看 wazuh-install-files.tar
  verify_ssl: false

# Web UI 設定
web:
  session_timeout: 120     # 分鐘
  trusted_proxies: []    # 其他主機上可信任的反向代理（採信它的 X-Forwarded-For）

# 選用：Worker 節點 SSH 遠端管理
# ssh:
#   enabled: true
#   key_file: /root/.ssh/wazuh_cluster_key
#   nodes:
#     worker01:
#       host: 192.168.1.100
#       port: 22
#       user: root
```

### Web UI 與 CLI 設定差異

| 設定 | Web UI | CLI |
|------|--------|-----|
| `api.enabled` | 不需要 | `true` |
| `api.username` | 不需要（瀏覽器登入） | 需要 |
| `api.password` | 不需要（瀏覽器登入） | 需要 |
| `ssh.*` | 選用（遠端節點管理） | 選用 |

## 多語系（i18n）

介面以英文撰寫，並在前端完整翻譯為繁體中文與日本語。UI 字串集中於
`lib/i18n_engine.js`，再由 `tools/build_i18n.py` 內嵌進 `lib/web_ui.py`。
要擴充或修改翻譯：

```bash
# 編輯 lib/i18n_engine.js 後，重新內嵌進 web_ui.py
python3 tools/build_i18n.py
```

要新增語言，只需在 `I18N` 與 `I18N_PATTERNS` 加上該語言的鍵，
並把語言代碼加進 `SUPPORTED`；引擎其餘部分不含任何語言專屬邏輯。

## 技術架構

- **後端**：Python、Flask
- **前端**：原生 JavaScript、CSS（無框架）
- **Wazuh 整合**：CLI 指令 + REST API

## 免責聲明

本軟體以「現狀」提供，不附帶任何明示或暗示的擔保。作者對使用本軟體所造成的任何損害或損失概不負責，請自行承擔使用風險。

在進行任何操作（尤其是刪除、重新啟動或升級）前，強烈建議：
- 先以 `--dry-run` 模式預覽動作
- 備份重要設定
- 先在非正式環境測試

## 贊助

這個專案由 Jason Cheng 開發與維護。如果對你有幫助，歡迎贊助，讓專案能持續更新與修補安全問題。

[![贊助](https://img.shields.io/badge/Sponsor-%E8%B4%8A%E5%8A%A9-e57000?style=for-the-badge)](https://p.ecpay.com.tw/4CADF26)

- 支援信用卡、Apple Pay、ATM 虛擬帳號（新台幣）
- 贊助是自願支持，不包含技術支援或其他服務

## 授權

採用 [GNU Affero 通用公共授權第三版](LICENSE) 授權。

## 作者

Jason Cheng (Jason Tools)
