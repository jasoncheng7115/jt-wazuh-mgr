# 測試計畫

[English](TEST-PLAN.md) | [繁體中文](TEST-PLAN-zh-TW.md) | [日本語](TEST-PLAN-ja.md)

發版前要驗證什麼、在哪一層驗證，以及——在能講清楚的範圍內誠實說明——
哪些至今仍然完全沒有驗證。

之所以分層，是因為各層擋的錯誤種類不同。自動化測試擋的是「原本會擋的防護
不再擋了」；機械檢查擋的是「沒人記得更新版本號」；資安掃描擋的是「某個標頭
不見了」；瀏覽器清單擋的是「必須有人看著螢幕才會發現」的問題。
任何一層都不能取代另一層。

---

## 執行方式

```bash
python3 -m unittest discover -s tests     # 455 項，完全離線
python3 tools/preflight.py                # 21 項發版前機械檢查

# 系統沒有 Flask 的主機
python3 -m pip install --no-index --find-links=offline_packages \
        --target=/tmp/vendor flask requests pyyaml
PYTHONPATH=/tmp/vendor python3 -m unittest discover -s tests
```

測試不需要真的 Wazuh Manager：API 層以 mock 取代，規則目錄是模擬的。

---

## 第一層——自動化測試

`tests/test_web_ui.py` 涵蓋讀取路徑與資安性質；
`tests/test_ui_operations.py` 涵蓋**會改動東西**的路由。
`tests/test_soc.py` 涵蓋風險分數、監控盲點與案件處理；查詢會在一個小型搜尋引擎上實際執行，4.x 告警與 5.x findings 各一次。

| 範圍 | 驗證內容 |
|---|---|
| 認證 | 對 app 自己的 `url_map` 中**每一條**路由測試未登入的呼叫。清單由 url_map 推導而非手寫，所以日後新增的路由會自動被涵蓋，不必靠人記得補。Session 過期會回傳 `session_expired`。 |
| 安全標頭 | CSP、`X-Content-Type-Options`、`X-Frame-Options`、referrer policy、`Server` 標頭不洩漏版本。 |
| 供應鏈 | 每個 CDN 的 `<script>` 與 `<link>` 都帶 SRI 雜湊。 |
| CSRF | 登入表單會發出並要求 token。 |
| 反射型 XSS | 回填進模板的值都經過轉義。 |
| 輸入驗證 | 代理程式 ID、群組名稱、節點名稱、檔名、主動回應指令與參數。含 `..` 當名稱、shell 特殊字元、超長值。 |
| 破壞性路由 | Queue DB 清除、群組成員異動、升級檔刪除，**只測試被拒絕的路徑**。當清單位置收到字串時，不可被逐字元迭代。 |
| 路徑封閉性 | 群組檔案讀取、節點檔案下載（以關鍵字指定，絕不用路徑）、WPK 刪除、套件 manifest 的目的地。 |
| 設定編輯 | 空的、過大的、格式錯誤的內容都會被拒絕；XML 外部實體不會被解析。 |
| 規則 | 階層、列表、內容搜尋、檔名搜尋，以及 ElementTree 無法解析的損壞規則檔。 |
| 解碼器、CDB 清單 | 列出、讀取，以及 CDB 的寫入路徑。 |
| 記錄測試 | 請求格式與回應解析。 |
| 資產清單 | 跨代理程式的套件查詢。 |
| 叢集 | 跨節點規則集重載；節點設定差異比對。CDB 清單宣告是否送達每個節點：宣告文字本身、peer 寫入路徑、「接受寫入卻沒生效」的節點、重複宣告不會再寫一次、連不到節點時中止並回滾，以及 `local_only` 覆寫。 |
| 規則套件 | Manifest 完整性、每個隨附檔案的 SHA-256、規則 ID 不重複、`dest` 路徑、`packs/INDEX` 一致性、指令碼／排程／代理程式群組的安裝，以及套件內不含任何內部主機或位址。 |
| 套件結構 | 套件不依賴其他套件定義的規則；內建 FIM 或 Sysmon 父規則底下沒有「只要求欄位存在」的 level 0／1 規則；agent 端 `<ignore type="sregex">` 只用 OS_Match 語法；每個部署步驟中英文齊全，引用的檔案確實隨套件附上；Windows 的 portable-detect 規則鏈以 analysisd 解碼後的實際格式評估，必須落在預期的規則上，且不得同時命中兩條同層規則。 |
| 套件部署 | 手動複製進去的套件顯示為「未登記」，而不是和自己衝突；其他檔案中的規則仍判為衝突；套件檔案檢視端點拒絕套件資料夾以外的任何路徑。 |
| Python 相容性 | 所有原始檔都能以「警告即錯誤」編譯（未知的跳脫在之後的 Python 版本會變成語法錯誤）；頁面不含退格字元；安裝程式不以 pip 寫入系統 Python，兩個入口程式都會載入 `vendor/`。 |
| 套件更新 | 臨時目錄放一個套件的兩個版本。計畫會列出每個檔案的處理方式（規則修改、新增、移除，清單新增、移除，腳本、agent 群組檔案），且完全不寫入；更新照計畫套用；站台清單永遠不被取代；在 manager 上修改過的規則或群組檔案，除非操作者要求，否則保持原狀，被取代時會保留備份；規則集驗證失敗時檔案、清單宣告與排程全部回滾；更新後再移除，會還原套件當初取代的站台原檔；沒有 keep 或群組雜湊的舊記錄以保守方式處理。 |
| 傳輸安全 | HTTPS 下 session cookie 一律是 `__Host-jtwm_session`、Secure、僅限本主機、Path=/，不論 HTTPS 是怎麼啟用的（憑證檔、`--ssl-auto`、Dashboard 的憑證）—— 以「把伺服器啟動到開始監聽之前」的方式檢查；HTTP 下是 `jtwm_session`，絕不用 Flask 共用的預設名稱。`--ssl-auto` 能從兩種 YAML 寫法讀到 Dashboard 的憑證，並拒絕會讓啟動失敗的設定（檔案不存在、相對路徑、金鑰不屬於該憑證）；產生的憑證在 subjectAltName 寫明主機，私鑰只有擁有者可讀。 |
| 前端 | 模板的 JavaScript 能通過 `node --check`。i18n 字典已嵌入且內部一致。 |
| 版本比較 | 代理程式版本比較器，含預先發行版本的情況。 |

**為什麼破壞性路由只測被拒絕的路徑。** 其中好幾條在驗證通過後會呼叫外部指令
或刪除檔案。若測試把它們推到成功路徑，就會真的動到執行測試的那台機器——
而在這個專案裡，那台機器通常是**正式運作中的 Wazuh Manager**。
值得斷言的是防護本身；防護之後的部分，刻意留到第五層由人工驗證。

---

## 第二層——機械式發版前檢查

`tools/preflight.py`，全部都必須通過：

1. 版本號與各處 badge 與 `lib/__init__.py` 一致
2. 各份 README 標題裡的版本號（那不是 badge）
3. 各份 CHANGELOG 都有本版本的條目
4. 發版說明只存在於 CHANGELOG，沒有被複製進 README
5. 授權條款在各處的寫法一致
6. 所有對外發佈的內容，專案名稱都是 `jt-wazuh-mgr`
7. 圖示資產存在且被引用
8. 介面有提供原始碼連結（AGPL 第 13 條的要求）
9. `github/` 與工作目錄一致——比對兩邊都有的每一個檔案，而不是一份清單
10. 對外發佈的內容不含任何內部主機名、位址或郵件帳號
11. 套件 manifest：雜湊、規則 ID、`dest` 路徑、英文描述，以及 `if_matched_sid` 未指向 level 0 的父規則
12. `packs/INDEX` 與實際檔案相符
13. `web_ui.py` 內嵌的 i18n 字典是最新的
14. 模板的 JavaScript 可正常解析
15. README 引用的每張截圖都存在
16. 沒有任何隨附的 CDB 清單仍是佔位符
17. 文件裡宣稱的數量與原始碼相符——測試數、檢查項數、旅程數
18. 每個已發佈的版本都有 tag；正在準備的那一版只會警告、不會失敗
19. 每份文件的各語言版本都互相連結
20. 發佈衛生——不含 `wazuh-rules/`、不含殘留封存檔、不含機密
21. 在兩個套件裡各有一份的樣式，兩邊完全一致

第 16 項之所以存在，是因為曾經發佈過一條 level 15 規則，
它指向的清單裡只有一筆捏造的雜湊。這條規則不可能觸發，而且沒有任何機制說出來。

第 17、18 項是在準備第三種語言時加上的——當時發現**這份檔案裡寫的數字本身**
已經落後三個版本。

---

## 第三層——資安掃描

```bash
PYTHONPATH=/tmp/vendor python3 wazuh_agent_mgr.py --web --host 127.0.0.1 --port 5099 &
/snap/bin/zaproxy -cmd -autorun /絕對路徑/plan.yaml
```

plan 走的是 ZAP 的 Automation Framework：spider、被動掃描，並輸出 HTML 與 JSON 報告。
**路徑一律用絕對路徑**——相對路徑會被解析到 snap 自己的目錄，
而 `Cannot access file` 只會出現在 log 裡，回傳碼仍然是 0。

在這個組態下量到的基準：**Medium 2 項、Informational 5 項，High 與 Low 皆為 0。**
兩項 Medium 都是 CSP 對 script 與 style 的 `unsafe-inline`。
要**逐 plugin 比對**，不能只看總數——同樣的數字可能藏著一進一出。
出現任何新的 plugin ID 都視為發版阻斷。

兩項看起來嚇人的 Informational 其實不是問題：「可疑註解」抓到的是 *user* 這個單字，
「可控的 HTML 屬性」則是登入表單自己的欄位。

先前的基準 **0 FAIL / 8 WARN / 59 PASS** 來自 docker 映像裡的 `zap-baseline.py`，
它的 PASS 計數在這裡沒有對應物。能沿用的是告警清單本身。

兩項 Medium 會存在，是因為整個前端都內嵌在 Python 字串裡。
要移除必須重構模板，那不是發版當下該做的變更。

---

## 第四層——瀏覽器旅程，自動化

```bash
tests/e2e/run.sh          # 31 條旅程、205 項檢查，需要 docker
```

`tests/e2e/mock_api.py` 讓**真正的應用程式**跑在 mock 過且**有狀態**的 Wazuh API 之上，
所以一條旅程可以先做一件事、再對自己造成的結果做斷言。
它以**與正式環境相同的方式啟動**——單獨呼叫 `app.run()` 會跳過標頭強化，
那樣測到的就是另一支程式。它也不會讀到真實規則集：
規則端點的路徑寫死在 `/var/ossec`，而跑測試的機器通常就是正式 Manager。

`tests/e2e/journeys.js` 驅動真實瀏覽器：登入與匿名呼叫被拒、每個分頁都能繪製、
用自訂多選元件篩選、選取代理程式、確認對話框、建立群組並看到它出現、
兩個叢集節點與其服務、以規則 ID 與檔名搜尋、套件詳細資訊有揭露排程工作、
記錄、統計、使用者頁面不顯示任何憑證、跨代理程式資產查詢、
切換 zh-TW 後名稱與位址不被翻譯、語言選單（必須是展開選單而非直接切換、每種語言以自己的文字列出、按 Esc 收起）、
套件部署說明及其 agent 端檔案可就地檢視、zh-TW 與 ja 下每個套件對話框都沒有未翻譯的介面句子（套件自己的資料除外）、真實回應上的安全標頭，
最後檢查「有沒有東西無聲失敗」——未捕捉的錯誤與失敗的請求都算，
但允許一個**已記載**的例外（讀取 worker 記錄需要選用的 SSH 設定），而且那個例外必須仍然存在。
模擬的 API 預設回報 Wazuh 4.14.8，可用 `E2E_SERVER_VERSION` 改變；J18 與 J19 分別對 5.x 與 4.x 伺服器執行。

有一件為了寫旅程而必須繞開的事值得寫下來：介面會定時自動更新，
若更新剛好落在「輸入完」與「按下按鈕」之間，就會重繪對話框——
前一刻檢查還正常的對話框，按下去時按鈕已經不在了。

### 控制項測試（v1.67.0 起）

```bash
PYTHONPATH=.vendor tests/e2e/controls.sh            # 所有範圍，Wazuh 4.x 與 5.x，最後產生涵蓋報告
PYTHONPATH=.vendor tests/e2e/controls.sh nodes      # 單一範圍
```

旅程測的是完整工作；控制項測試則走過每個分頁與對話框，以真實的滑鼠與鍵盤事件操作
每個按鈕、欄位、清單與連結：正確值、空值、錯誤值、被拒絕的要求、連線中斷、較晚回來的回應，
以及伺服器傳回的每個值都帶有標記語法。`tests/e2e/controls/coverage.py` 直接從原始碼找出
所有控制項，列出在某個版本會顯示、卻沒有測試操作過的項目。少數無法操作的項目連同理由
寫在 `exceptions.json`。這些測試對的是模擬的 API，不能代表實際的 manager。
細節見 `tests/e2e/controls/README.md`。

### 負載測試（v1.74.0 起）

```bash
python3 tests/load/ai_scale.py connection.json load --agents 3000 [--major 5]
python3 tests/load/ai_scale.py connection.json run  --agents 3000 [--major 5]
python3 tests/load/ai_scale.py connection.json clean
```

在測試用的 indexer 寫入 3,000 台 agent 的虛構記錄，量測 AI 應變中每個需要讀取整個站台的畫面，只要漏掉任何一台就算失敗。
絕對不要指向正式環境的 indexer。控制項測試的 `scale` 範圍以同樣方式檢查代理程式、群組與統計分頁。
兩者都使用虛構記錄；尚未在真的有數千台 agent 的站台測試過。

## 第四層之二——瀏覽器人工清單

自動化測試操作的是 Flask 路由，不是 DOM。以下每一項都需要人與瀏覽器。
請在至少有一個代理程式的 Manager 上、**用兩種語言各跑一次**，
因為翻譯層是在畫面繪製後才改寫文字節點的。

**登入**——顯示 token 過期時間提示；Session 倒數計時器出現並遞減；
過期後回到登入頁而不是丟出堆疊追蹤；帳密錯誤時乾淨地失敗。

**代理程式**——列表載入；依狀態、作業系統、群組篩選；搜尋；
選取單一／多個／全部；重新啟動；刪除（兩道確認都要）；
升級到最新版、升級到指定版本、以上傳的 WPK 升級；升級結果回報；
代理程式詳細資訊；代理程式金鑰；執行期設定；Queue DB 大小與清除；主動回應指令。

**群組**——建立；刪除；加入與移除代理程式；全部移除；跨群組搬移；
獨占指派；設定的檢視、編輯、下載與匯入；檔案列表。

**節點**——列表與狀態；Daemon 統計；重新啟動服務；重新連線；
重新載入規則集；設定的檢視、編輯、驗證與下載；郵件告警設定；
升級檔案的列出、上傳與刪除；同步狀態與明細；記錄。

**規則**——五種模式全部：階層、所有規則、解碼器、CDB 清單、記錄測試。
以內容搜尋、以檔名搜尋（含只給一部份名稱、以及檔名加副檔名）。
檢視檔案；刪除規則；建立、編輯與刪除 CDB 清單。

**規則套件**——列表；詳細資訊要顯示檔案、指令碼、排程工作、代理程式群組，
以及任何無法完成 CDB 清單宣告的節點；
安裝；製造規則 ID 衝突後強制安裝；移除並確認被覆蓋的原檔有還原；
移除「安裝後檔案曾被修改」的套件，這種情況必須被拒絕。
打開每個有部署說明的套件：每一步以正常字級可讀、指令可複製、agent 端檔案可就地開啟與下載。
手動複製進去的套件要顯示為「已安裝（未登記）」，安裝時不出現衝突提示。

**資產清單**——跨代理程式的套件查詢。

**統計**——摘要與報表。

**API 使用者**——列出；建立；刪除；變更角色。

**記錄**——檢視、篩選、下載。

**兩種語言**——每個分頁都切到 zh-TW。要注意 JavaScript 動態產生的內容
是否殘留英文，以及某個本該保持英文的字是否被過度翻譯。
`value` 與 `<option value>` 永遠不可被更動。

**語言選單**——按鈕展開選單；每種語言以自己的文字列出並標示目前的語言；方向鍵可移動、Esc 與點選外面會收起；登入頁有同樣的選單。

**安裝程式**——在全新的 Ubuntu 24.04 或 Debian 12 Manager 上一行安裝能完成且服務在執行；更新既有安裝時保留 `config.yaml`；相依套件位於 `/opt/jt-wazuh-mgr/vendor`，系統 Python 沒有多任何東西。

**離線**——在連不到 cdnjs 的環境下，設定編輯器會失去語法高亮，
但仍必須能載入、編輯與儲存。

---

## 第五層——部署

1. 部署後，**從目標路徑本身**把版本號讀回來確認。
   `tar` 沒帶 `-C` 就會解到別的地方，而讀錯副本的版本檢查會連續兩次回報成功。
2. 重新啟動服務並確認有起來。
3. 叢集環境：同步規則到 worker、重載兩個節點，並**在 worker 上再驗一次**。
   叢集會同步 `etc/rules` 與 `etc/lists`，但**不同步 `ossec.conf`**，
   而且不會重載 worker 的 analysisd。
4. `wazuh-analysisd -t` 必須乾淨，不能有新的警告。
5. 確認「應該要觸發的規則」仍然會觸發。清單改名或檔案搬移不會擋下任何事：
   規則照樣載入，只是永遠不會命中。要**看重載回應**——analysisd 會指名
   哪個清單載不進來、哪條規則會被忽略，但那是出現在「成功」回應裡的一則警告。

---

## 第六層——偵測規則的實機驗證

自動化測試只能確認套件規則「寫得對」：能解析、ID 不重複、不依賴其他套件的規則、
內建父規則底下沒有「只要求欄位存在」的 level 0／1 規則、agent 端的 ignore 只用 syscheck
看得懂的語法。它無法確認規則「會觸發」。那需要一台 Manager；檔案完整性、auditd 與
Sysmon 事件 29 的規則還需要真實事件，因為 `wazuh-logtest` 是把一行記錄送進解碼器重放，
而這些事件根本不經過解碼器。

4.14 的 `wazuh-logtest` 完全無法重放 Windows eventchannel 事件：不論給什麼 `log_format` 與 location，
它都把 JSON 解成一般的 `json`，任何 Windows 規則都不會被評估。1.39.0 起沙箱改用 agent 送出的方式重放：
帶 `"win"` 的案例以佇列類型 `f` 加上事件 XML 送進容器的 analysisd 佇列，由 analysisd 自己的
`windows_eventchannel` 解碼器產生 `win.system`／`win.eventdata`（已用真實 Windows 11 主機匯出的事件 XML 驗證）。
較早的 Windows 規則鏈另有自動化測試，以和 analysisd 解碼結果完全相同的值（每個分隔符兩個反斜線）驗證，
再到主機上以真實事件確認。含 `<time>`／`<weekday>` 的規則用 `expect_by_clock`，依容器時鐘選擇預期結果。
`tools/win_replay.py` 用同樣方式重放 manager 自己的 Windows 事件（alerts.json 或 archives），可載入該 manager
規則集的複本再加上待測套件，列出每一筆判定不同的事件：重放一週真實 Sysmon 事件（2,086 筆），除了頻率規則與
之後改過的規則，其餘全部與正式機相同。

套件進到 Manager 之前，先用 `tools/pack_sandbox.py` 在拋棄式的 Wazuh manager 容器裡跑過（`up`、`install`、
`test`、`down`；需要 docker 與 `wazuh/wazuh-manager` 映像）。`install` 遇到 `wazuh-analysisd -t` 的任何錯誤或
警告都會失敗，因為警告正是 analysisd 回報「這條規則被忽略」的方式。`test` 把 `tests/pack_cases/<套件>.json`
送進 `wazuh-logtest` 重放：去識別化的真實記錄與合成記錄、每條重要規則都有反例、頻率規則用 `repeat`，
需要同一段工作階段的多行序列則以換行串在一起。1.13.0 起每個套件發版前都這樣驗過。1.14.0 起案例也可以用
`"fim"` 取代記錄行：工具把該 syscheck 事件送進容器自己的 analysisd 佇列，以它寫出的告警判讀（沙箱從 level 1
起記錄告警，安靜的規則也能點名），關聯需要的記錄行可以先送；`before` 的每一行也可以指定自己的來源，
透過 logtest 的 socket 在同一個工作階段裡驗跨主機的關聯。仍然驗不到的部分（`ignore` 間隔、agent 端的
`<ignore>` 與 `out_format`）改由容器自己的 logcollector 讀檔驗證，或在主機上驗證。

每個情境都要驗兩面：應該觸發的規則，以及差一點、不應觸發的反例。叢集環境下，
Windows 的情境要在 worker 上再驗一次，Windows agent 通常由 worker 處理。

| 套件 | 情境 | 預期 | 方式 |
|---|---|---|---|
| portable-detect | 從 `Downloads` 執行程式 | 906100（6）；從檔案總管開啟為 906106（9） | 自動化測試，再以真實事件確認 |
| portable-detect | 在檔案總管裡直接執行壓縮檔內的程式（`Temp\Temp1_x.zip\`） | 906170（10），**不是** 906102 | 自動化測試，再以真實事件確認 |
| portable-detect | 從 `C:\Users\<u>\Tools\` 執行／從 `…\target\debug\` 執行 | 906171（5）／906172（0） | 自動化測試，再以真實事件確認 |
| portable-detect | 從 `Downloads` 執行遠端控制產品（AnyDesk）；原始檔名已核准時 | 906175（12）；核准後 906140（3） | 自動化測試，再以真實事件確認 |
| portable-detect | 從 `Downloads` 執行 `ngrok.exe` | 906176（12） | 自動化測試，再以真實事件確認 |
| portable-detect | `x.zip:Zone.Identifier` 內容 `ZoneId=3`；同樣在 `Temp\WinGet\` 底下 | 906122（7）；906123（0） | 自動化測試，再以真實事件確認 |
| portable-detect | `sftp-server.exe` 把 `x.exe` 寫進 `Downloads`；改由 PowerShell 寫入 | 906124（5）；內建 92203 | 自動化測試，再以真實事件確認 |
| portable-detect | 把 `notepad.exe` 複製成 `Downloads\test.pdf` | 906183（10） | 真實事件，Sysmon 15 加套件的過濾條件 |
| portable-detect | 沒有任何程序比 agent 晚啟動時執行通道監看腳本；啟動記事本後立刻以 `-Owners notepad.exe` 執行 | 沒有動作，也沒有 PowerShell 4100 警告；agent 重啟並出現 906190（3） | 真實事件；排程的 `LastTaskResult` 為 0 |
| portable-detect | 來源為 `jt-channel-watchdog`、類型 ERROR 的 Application 事件 | 906191（9） | 真實事件，`eventcreate` |
| portable-detect | 使用者 Temp 寫入 `.json`；寫入 `.exe` | 906167（0）；仍是 92213（15） | 自動化測試，再以真實事件確認 |
| portable-detect | 在 `/root/.ssh` 建立檔案 | 會寫出內建 554（906200 的回歸測試） | 真實事件 |
| portable-detect | 家目錄裡的檔案 `chmod +x`；`/tmp` 出現 0755 檔案；`/tmp` 出現 0644 的 `.bin` | 906201（8）；906202（10）；906204 不觸發 | 真實事件 |
| portable-detect | 從 `/tmp` 執行程式；開啟直譯器規則後 `bash /tmp/x.sh` | 906211（12）；906213（10），不會兩條都中 | 真實事件，auditd |
| malware-hash | SHA-256 在清單內的檔案落在受監控目錄 | 100141（12） | 真實事件；先在清單加一筆測試雜湊並重新載入規則集 |
| zimbra | 清單內的原廠檔案只改權限；再改內容 | 不告警；100808（13） | 真實事件，暫時的目錄與清單項目，測完還原 |
| ioc | 清單位址拿到 404；POST 拿到 200；只拿靜態內容；只靠 `/16` 前置碼列入的位址；沒列入的位址 | 906040（5）；906023（12）；906041（6）；906040；不觸發 | wazuh-logtest，用真實的 JSON 存取記錄 |
| ioc | 清單位址 sshd 登入成功；沒列入的位址登入成功；清單位址登入失敗 | 906050（14）；5715；5760 | wazuh-logtest |
| ioc | worker 上，master 改寫了清單 | 5 分鐘內重載一次，之後不再重載 | 手動執行 `--reload-if-stale` 三次 |
| portable-detect | Defender 的更新程式以 SYSTEM 從 `C:\Windows\SystemTemp\<GUID>\` 執行；同檔名以 Medium 完整性執行 | 906168（0）；906104（10） | 單元測試，使用正式事件的值 |
| portable-detect | 從 `C:\Windows\Tasks\` 執行程式；從 `spool\drivers\color\` 執行 | 906174（12）；後者 Defender 自己就擋下（62123） | 真實事件 |
| portable-detect | 以使用者身分 SSH 登入：上傳腳本到 Temp、在那裡 clone repository、Add-Type；再以 SYSTEM 執行 Add-Type | 906128（10）；906127（3）；906126（6）；906129（6）—— 且沒有 92213（15） | 真實事件 |
| portable-detect | 從 `/tmp/pytest-of-root/...` 執行 pytest 的測試替身；同一事件把路徑改成 `/tmp/x9/` | 906237（3）；906211（12） | wazuh-logtest，使用真實的合併 audit 事件 |
| portable-detect | 在 `/tmp/tmpXXXX/bin/` 建立 234 bytes 的 `pip` 與 27 KB 的 `wheel` | 906238（3）；906202（10） | 真實事件（FIM） |
| portable-detect | 以 WMI（父程序 WmiPrvSE）從 `C:\JtwmRoot\`、資源回收筒、`C:\Windows\tracing\` 啟動程式；從根目錄資料夾啟動 `ngrok.exe` | 906177（3）；906178（10）；906174（12）；906176（12）。3.4 之前四筆都停在內建的 level 0 規則 92069 | 真實事件，合併 3.4 的 Sysmon 片段之後 |
| portable-detect | Linux 主機套用 3.4 的 auditd 檔：在規則載入「之後」才開的登入工作階段中，從 `/run/user/0` 執行程式；從 `/var/crash` 執行 | 兩者都是 906211（12） | 真實事件 |
| 有清單的套件 | 每晚更新後的清單 | 每個節點的 `.cdb` 都比文字檔新 | 在各節點 `ls -l etc/lists` |
| 有主動回應的套件 | 啟用後檢查每個節點的 `ossec.conf`；再停用 | 每個節點都有加標記的區塊且設定有效；停用後檔案與原本完全相同 | 套件詳細頁，再到各節點 `cat etc/ossec.conf` |

---

## 第六層之二——套件發版關卡（照客戶的方式安裝）

`tools/pack_sandbox.py` 是把單一套件的檔案複製進拋棄式 manager。客戶實際上是在乾淨的 manager 上用工具的安裝功能、
裝全部套件、在自己的 4.x 版本上，還會從舊版更新、用叢集，而 worker 要靠部署說明補齊。發版前這些都沒測過。
`tools/pack_gate.py run` 在拋棄式 `wazuh/wazuh-manager` 容器裡做這四件事，任何一項失敗就以非零結束：

| 情境 | 驗證內容 |
|---|---|
| fresh-4.12.0、fresh-4.13.1、fresh-4.14.x | 全部套件經 `POST /api/packs/<id>/install`（真的 API 工作階段）安裝；`wazuh-analysisd -t` 沒有 ERROR／WARNING；每個套件記錄為最新；agent 群組都已登記；回報的排程都存在；腳本能用 manager 的系統 python 編譯並啟動；MITRE ID 都在該版本的資料庫；所有 `tests/pack_cases/*.json` 在同一台裝了全部套件的 manager 上通過。 |
| no-cron | 沒有 `/etc/cron.d` 的 manager（官方容器映像）上，安裝不得回報沒有寫入的排程。 |
| upgrade | 上一個次版本的套件（用那一版的工具安裝）經 `POST /api/packs/<id>/update` 更新到工作目錄版本，再做同樣的檢查與重放。 |
| cluster | master＋worker：工具經 API 在 worker 宣告清單；照部署說明逐步做 worker 的步驟；worker 載入所有清單沒有警告、有說明列出的腳本與排程，重放結果與 master 相同。 |

帶測試用清單項目（`sandbox_lists`）的案例檔逐一重放，只載入自己的項目；一起載入時，某個套件的測試位址會讓其他套件的
案例都變成威脅清單命中。worker 上的測試清單寫在 master、由叢集複製過去（worker 自己的 etc/lists 幾秒內就會被覆蓋）。
本來就該交給相鄰套件的案例標 `"with_all_packs": {"expect_rule", "expect_level", "why"}`，關卡依它判讀，`pack_sandbox.py` 忽略。依賴舊版沒有的內建規則的案例標 `min_wazuh`，舊版結果不同的案例標 `on_older`。報告在 `temp/pack-gate/<日期>/`（`SUMMARY.md` 與每個情境一份 JSON；`--resume` 跳過已完成的情境）。
在 10 核心的共用機器上完整跑一次約兩小時，同時最多四個容器。

## 尚未涵蓋的部分

直接講清楚，因為一份暗示自己涵蓋範圍比實際更大的測試計畫，
比一份簡短的計畫更糟。

- **瀏覽器自動化只涵蓋主要旅程。** 第四層以真實瀏覽器跑 31 條旅程；第四層之二的項目仍是人工檢查。
- **破壞性路由的成功路徑不在 CI 中執行**，原因見第一層。
- **沒有負載或並行測試。** 上千台代理程式時的行為、
  或兩位操作者同時編輯同一份設定的行為，都未經量測。
- **沒有跨版本的升級測試。** 覆蓋安裝舊版是人工驗證的。
- **套件的偵測規則沒有在離線測試中以樣本記錄測試。** 它們在第六層所述的沙箱裡測試
  （需要 docker，發版前人工執行），列出的情境則在 Manager 上驗證。沙箱裡只有內建規則集與
  一個套件，所以單獨通過的套件，放進實際環境仍可能被別的套件或站台規則遮蔽。
