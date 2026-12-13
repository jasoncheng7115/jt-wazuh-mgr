# 更新記錄

本檔案記錄 **jt-wazuh-mgr** 的所有重要變更。

[English](CHANGELOG.md) | [繁體中文](CHANGELOG-zh-TW.md) | [日本語](CHANGELOG-ja.md)

## v1.53.1（2026-12-13）

- AI 問答的數字核對（參考 jt-glogarch 1.40.0）：回答裡的 IPv4 位址也會核對；引用前幾輪對話的數字與位址不再被標示；有數字但查詢全部失敗的回答改標示「查詢全部失敗」，不再說成「沒有查詢資料」。調查也比照處理。

## v1.53.0（2026-12-13）

AI SOC 第一階段（由 jt-wazuh-mgr 接手原本另外部署的 SOCtalk）：

- **處置結果在代理程式端驗證**：封鎖或隔離送出後，依代理程式自己的主動回應回報判斷結果：「已在代理程式執行」「已到期解除」「代理程式拒絕執行」「代理程式沒有回報」「到期後仍未解除」。每五分鐘檢查一次、持續八天，也可以按「立即檢查」；有問題的會寫入 AI 稽核記錄。
- **案件**：兩小時內共有來源位址與帳號，或共有等級 10 以上告警中的相同檔案雜湊的事件，由程式（不是模型）歸併成一個案件。只共有位址、例行的檔案異動，以及出現在大部分事件中的實體都不會造成歸併。案件有統一的時間軸（告警、AI 分析、處置）；結案後除非結案時間之後出現新告警，否則維持結案。
- **調查**：針對一個案件，AI 用 AI 問答的唯讀工具自行決定下一步查什麼，受回合上限（預設 8）與本站 token 上限約束，寫出包含時間軸、受影響的主機與帳號、支持與反對攻擊的證據、尚未釐清之處與建議動作的報告，再另外產生結論。每次工具呼叫都保留，數字會對照查詢結果，調查本身不會結案也不會封鎖任何東西。
- **規則套件附調查重點**：套件的 manifest 可以列出作者會檢查的項目（`investigation.steps`），jt-account-guard、jt-zimbra、jt-win-attack 已附上。事件分析與調查都會把它們交給模型。
- **MISP 與 Cortex**（預設關閉）：事件分析會查詢外部來源位址，AI 問答與調查可以查詢任何公開位址、雜湊或網域（`intel_lookup`），不再讓模型憑記憶判斷。MISP 提供事件、威脅等級、標籤與警示清單（warninglist）；Cortex 執行選定的查詢型分析器（Scan 類一律拒絕）。自簽憑證可以用指紋鎖定；只有公開的值會送出本站；結果保留六小時，Cortex 有每日上限，每次查詢都記入稽核。

## v1.52.0（2026-12-12）

依外部審查 AI 事件應變的意見修正（每一項都已寫成回歸測試）：

- **自動結案預設關閉**，開啟時也更保守：只有證據完整的分析可以結案，並記下當時的來源位址、帳號與最高等級。自動分析每一輪都會檢查已結案事件的新告警，出現新的來源位址、新帳號或更高等級時自動重新開啟並分析。由人手動結案時也會記下同樣的內容。
- **自動封鎖維持 24 小時上限**：自動流程在挑選指令與檢查時都套用較短的上限；之前若 manager 只有較長的定時指令，自動流程也會使用。
- **代理程式清單讀不到就不封鎖（Fail Closed）**：封鎖前會比對所有代理程式的位址；清單讀取失敗，或筆數少於 Wazuh 回報的總數時，不送出封鎖。
- **Wazuh 確認指令已送到該代理程式才算完成**：空的或不符預期的回應一律算失敗並保留回應內容；狀態改為「已送到代理程式」，這才是 Wazuh 實際確認的事。
- **不接受不完整的 indexer 回應**：查詢逾時或部分分片失敗時，OpenSearch 仍回 HTTP 200 但數字偏低；現在視為查詢失敗。證據有任何一項查詢失敗的分析會註明，信心不會是高，也不會結案或提出處置。
- 事件只有單一來源位址時才會提出封鎖；有多個來源時，整個事件的一個判斷無法說明該封鎖哪個位址。
- 自動處置在分析完成時才執行，不論模型跑多久；處置提案會在分析標為完成之前寫入。
- 兩位管理者同時處理同一個提案：後到的人會看到已被處理（不會在別人核准後仍回報「拒絕成功」）。
- **AI 問答的回答會對照查詢結果**：有數字卻沒有查詢任何資料、數字不在任何查詢結果裡、查詢失敗（不等於查無資料），都會在回答下方註明並一起保存。
- 第三方原碼檢測（SAST）的掃描範圍：SonarQube、Semgrep、Snyk Code、Bandit、CodeQL 與 GitHub linguist 的設定，以及 SECURITY.md 的說明；有測試確認它們列的是同一份清單。

## v1.51.0（2026-12-11）

- **jt-web 1.3：Microsoft IIS。** Wazuh 內建的 IIS 解碼器只認 GET 和 POST；新的解碼器讓其他方法（PUT、DELETE、OPTIONS、HEAD 與 WebDAV 方法）也進入同一套網頁規則。新增 IIS 與 ASP.NET 偵測（133070-133096）：網址裡夾帶程式碼（ASP.NET／VB、啟動程序；L10，伺服器回應成功時 L12）、目錄穿越到 Windows 系統路徑（WinSxS、System32、web.config）、短檔名與替代資料流探測、以 PUT／MOVE／COPY 或在上傳與 App_Data 目錄放置指令碼、SharePoint ToolPane 與 Exchange ProxyShell／ProxyNotShell 的請求形狀、Telerik 上傳處理程式、網址裡過長的 ViewState、User-Agent 直接寫出 CVE 的掃描工具、HTTP 的 Windows 登入失敗（401.1），以及 ASP.NET 處理程式連續出現 500 錯誤。敏感檔案規則也認得 IIS 的檔案（web.config、appsettings.json、App_Data、trace.axd、elmah.axd）與 IIS 記錄格式。agent 群組在 Windows 上讀 `C:\inetpub\logs\LogFiles\W3SVC*\*ex*.log`。近期 CVE 的攻擊只有在網址看得出來時才偵測得到：IIS 前面的 WAF 或 IDS 才是真正的防線。
- **AI 問答的網路搜尋**（預設關閉）：透過站台自己的 mcp_searxng 伺服器，查模型不知道的 CVE、安全公告、版本與錯誤訊息。搜尋內容含有內部或保留位址、代理程式的名稱或位址、內部網域的主機或信箱，或封鎖字詞時，送出前就會拒絕；每個問題有搜尋次數上限，同一網站最多取兩頁。只在互動的 AI 問答提供（不經由 MCP、不用在事件分析）；模型被要求每項事實都附網址、不可憑記憶描述 CVE。回答只保留網頁標題與網址。
- 移除頁面底部的頁尾；AGPL 要求的原始碼連結改為標題的版本連結（以及「設定 > 關於」的授權列）。
- AI 應變的篩選列換行時，每個標籤都會跟它的選單在同一行。
- mcp_wazuh：原作者沒有限定上限的數字參數一律上限 1000；新增測試確認收錄的檔案本身的版本與記錄檔相同。

## v1.50.1（2026-12-11）

- v1.50.0 沒有發布 lib/vendor/（內含的 mcp_wazuh）：倉庫裡忽略「已安裝相依套件」的規則也比對到它，所以全新安裝會停在下載這些檔案。規則現在只涵蓋最上層的 vendor/ 目錄，發版檢查也會確認 install.sh 要下載的每個檔案都在倉庫裡。

## v1.50.0（2026-12-10）

- **新套件 jt-win-attack 1.0（134000-134099）**：Sysmon 與 Defender 記錄得到、但 Wazuh 內建規則停在 level 0 或根本看不到的 Windows 攻擊手法：刪除陰影複本與備份、關閉開機修復（L13）、清除事件記錄（L12，System 104 升為 L10）、以 comsvcs、procdump、rdrleakdiag 傾印 LSASS 或寫出 lsass*.dmp（L14）、停止或刪除 Defender、防火牆、Sysmon、Wazuh agent 或 EventLog 服務（L12～L13）、Sysmon 被改設定或停止、新增 Defender 排除項、關閉防火牆或新增 portproxy、Office 或 PDF 閱讀器開出 shell、LOLBin 代理執行（regsvr32、mshta、rundll32、msiexec、bitsadmin、MSBuild 等）、PowerShell 下載後執行與編碼指令、服務指向指令直譯器或使用者目錄、Cobalt Strike 與 PsExec 的具名管道、程序竄改、未簽章驅動程式、tscon 劫持工作階段、LOLBin 查詢網域名稱，以及同一父程序兩分鐘內跑五個不同的偵察工具。常見且無害的 Sysmon「Failed to find process image name」錯誤降為 level 2，不再觸發 61643。附選用的 Sysmon 設定片段。以 121 個案例驗證。
- **新套件 jt-wazuh-health 1.0（134100-134199）**：代理程式斷線原本只發一次 level 3／5 的告警，之後離線再久都沒有動靜。現在由 manager 端腳本（每 15 分鐘、每個節點）回報：你列出的重要主機離線 30 分鐘（L10，寄信，之後每幾小時提醒）、任何主機離線一天（L7，之後每天提醒）、主機恢復連線、從未連線過的代理程式、兩個代理程式 ID 同名，以及代理程式的事件佇列一小時內溢出五次（L10）。
- **jt-alert-digest 1.16**：本節點的分析引擎（wazuh-analysisd）沒在跑時，沒有任何規則能告警；摘要現在每次執行都會檢查，連續兩次發現停止就直接寄信並發到所有已設定的管道，停止期間每小時提醒，恢復寫入告警時再通知一次（選用：pipeline_stall_minutes，N 分鐘沒有新告警也算）。
- jt-portable-detect 3.7：rundll32 或 regsvr32 從使用者可寫目錄或網路共享載入 DLL，以及寫入使用者自己的「啟動」資料夾（906114-906118）；核准清單的說明改為寫明 Windows 路徑 key 的反斜線要寫兩次。
- jt-opnsense 1.2.3：蠕蟲 P2P 特徵 2009205／2009206 落在 WireGuard 流量（UDP 51820）時降為 level 3（131574）；某站台一週因此有 55,000 筆告警，把真正的 131599 淹沒。
- **AI 應變**：分析現在也會讀取同一代理程式在事件前後 30 分鐘內發生的事、同一條規則在其他代理程式上的情形、同一個檔案或程式在其他地方的紀錄，以及這條規則先前的判斷。分析結論為無害且信心程度高時，事件會自動以誤報關閉（設定，預設開啟，保留 7 天）：離開未處理清單，自動分析也會略過；之後的分析若判為惡意或可疑則自動重新開啟。事件也可以手動關閉與重新開啟，清單可依狀態、代理程式、AI 看法篩選，代理程式 ID 獨立一欄。
- **分析即時顯示**：分析進行中，視窗會依序顯示每一項證據查詢，接著即時顯示模型的思考過程與回答。
- **內含 mcp_wazuh**：作者自己的 mcp_wazuh 1.3.8（MIT，jasoncheng7115/jasontools-mcp）原樣放在 lib/vendor，它的 23 個唯讀工具可在 AI 問答與 MCP 端點使用，以呼叫者自己的 Wazuh API token 與唯讀 indexer 帳號執行。每次發版都會檢查是否為最新發布的版本。
- LLM 伺服器設定：模型改為從伺服器讀取的清單中選擇；上下文長度為 0 時，旁邊顯示伺服器回報的數值；新增「最大輸出 token」（0＝自動）。通知中連到 jt-wazuh-mgr 的連結空白時自動填入本站網址。AI 問答的輸入列在欄位變窄時會換行，不再重疊。

## v1.49.0（2026-12-10）

- **AI 問答的預覽窗格。** 回答中的 HTML 頁面、Mermaid 圖、SVG 與 Markdown 可以在對話旁的窗格直接顯示：邊寫邊更新、回答完成後自動顯示最後一個，可拖曳調整寬度、放大、在新分頁開啟或下載。預覽在隔離的框架中執行（CSP sandbox，不能連網、不能讀本頁或你的登入），Mermaid 與 Chart.js 由本工具自己提供、不經 CDN；淺色主題下會把模型寫的深色頁面轉成淺色。Mermaid 畫不出來時會說明，並可一鍵請模型修正。
- **可以畫成圖的建議。** 回答下方除了「接著可以問」，還會列出 1～2 個「畫成圖表」的建議，點選就請模型畫出（圖表配色依你目前的主題）。
- **時間軸。** 回答中帶時間的表格可切換成時間軸顯示。
- **MCP 端點（預設關閉）。** `POST /mcp` 讓 Claude Desktop、opencode、Open WebUI 等 MCP 用戶端使用與 AI 問答相同的唯讀工具。每個用戶端用自己的 Wazuh API 帳號登入（Basic 帳號:密碼，或 Bearer 加 Wazuh API token），Wazuh API 工具套用該帳號的權限；每次呼叫都記在 AI 稽核記錄；有次數限制與登入失敗鎖定。在 AI 設定的「AI 問答」區塊開啟，並附用戶端設定範例。
- AI 設定新增「AI 問答」區塊：工具回合數、最長查詢範圍、對話保留天數與 Wazuh Dashboard 位址（v1.48.0 已有這些設定，但沒有畫面）。
- SBOM 加入 Mermaid 11.4.1 與 Chart.js 4.4.1。

## v1.48.0（2026-12-10）

- **AI 問答依同作者的 Graylog 封存工具（jt-glogarch）重做。** 原本的「AI」分頁拆成兩個：**AI 應變**（事件、分析、建議的處置、設定）與 **AI 問答**。問答的版面與操作與 jt-glogarch 相同：對話清單依日期分組、可搜尋、可釘選（最多 5 個）、可收合；可重新命名與下載為 Markdown；狀態列（AI 是否開啟、模型、LLM 位於內網或外部、你的帳號、答案的資料來源）；問題範例（含今天 12 級以上的事件）；Ctrl／⌘＋Enter 送出；「顯示思考過程」開關。
- **答案邊寫邊顯示**，含模型的思考過程、目前步驟、每次查詢的耗時與筆數；畫面會跟著最新的文字往下捲，除非你往上捲去看別的。問題在伺服器上執行，離開頁面也會繼續：回來時會接著顯示；「停止」可中止；沒有回答的問題可以重新回答。
- **每個回答都保留 AI 查詢了什麼**（工具、Lucene 查詢、絕對時間範圍、筆數），告警查詢可「在 Wazuh Dashboard 開啟」；程式碼、表格（也可複製成 Markdown）與查詢都有複製按鈕；回答下方有 2～3 個可接著問的問題。
- **答案背後的資料更多，仍然唯讀。** 告警用 Dashboard 相同的 Lucene 查詢搜尋（計數、最常見的值（可再依第二個欄位細分）、最多 3 個欄位的分組統計含首次／最後出現與相異數、時間分布可依欄位拆開、找出欄位與「哪個欄位有這個字」、範例、歸納）；弱點與資產清單（套件、程序、連接埠、使用者、服務……）；**以你自己的權杖讀 Wazuh API，只用 GET**（代理程式、單一代理程式含 FIM／rootcheck 掃描與 SCA 分數、群組、規則、解碼器、叢集與服務狀態、SCA 檢查、FIM 資料庫、manager 記錄）；以及本工具的 AI 分析與處置建議。
- **參數寫錯會被修正，不會被拒絕。** 工具不接受的參數會略過並說明；各種常見的時間寫法（24h、last 7 days、yesterday、沒有 Z 的 ISO）都讀得懂；時間間隔會正規化，桶數太多時自動放寬；別名欄位（srcip、agent、level……）會對應到真正的欄位。查不到資料時會說明原因（沒有這個欄位、值的大小寫不同、這段時間沒有但 30 天內有），並附上查得到的查詢與筆數。太大的結果會保留，用 read_result 接著讀。
- AI 應變分頁：事件、分析、建議處置與稽核記錄的表格改成與代理程式頁相同的外觀與排序（表頭可排序、等級標籤、實心的結論標籤、搜尋框）；設定改為可收合的區塊、欄位對齊；**Token 用量有 30 天的圖表**，並依用途、伺服器、使用者顯示長條；深色主題配色較柔和。
- 新設定：每個回答的工具回合數、單次搜尋最長範圍、對話保留天數（已釘選的會保留）、Wazuh Dashboard 位址（用於連結）。

## v1.47.0（2026-12-10）

- **AI：自動分析與窄範圍自動封鎖**（兩者預設關閉，在 AI 設定開啟）。開啟後，達到等級的新事件會在背景逐一分析，每小時不超過設定的次數，12 小時內不重複分析同一事件。自動封鎖範圍更窄：只限分析結論為惡意且信心程度高、只封鎖該事件的外部來源位址、經過與核准相同的政策檢查、使用 manager 有逾時的主動回應指令（會自動解除），每小時不超過設定的次數。隔離永遠不會自動執行；其他一律留給人核准，通知管道會說明發生了哪一種。
- **自動封鎖用的服務帳號。** 自動封鎖執行時沒有人登入，所以使用一個 Wazuh API 帳號（jtwm-ai-response），它唯一的角色只允許對代理程式執行 active-response:command 與 agent:read。由管理者在 AI 設定以自己的身分建立、重新建立或移除；密碼是亂數，存在 /etc/jt-wazuh-mgr/ai-service.json（root、權限 600）。已在 Wazuh 4.14.10 API 驗證：能讀代理程式、能執行主動回應，改群組與讀取安全設定都會被拒絕。

## v1.46.0（2026-12-10）

- **AI 通知，多種管道。** AI 需要人處理時（有建議的處置等待核准，或分析結論是你選的那幾種，預設為惡意），會發訊息到每個已開啟的管道：電子郵件（SMTP，STARTTLS 或 TLS）、Telegram、Discord、Slack、Mattermost、Microsoft Teams（Workflows）、Nextcloud Talk、Zulip、LINE（Messaging API），以及對時間戳與內容做 HMAC-SHA256 簽章的 webhook。每個管道在 AI 設定裡各自設定、各自測試，訊息可用英文、繁體中文或日文。密鑰與其他 AI 設定存在一起（root、權限 600），頁面上遮蔽，伺服器網址改了就不會沿用舊密鑰，錯誤訊息中也會移除。訊息中的記錄內容在任何管道都無法觸發格式、連結或提及（Telegram 與 LINE 用純文字、Slack 跳脫、Mattermost 與 Talk 的 @ 與 < 失效、Discord 關閉提及、Zulip 用實體字元、郵件 HTML 跳脫）。發送在背景執行，結果記在 AI 稽核記錄。

## v1.45.0（2026-12-10）

- **AI：建議處置與人工核准。** 分析現在可以提出立即處置，模型只能從證據允許的選項中挑：在代理程式上封鎖該事件的外部來源位址，或隔離 YARA 比中的檔案（jt-yara）。位址與檔案一律取自證據，不採用模型寫的文字，而且只在結論是惡意或可疑時才提出。建議顯示在 AI 分頁的「建議的處置」與分析內容中；沒有人核准就不會執行，核准後以核准者自己的工作階段經 Wazuh API 執行（套用 Wazuh 的權限控管）。封鎖只用有逾時設定的主動回應指令（firewall-drop／netsh），會自動解除；沒有逾時的指令一律不用。隔離執行 jt-yara-quarantine，它會重新掃描，同一條規則仍比中才移走檔案。提出時與核准時都會再檢查並拒絕：私有、迴環、鏈結本地與保留位址、Cloudflare、代理程式自己的位址，以及永不封鎖清單（AI 設定）。未處理的建議 24 小時後過期；每個決定都記在 AI 稽核記錄。

## v1.44.0（2026-12-10）

- **AI 問答。** 用一般的話問這個站台的告警、弱點與已安裝的軟體，答案來自 Wazuh indexer 的精確計數與搜尋。模型有六個唯讀工具（告警計數、最常見的值（可再依第二個欄位細分）、告警時間分布、告警範例、弱點、已安裝套件），而且不會自己寫查詢：每個參數都經過檢查（欄位限清單、時間限固定格式、長度有上限），由程式轉成搜尋，只能查 wazuh-alerts-*、wazuh-states-vulnerabilities-*、wazuh-states-inventory-packages-*。工具結果一律當成資料、不當成指令交給模型。每個回答最多 12 次搜尋；回答因長度上限被截斷時會接續一次。回答以 Markdown 顯示（先全部跳脫，再只加入固定幾種標籤），列出用到的搜尋，並提供可接著問的問題。問題在背景執行並顯示進度；對話只屬於提問的使用者。在 AI 設定另外開啟（「開啟 AI 問答」），並計入 token 上限。

## v1.43.1（2026-12-10）

- AI 分頁：下拉選單與表格改用本站樣式（表頭與按鈕不再斷行）；事件清單的時間欄改為「最後告警」。
- 頁首：API 狀態、帳號與工作階段時間合成一個精簡區塊；代理程式數量的標籤改為「代理端」。
- AI 的繁體中文回答用「站台」，不用中國用語「站點」。
- 分析記錄的網址不是數字時，也先檢查登入（與其他路由一致）。

## v1.43.0（2026-12-10）

- **AI 第二部分：事件分析（僅供參考）。** AI 分頁列出事件：選定期間（6 小時到 7 天）內、等級達到門檻、同一條規則在同一個代理程式上的告警，並顯示 AI 最近一次的看法。按「分析」會從 indexer 收集固定的證據（事件依位址、帳號、檔案、處理程序的分布，代理程式有記錄時包含是誰寫入檔案；主要來源位址與帳號在所有代理程式上的活動以及是否登入成功；該代理程式的其他告警；這條規則在該代理程式上 7 天的歷史；已對該位址執行過的主動回應；最多 8 筆告警範例），交給預設（或指定）的 LLM 伺服器判斷：結論（惡意、可疑、無害、無法判斷）、信心程度、重點發現、建議處置，以及什麼情況下是無害的。模型不能自己選查詢，也不會改動任何東西。記錄內容一律當成資料、不當成指令；回答中出現而證據裡沒有的位址會被標出。告警範例會送給模型但不會保存。分析在背景執行（本機模型可能要幾分鐘），同時最多兩個，並計入 token 上限。
- **給 AI 的站台說明**（AI 設定）：這個站台什麼是正常的（自己開發的軟體與部署位置、掃描器、維護時段、服務帳號）。每次分析都會讀取，但不會凌駕證據。
- 繁體中文的回答使用台灣用語，模型夾帶的簡體字會轉回繁體。

## v1.42.0（2026-12-09）

- **AI 第一部分：基礎。** 新的「AI」分頁，預設關閉。可以設定 LLM 伺服器（任何相容 OpenAI 的伺服器：Ollama、llama.cpp、vLLM、LM Studio），並測試：列出伺服器上的模型、讀取上下文長度與這個數字的來源、量一次簡短回答的時間；全站、每位使用者、每台伺服器的 token 上限（以 UTC 的日與月計算）；token 用量；AI 稽核記錄。設定存在 `/etc/jt-wazuh-mgr/ai.json`（root、權限 600），不放在程式目錄與 config.yaml。API 金鑰不會離開伺服器。內部網路以外的 LLM 一律拒絕，除非明確允許並確認告警資料會送到那裡；鏈結本地、多點傳送與未指定的位址一律拒絕，主機名稱解析到這類位址也一樣。
- **AI 用的 indexer 連線。** 叢集上每個節點只保留自己代理程式的告警，所以 AI 透過唯讀帳號（只對 wazuh-alerts-*、wazuh-archives-*、wazuh-states-* 有讀取權）從 Wazuh indexer 讀取，連線資訊放在 `/etc/jt-wazuh-mgr/indexer-ai.json`（root、權限 600）。不論帳號有什麼權限，程式本身也只允許對這幾類索引做查詢與計數。AI 分頁會顯示帳號、最近 24 小時的告警數與最新告警的時間。
- 事件分析、處置建議與 AI 問答在之後的版本；這一版還不會讀取任何告警。

## v1.41.1（2026-12-07）

- **規則套件：全部更新。** 有套件可更新時，「全部更新」按鈕會先列出每一個套件（要變更的檔案、會收到新檔案而重新啟動一次 agent 的群組、在這台 manager 上改過而會保留的檔案、新的 agent 端步驟），再逐一更新並顯示進度，最後只需重新載入一次規則集。需要決定的套件（規則 ID 衝突、叢集節點連不到）會列出來，留給它自己的「更新」按鈕處理。
- 頁首高度約減半：代理程式統計、帳號與按鈕都改成單行排列。

## v1.41.0（2026-12-07）

- **新套件 jt-zulip 1.0**（規則 133900-133999）：Zulip 伺服器記錄中的錯誤，尤其是寄不出去的信。郵件伺服器拒絕未讀訊息通知、重設密碼或邀請時，Zulip 每封寫一筆錯誤就把信丟掉，原本只會被通用規則 2501 當成「使用者驗證失敗」。133903（level 7）是一封寄不出去的信，133904（level 10）是十分鐘內五封；133901（level 3）是其他錯誤，133905（level 10）是十分鐘內二十筆，133902（level 7）是嚴重錯誤。套件的 agent 群組會把 traceback 併回同一筆。
- **jt-proxmox 1.3**：API token 驗證失敗（131235，level 5；同一節點兩分鐘八次 131236，level 10），原本只有通用規則 2501；以及送不出去的通知（131238，level 7；一小時三次 131239，level 10）。pve-manager 9.3 起通知改由 pve-notify-worker 送出，原本沒有任何規則。

## v1.40.5（2026-12-07）

- 繁體中文用語：專案網站、中文測試計畫與更新記錄，以及套件文字中的中國用語都改為台灣用語（jt-zimbra 3.8.2、jt-portable-detect 3.6.4、jt-zenarmor 1.6.1；只改註解、說明與摘要，規則沒有變動）。用語測試現在涵蓋所有網站頁面與這個用詞。

## v1.40.4（2026-11-30）

- **jt-nextcloud 1.3.1**：告警會寫出是哪個帳號、哪個 app、哪個用戶端。密碼原則因登入失敗太多次停用帳號時，131787（level 10）寫出帳號、來源位址與用戶端；這次是一個存著舊密碼的 Talk 桌面版在一秒內把帳號主人鎖住，原本的告警只寫「8 次登入失敗」。沒有管理員操作卻被停用的帳號為 131788（level 10）。登入失敗的告警會寫出用戶端。「Detected downgrade attempt」（程式碼與已安裝版本不一致，例如自動升級後 PHP-FPM 的 opcache 仍執行舊程式，所有請求都失敗）為 131789（level 12，每 10 分鐘一次）；網站停了六小時，原本只有 level 5 的錯誤。任何一個 app 10 分鐘內 20 筆錯誤為 131790（level 10），寫出是哪個 app。

## v1.40.3（2026-11-27）

- **jt-portable-detect 3.6.3**：channel watchdog 可能讓 Wazuh agent 停著不再啟動。agent 結束所需時間比 `Restart-Service` 等待的久時（某台 Windows 11 開機後約 40 秒），重啟在 agent 已經停止之後才拋出錯誤；之後每次執行都看不到 agent 程序就直接結束，主機就一直沒有 agent，直到有人發現（曾經長達九天）。現在會等舊的 agent 結束再啟動、啟動失敗會重試，而且只要發現服務設為自動啟動卻停著，就把它啟動（新規則 906192，level 10）。要刻意停用 agent，請把服務改成手動或停用。已經裝了 watchdog 的主機要把新檔覆蓋到本機副本（新的部署步驟）。

## v1.40.2（2026-11-22）

- **jt-yara 1.1.1**：agent 群組 yara 自己讀取 active-responses.log，jt-yara-install.sh 在 agent 沒有讀這個檔時會警告。曾有一台網域控制站的 ossec.conf 少了這個檔，安裝與掃描都正常，但寫出的內容從未送到 manager；盤點顯示它從未回報。

## v1.40.1（2026-11-22）

- **jt-yara 1.1**：每台主機每週更新規則（`jt-yara-update`）：YARA-Forge 最新發行發布滿三天後才下載，以 GitHub 為該檔公布的 SHA-256 核對，連同測試規則編譯，能編譯且通過自我測試才換上（133434）；失敗時保留原規則（133412）。沒有給規則時安裝會抓最新發行；無法連外的主機用 `--no-auto-update` 與 `jt-yara-update --zip`；沒有 curl 時改用 Python。已在容器端對端測試，包括實際下載 20261115 發行（5,084 條規則）。

## v1.40.0（2026-11-22）

- 新套件 **jt-yara 1.0**（規則 133400-133499）：以主動回應用 YARA-X 掃描檔案完整性監控在網站、應用程式與暫存路徑回報的檔案，允許的主機會隔離命中的檔案（結果必須正好是被掃描的路徑，隔離前會重新掃描）。新增：每台主機每天在以測試規則自我掃描後送一行狀態（yr 版本、規則與天數、掃描、失敗、命中、隔離），所以掃描器不見了、在這顆 CPU 上會當掉、或規則已經 30 天沒更新，都會被回報（133430-133433）；manager 上的 `jt-yara-inventory.py` 回報應該掃描（agent 群組 yara，或 jt-yara.conf 的 `expected`）卻從未回報（133442）或停止回報（133441）的主機；群組以 FIM 監看掃描器自己的檔案（133450、133451）；`jt-yara-install.sh` 安裝或更新一台主機。站台自己的網站目錄放在 `scan-paths.local`，不寫在腳本裡。agent 端腳本在 Debian 容器裡做端對端測試。
- 看板：manifest 可以要求狀態表，每個 agent 一列、顯示它在某規則群組裡最新一筆告警的欄位（`dashboard.status_table`）；jt-yara 用它顯示每台主機的掃描器狀態。

## v1.39.4（2026-11-21）

- macOS 上的 Avast 仍會隔離 `tests/pack_cases/jt-docker.json`：再把十行測試記錄改用 `"log_b64"` 存放，包括下載後直接執行的命令列（`curl … | sh`、base64 解碼後交給 shell、`wget` 下載後從 /tmp 執行）、容器逃逸（`nsenter` 進 PID 1、掛載主機磁碟再 `chroot`），以及挖礦映像與網域名稱，分布在 jt-docker、jt-ai-agent、jt-adguard。防護測試也涵蓋這些字串。

## v1.39.3（2026-11-21）

- 防毒軟體隔離 repo 內的檔案：Windows Defender 因為測試記錄行裡的挖礦程式命令列，把 `tests/pack_cases/jt-docker.json` 判為 PotentialRisk.PUA/BAT.BitCoinMin。案例檔現在可以用 `"log_b64"` 給記錄行（`"before"` 也可以），由 pack_sandbox 與發版關卡解碼；挖礦命令列、反向 shell、刪除陰影複本這四行改用這種方式存放，若再以明文出現，測試會失敗。

## v1.39.2（2026-11-21）

- 所有套件的每一條 Windows 規則都有經由 manager 自己的 eventchannel 解碼器的沙箱案例：jt-ioc（Sysmon 3 進出、DNS、UDP、高信心清單、清單位址的登入）、jt-account-guard（內部位址在多台主機 Windows 登入失敗的 132716／132717，從來沒有測過）、jt-malware-hash（Sysmon 1、6、7、15、23、29、易受攻擊的驅動程式，以及主機的四種雜湊格式清單沒有的情形）、jt-php（PHP 啟動 shell）。
- 沙箱：`"win"` 案例可以指定 agent（`"agent": ["001", "win-a"]`），模擬多台 Windows 主機來測 `<different_location />` 規則；`"expect_any"` 接受序列中任何一筆事件觸發預期的規則（analysisd 的執行緒不保證順序）；`isolate` 也會換掉 10.x 的來源位址。
- 同時發現：在開發本工具的站台上，jt-malware-hash 的 Windows 規則從來不可能比對到。清單的 key 必須是主機 Sysmon `Hashes` 欄位的格式（`sysmon_hashes`），站台沒有設定，而主機計算四種雜湊、不需金鑰的來源多半只有 SHA256。套件的部署說明本來就有寫；要修得由站台決定（Sysmon 的 HashAlgorithms）。

## v1.39.1（2026-11-21）

- **jt-portable-detect 3.6.2**：沒有版本資訊的穿隧工具從來沒有以 level 12 告警過。規則 906176（以檔名辨識 ngrok、frp、chisel、cloudflared、ligolo 等）、906179（以檔名辨識遠端控制工具）與 906152（以命令列辨識改名的穿隧工具）用 OriginalFileName 的 `not_match_key` 排除核准的工具，而清單條件遇到不存在的欄位永遠不成立。沒有版本資訊的程式，Sysmon 的 OriginalFileName 是 `-`，Wazuh 視同沒有這個欄位；這類工具大多是沒有版本資訊的 Go 執行檔，所以只停在位置規則（906100／906106，level 6／9）。這六條規則不再讀核准清單，新的 906144／906145 事後把核准的工具降到 level 3。這是用 manager 自己的解碼器重放 Sysmon 事件時發現的；jt-portable-detect 現在有 65 個 Windows 沙箱案例，一週真實 Sysmon 事件的判定與修改前相同。

## v1.39.0（2026-11-21）

- 新套件 **jt-file-access 1.0**（規則 133800-133899）：誰在什麼時候、用什麼程式讀取、修改或刪除了機密資料夾裡的檔案。Linux 用 auditd 監看（範本 `agent/jt-file-access.rules`，key 為 `jt_file_read`／`jt_file_write`）；Windows 用物件存取稽核（4663、4656、4907），`agent/jt-file-access-sacl.ps1` 會設定資料夾的 SACL 與「檔案系統」稽核子類別，並檢查 agent 是否讓這些事件通過（Wazuh 預設排除 4656 與 4663）。每次存取都是 level 3 告警；下班時間與週末 level 7；網路傳輸工具 level 12；SSH、SFTP、rsync、robocopy 複製 level 10；壓縮程式 level 8；大量讀取（兩分鐘 40 個，下班時間或週末 20 個）level 10／12；大量刪除 level 12；權限變更 level 8；存取被拒與連續被拒；稽核監看被移除或 SACL 被改 level 10。Windows 系統帳號與電腦帳號不告警（測試主機上光是 Windows 更新一天就開啟稽核中的檔案三萬四千次）；備份排程可列入安靜清單。
- 沙箱與發版關卡：Windows eventchannel 事件改用 agent 送出的方式重放（佇列類型 `f` 加上事件 XML，由 manager 自己的 `windows_eventchannel` 解碼器解碼），Windows 規則因此有真正的沙箱案例（`"win"`）；已用 Windows 11 主機匯出的事件 XML 驗證。含 `<time>`／`<weekday>` 的規則用 `expect_by_clock`，使用頻率規則的 Windows 案例用 `isolate`。新工具 `tools/win_replay.py` 以 manager 規則集的複本加上待測套件，重放該 manager 自己的 Windows 事件（alerts.json 或 archives），列出每一筆判定改變的事件；一週真實 Sysmon 事件（2,086 筆）除了頻率規則與一條之後改過的規則都與正式機相同，加上 jt-file-access 後沒有任何一筆改變。

## v1.38.7（2026-11-20）

- jt-ai-agent 1.7（盤點 1.3）：規則 133785（L8）找出一直在工作（兩次盤點之間用了一分鐘以上 CPU）、卻沒有任何稽核記錄的 AI 代理程序，例如比 hook 早啟動的工作階段（代理只在啟動時讀管理者設定）；實際找到過一個跑了 18 天未受稽核的。規則 133784（L5）回報 Antigravity CLI（agy）：2026 年起取代個人使用者的 Gemini CLI，hook 只有使用者與專案層級，無法強制。

## v1.38.6（2026-11-20）

- jt-web 1.2.1：規則 133030（漏洞掃描工具）只在 user agent 欄位（狀態碼、大小、referer 之後的那一欄）找工具名稱。原本比對任何一個引號欄位，所以用 WebDAV 上傳檔名含「openvas」的部落格頁面也被當成掃描器。

## v1.38.5（2026-11-19）

- jt-ai-agent 1.6.4：shred 只有對裝置（/dev/sdb、/dev/nvme0n1；不含 /dev/null、/dev/zero 與 /dev/shm 裡的檔案）才算破壞性指令（133712、133716）。對檔案 `shred -u` 是安全刪除，謹慎的代理處理用完的金鑰與樣本時常這樣做；2026-11-19 另一個專案的代理在反向代理上清理樣本檔時因此觸發兩筆 L12。

## v1.38.4（2026-11-19）

- jt-zpush 1.3.1：規則 132281（以腳本或攻擊工具連 ActiveSync）與 132282（自稱 iPhone 卻不是 Apple 的 user agent）改為取狀態碼、大小、referer 之後的那個欄位當 user agent。行尾多記 content type 的記錄格式（jt-web 的 jt_combined）原本讓 132282 對每一台真的 iPhone、iPad 觸發（某站台一天約 2,000 筆 L7），132281 則永遠不觸發。
- jt-web 1.2：nginx worker 當掉。錯誤記錄的「worker process N exited on signal 11」原本停在內建 31300（L0），核心的 segfault 記錄只有 1010（L5），而 worker 當掉正是記憶體損毀漏洞被攻擊時最常見的跡象（nginx 1.30.7／1.31.9 於 2026-11-18 修了十個漏洞）。新增 133060（L10）、133061（10 分鐘內 3 次，L12）、133062（核心記錄 nginx segfault，L10）。
- 套件發版關卡：舊版工具改解到報告目錄裡，不再放 /tmp（那裡的 Python 檔會觸發檔案完整性告警）。

## v1.38.3（2026-11-18）

- jt-ai-agent 1.6.3：hook 另外記下 ssh 送到遠端執行的那段指令（jt_ai.remote_cmd，已遮蔽密碼），規則 133716（把破壞性指令送到其他主機，L12）只看那一段。像 `ssh host 'systemctl start x'; shred -u key` 這種在本機刪除檔案的指令，現在是 133712（L10），不再被當成送到遠端（2026-11-18 另一個專案的代理在反向代理上啟動服務後順手刪掉金鑰檔時觸發）。

## v1.38.2（2026-11-18）

- jt-ai-agent 1.6.2（Windows，BETA）：安裝程式新增 -Agents（只設定指定的代理，例如 -Agents copilot）與 -Prompts off|local|wazuh（在 Wazuh manager 沒有派送設定的主機上直接設定提示記錄）；新增 jt-ai-agent-uninstall.ps1（只從各代理的設定移除 jt-ai-agent 的 hook，留下備份；記錄檔除非加 -RemoveLogs 否則保留）與 jt-ai-agent-check.ps1（安裝與記錄狀況的報告）。部署說明補上：VS Code 的 GitHub Copilot 會載入與 Copilot CLI 相同的全系統政策 hook，以及可搭配的 VS Code 企業政策。

## v1.38.1（2026-11-17）

- jt-ai-agent 1.6.1：正式安裝的 hook（/usr/local/lib/jt-ai-agent、C:\Program Files\jt-ai-agent）不再理會 JT_AI_AGENT_LOG、JT_AI_AGENT_PROMPT_LOG、JT_AI_AGENT_CONFIG 這些測試用環境變數。hook 以使用者身分執行，否則使用者自己設定這些變數，就能讓提示記錄失效或把稽核記錄寫到別處，而且不會留下任何記錄（blog 草稿的讀者回報）。Windows 的 hook 與安裝程式改向 Windows 查詢 ProgramData 與 Program Files 的位置，不讀環境變數。macOS 的提示步驟寫明 prompts.log 的 newsyslog 設定檔。

## v1.38.0（2026-11-17）

- **jt-ai-agent 1.6：可以記錄使用者的提示，預設不記錄，由伺服器端決定開或關。** 新的套件設定「prompts」（off／local／wazuh）
  放在 agent 群組的 `jt-ai-agent.conf`：`local` 只把提示（已去除密碼）留在主機上，Wazuh 只收到長度與雜湊；`wazuh` 另外送出前
  2,000 字。root 的排程（macOS 是 launchd，Windows 是排程工作）把設定複製給使用者的 hook，每次變更都會記錄。支援 Claude Code、
  Codex、Gemini CLI 與 Copilot；Cursor 的提示 hook 可能擋下提示，所以不加。規則 133777（一則提示，L3）、133778（提示裡貼了密碼或
  token，L8）、133779（設定變了，L5）。
- **jt-wazuh-mgr 的套件設定：** 套件可以在 manifest 宣告設定；套件視窗會列出，按「儲存設定」就改寫 manager 上 agent 群組裡的檔案
  （保留註解、檢查選項、寫入記錄），再由 manager 送到群組的主機。`POST /api/packs/<id>/settings`。
- **jt-ai-agent 支援 Windows（BETA）：** PowerShell hook（`jt-ai-agent-hook.ps1`，只需要 Windows PowerShell 5.1）與安裝程式
  （`jt-ai-agent-install.ps1`，可用 `-TestRoot` 先試），支援 Claude Code、Codex、Gemini CLI、Cursor 與 Copilot；記錄檔使用者只能附加。
  已在 Windows 11 以各代理文件記載的 hook 輸入實測，還沒在 Windows 上真正的代理工作階段裡執行過。新規則 133780-133783（竄改稽核、
  清除事件記錄或關閉 Defender／防火牆／備份、常駐、帳號）；133712、133715 與 133721-133723 也看 Windows 的指令與路徑；盤點在
  Windows 主機上找 Windows 版 hook。記錄行帶 `platform`（Python hook 也是），看板上有分布圖。
- **套件發版關卡大幅縮短**（83 分鐘 → 53 分鐘，實測時機器上還有其他工作在跑）：升級與叢集 master 比對自己和全新安裝那台的規則集（每個規則、解碼器、清單檔與 ossec.conf 的 ruleset 設定），相同就沿用它的重放結果，只重放檔案不同的套件；worker 仍完整重放，並與全新安裝同時進行；logtest 執行緒依 CPU 數分配。

## v1.37.3（2026-11-16）

- jt-ai-agent 1.5.4：v1.37.2 把規則 133776 與盤點腳本 1.1 放在 1.5.3 這個版號下，但 v1.37.1 的 1.5.3 內容不同，
  所以已裝 1.5.3 的 manager 不會看到更新。同樣的內容現在是 1.5.4。

## v1.37.2（2026-11-16）

- jt-ai-agent 1.5.3（盤點腳本 1.1）：只用 Gemini CLI 又把 hook 關掉的人原本抓不到，因為 hook 的檢查要等受稽核的工作階段
  開始才會執行。盤點腳本現在從 manager 節點的告警記住每台主機上每種代理最後一次出現的時間；主機在群組裡、hook 也在，
  Gemini CLI、Claude Code 或 Codex 的程序在 24 小時內啟動，啟動後卻一行記錄都沒有，就是規則 133776（L7）。常駐但閒置的
  服務（opencode serve）與 Cursor 程式不列入判斷。部署說明的 Gemini 步驟不再寫成系統設定會蓋過一切。
- 規則檔中文註解的用語（jt-portable-detect 3.6.1、jt-zimbra 3.8.1，規則沒有變動）；用語測試改為讀套件內所有文字檔，註解也算。

## v1.37.1（2026-11-16）

- jt-ai-agent 1.5.3：Gemini CLI 會把使用者與專案設定裡的 `hooksConfig.disabled` 併入系統設定的清單，使用者可以用
  `/hooks disable` 關掉稽核 hook。現在每次有受稽核的工作階段開始，hook 會讀這兩個檔，指出是哪一個把它關掉
  （規則 133775，L10）；檔案的其他內容一概不記（那裡可能有 MCP 伺服器的 token）。部署說明補上：GitHub 沒有說明
  VS Code 的代理模式會不會讀 `policy.d`，以及怎麼確認。
- 繁體中文用語：所有套件說明、部署步驟與文件裡的「前綴」（中國用語）改為「前置字串」（文字）或「前置碼」（位址網段）；新增測試，
  避免出貨的中文內容出現中國用語。
- jt-ai-agent hook 的一行註解不再出現內部主機名稱。

## v1.37.0（2026-11-16）

- 套件看板：表格旁加上圖（2026-11-16，使用者：「圖太少了，大都是統計的表格」）。每個套件的「告警最多的代理程式」旁多一張長條圖，
  套件的 manifest 也可以替任一欄位表格加圖（`"chart": "bar"`，或 `"pie"`＝附圖例的環圈圖）；jt-ai-agent 替 AI 代理、事件、工具、
  主機、帳號、SSH 目的地、MCP 伺服器都加了。點選長條、扇形或圖例項目會把該值加成看板篩選。「觸發最多的規則」改為整列寬。
- 可排序的 Vega 表格可以拖曳表頭之間的把手調整欄寬。Vega 不保存狀態，面板重新繪製時欄寬會回到預設。
- jt-ai-agent 1.5.2：認得 opencode 的 MCP 呼叫（opencode 的名稱是 `伺服器_工具`；hook 從 opencode 的設定讀出伺服器名稱，記成
  `mcp__伺服器__工具`）；opencode 2.x 的 Code Mode 腳本只記長度（規則 133774）；「觸發最多的規則」的說明改為該列 AI 代理的那一句。
- 軟體物料清單：最上層的 `sbom.cdx.json`（CycloneDX 1.5）列出測試過的 Python 套件版本與雜湊、從 cdnjs 載入的 CodeMirror 與其 SRI
  雜湊、jt-container-vuln 的 Trivy 映像；`tools/make_sbom.py` 重新產生，檔案過期時測試會失敗。

## v1.36.4（2026-11-16）

- jt-ai-agent 1.5.1：規則 133720（L12，竄改稽核）只要 shell 指令裡出現 `/var/ossec/etc` 就命中，所以代理用 heredoc 寫文件、
  在那裡建立其他檔案，或經 SSH 管理 manager，都會出現 L12（正式機第一天就遇到）。現在只有在本機以 shell 修改
  `ossec.conf`、`local_internal_options.conf`、`client.keys` 才算，改為規則 133773（L10），heredoc 與經 ssh 的指令不算；
  以 Edit／Write 工具改這些檔案仍是 133721（L12）。

## v1.36.3（2026-11-15）

- 繁體中文用語：介面、套件看板的提示與更新記錄中的「點擊」（中國用語）全部改為「點選」。

## v1.36.2（2026-11-15）

- 套件看板：可排序的 Vega 表格改成和看板內建資料表一樣的外觀（相同字體、14 px 字、34 px 列高且每列有分隔線、粗體表頭與深色底線、
  滑鼠所在的列反白）。

## v1.36.1（2026-11-15）

- **套件看板：專屬欄位的表格可以排序與篩選了。** 帶額外欄位的「觸發最多的規則」（jt-ai-agent）與所有 `data.*` 欄位的表格，
  原本是不能排序也不能篩選的 Vega 圖。現在點表頭就依該欄排序（再點一次反向，箭頭標示目前方向），點規則編號或欄位值就加為看板篩選。
  仍然用 Vega，因為標準表格遇到還沒有任何告警帶過的欄位會顯示錯誤，而不是空白表格。已在 OpenSearch Dashboards 2.19.6 實測。
- jt-ai-agent 看板：欄位名稱改得更清楚（執行帳號、原始帳號（sudo 前）、Cursor 登入帳號），最新告警表格不再顯示 `data.jt_ai.host`
  （代理程式名稱就是主機；展開告警時仍看得到）。

## v1.36.0（2026-11-15）

- **jt-ai-agent 1.5：瀏覽器自動化。** Claude Code 與其他代理會透過 MCP 伺服器操作瀏覽器（Claude in Chrome、Playwright MCP、
  Chrome DevTools MCP、Puppeteer MCP）。hook 現在記下動作（導覽、點選、輸入、填表、截圖、讀頁面、執行 JS、上傳、網路請求、主控台、
  分頁）、網址、分頁與元素；輸入或填寫的文字與 JavaScript 只記長度。規則：在頁面執行 JavaScript 與讀取瀏覽器的網路請求或 cookie
  （L6）、在密碼或一次性驗證碼欄位輸入（L5）、經瀏覽器上傳本機檔案（L8，也是「先讀帳密再上傳」的結尾，L13）、開啟內部或管理頁面
  （L4）之後在同一工作階段執行 JavaScript 或輸入密碼（L8）。
- **jt-ai-agent 1.5：更多行為。** 代理修改自己的 MCP 伺服器（L8）、讀取瀏覽器的 cookie 或已存密碼（L10）、網路掃描（L6）、
  挖礦程式（L10）、修改 CI/CD 流程（L5）、從 shell 截圖或讀剪貼簿（L5）、新增 git 遠端或推送到指令列上的位址（L6）；Wazuh agent
  自己的設定視為稽核本身（L12），代理以關閉所有權限確認的方式啟動 Claude Code 也和其他代理一樣會被抓到。看板多了瀏覽器動作統計。

## v1.35.2（2026-11-15）

- **jt-rustdesk 1.1.1：名稱轉存在 Ubuntu 上能啟動了。** 1.1 附的版本起不來：rsyslog 的 AppArmor 不讓它讀 `/etc/jt-rustdesk/`
  底下的名稱表（改放 `/etc/rsyslog.d/jt-rustdesk-names.json`）、沒有載入 `imfile`（轉存設定檔現在自己載入），而且副本要求 root
  擁有者，以 `syslog` 帳號執行的 rsyslog 設不了。部署步驟在 rsyslog 設定檢查印出錯誤時會停下。

## v1.35.1（2026-11-15）

- **jt-ai-agent 1.4.1：依正式機第一次執行修正盤點。** 監聽的連接埠一直對不到程序（wazuh-db 在 `sys_ports` 把欄位叫 `PID`），
  所以在網路上開放的模型服務被當成只在本機；Proxmox 主機會把非特權 LXC 容器的程序當成自己的列出，這些（使用者 100000 以上）
  現在略過；Ollama 自己的 `llama-server` 不再另外報成 llama.cpp 伺服器；認得 vLLM 的引擎程序（`VLLM::EngineCore`）。

## v1.35.0（2026-11-15）

- **jt-ai-agent 1.4：同一個工作階段內的連續行為。** 先讀帳密（私鑰、雲端與套件庫帳密、`.env`），15 分鐘內再上傳檔案或使用穿隧、
  檔案分享服務，為 level 13（133745），這是被提示注入的代理外洩資料的樣子；十分鐘內四個以上破壞性指令為 level 12（133746），
  代表失控的工作階段。另外多認得幾種穿隧服務（localhost.run、serveo、pinggy、bore、localtunnel）。
- **jt-ai-agent 1.4：盤點稽核沒有涵蓋的地方。** `jt-ai-agent-inventory.py` 在每個 manager 節點每六小時執行，讀 syscollector
  已經收集的資料（套件、執行中的程序、監聽的連接埠）與檔案完整性資料庫：不在 `ai-agent` 群組的主機上有 AI 程式代理（133751，L8）、
  在群組裡卻沒有 hook（133752，L7）、沒有 hook 機制的 Aider（133753，L5），以及本機模型服務（Ollama、llama.cpp、vLLM、LM Studio、
  LocalAI）：正在執行（133754，L3），或在非迴環位址監聽（133755，L8），因為 Ollama 與 llama.cpp 的伺服器預設沒有認證。
  每項發現只報一次、每週提醒一次，消失時再報一次。它只讀 wazuh-db，不需要連外。
- 在 `jt-alert-digest.conf` 設 `daily_groups = ai_agent`，每日摘要會多一段 AI 代理統計。

## v1.34.0（2026-11-15）

- **jt-ai-agent 1.3：支援六種 AI 程式代理。** 除了 Claude Code，hook 現在也稽核 Codex（`/etc/codex/requirements.toml`
  的受管理 hooks）、opencode（系統外掛）、Gemini CLI（系統設定 `/etc/gemini-cli/settings.json`）、Cursor（企業 hook
  `/etc/cursor/hooks.json`）與 GitHub Copilot（政策 hook `/etc/github-copilot/policy.d/`，適用 Copilot CLI 與使用 Copilot
  harness 的 VS Code 代理模式），Linux 與 macOS 都可用。各代理的工具名稱都對應成 Claude Code 的名稱，所以同一組規則涵蓋全部，
  `jt_ai.agent` 標出是哪一個。Cursor 的「執行前」hook 回答不符預期時會擋下呼叫，所以 Cursor 改在每次呼叫後立即記錄（被拒絕的也記）；
  hook 失敗時 Copilot 會拒絕呼叫，所以它的指令一律以 `exit 0` 結尾。hook 仍然永遠不會擋下任何動作。
- **jt-ai-agent：更多行為與背景資訊。** 每一行都記下實際操作的人（sudo 前的帳號、登入帳號、SSH 來源）與它所在的 git 專案與分支；
  權限請求、失敗的呼叫、子代理啟動與工作階段結束都會記錄；MCP 呼叫拆成伺服器與工具。新規則：用 curl 或 wget 上傳本機檔案、
  檔案分享與穿隧服務、原始 socket、雲端與套件庫帳密及其他代理的登入檔、`.env` 檔、持久化（cron、systemd、shell 啟動檔、
  authorized_keys）、清除歷史或記錄與關閉稽核或安全控制（L12）、帳號與權限、`--no-verify`、從公網經 SSH 驅動的工作階段、
  代理修改 VS Code 設定或其自動核准設定（CVE-2025-53773），以及以關閉確認的方式啟動 Gemini、Copilot 或 Cursor。沙箱案例 137 個。
- **jt-ai-agent 看板：** 最新告警表格直接以欄位顯示代理、主機、使用者、工具、指令與路徑，另有事件、工具、指令、專案、MCP 伺服器
  與原始帳號（sudo 前）的統計，以及以代理為欄位的「觸發最多的規則」表格。
- **來源位置地圖。** 告警帶有來源位址的 25 個套件，看板多了公網來源位址的分布地圖（Wazuh 的 GeoLocation；用 Vega 地圖，
  才能和其他 Vega 面板放在同一個看板上）與來源國家排行。
- **主動回應總覽**（「節點」分頁的「主動回應」）：列出每個節點設定的所有指令與主動回應（套件的與站台自己的），以及發現的問題
  （節點沒有定義的指令、未載入的規則、永遠不會觸發的回應、無法還原的指令卻設了 timeout、腳本不存在）、變更後是否還沒重新啟動、
  最近 1 到 168 小時的執行記錄，以及仍在封鎖中的位址。
- **jt-fail2ban 1.4：在反向代理封鎖。** `jt-waf-block` 是給 jt-waf-mgr 所管理的代理後方服務用的選用 fail2ban 動作：封鎖會送到
  jt-waf-mgr 的暫時 IP 封鎖 API，寫進代理的 nginx 拒絕清單，也就是攻擊流量真正抵達的地方。私有位址與文件用位址永遠不送出；
  API 權杖從只有 root 可讀的檔案讀取。規則 131074-131077 回報封鎖、解除與失敗。
- **jt-modsecurity 1.3：** jt-waf-mgr 稽核記錄的解碼器與規則（133560-133596）：完整性檢查失敗、未經其變更流程的修改、
  登入失敗與帳號鎖定、API 權杖、被拒絕或失敗的操作、簽章驗證失敗的 Core Rule Set 版本，以及它的暫時 IP 封鎖。
- **jt-nextcloud 1.3：** LDAP 帳號的 UUID 旁邊顯示使用者名稱（轉存程式加上每個使用者的顯示名稱，在 Nextcloud 主機上以
  `occ user:list` 讀取）。
- **jt-rustdesk 1.1：** RustDesk ID 旁邊顯示主機名稱（來自名稱檔或 hbbs 的備註欄；只讀行尾，用戶端無法注入名稱）。
- **jt-zimbra 3.8／jt-portable-detect 3.6：** 暫存目錄裡出現可執行檔的規則（100807、100809、100810）原本對所有 agent 生效，
  本來就不該放在 Zimbra 套件裡，現在改為 jt-portable-detect 的 906215、906214、906234。更新 jt-zimbra 之前先安裝
  jt-portable-detect 3.6。
- 套件沙箱可以檢查解碼出來的欄位（`expect_fields`）。

## v1.33.2（2026-11-11）

- **所有下拉清單改用本站自己的清單。** 瀏覽器原生的選單換成和代理程式篩選器同一套樣式（深色與淺色主題，
  目前的選項前有勾號）。原本的 `<select>` 留在原位，所以值、版面與變更事件都不變；滑鼠、觸控與鍵盤
  （方向鍵、Enter、Esc、首字跳選）都會打開並操作新清單，之後動態產生的下拉清單也一樣。
- **同時只開一個選單。** 打開語言、主題、匯出、篩選或任何下拉選單時，其他選單會自動關閉（原本開了主題選單，
  語言選單仍留著）。
- **CDB 清單顯示項目數。** 直接在 manager 的磁碟上數清單檔的行數（Wazuh API 沒有數量，`/lists` 又會傳回
  每一筆），依檔案大小與修改時間快取，並在表格顯示之後才補上，所以百萬筆的清單也不會拖慢這一頁。
- 四個按鈕補上原本缺少的圖示（「匯入所有看板」的匯入、前往節點管理、群組檔案的檢視、一個關閉）；
  新測試會找出沒有圖示的文字按鈕。
- **Wazuh 5.x（beta）的基礎。** 代理程式清單可在 5.x 使用（5.x 的 API 不接受兩個 4.x 才有的欄位，現在會
  拿掉後重問一次）。5.x 的規則套件以 Sigma 規則加上偵測器與 Alerting 監控，放在 indexer 的 Content Manager
  執行；這一版附上後端（`/api/packs5`：目錄、狀態、安裝、移除）與七個移植好的套件（fail2ban、zenarmor、
  librenms、proxmox、pbs、synology、adguard），以 Wazuh 5.0.0-rc2 測試。5.x 的規則套件分頁會在之後的版本提供。
  `install.sh` 現在會一併下載 `lib/pack5.py` 與 `packs5-base/`。

## v1.33.1（2026-11-09）

- **jt-modsecurity 1.2：常見應用程式的排除設定。** 新增網頁伺服器用的
  `agent/jt-modsecurity-app-exclusions.conf`（隨 `modsecurity` agent 群組發送），收錄在 CRS 4 後面實際遇到的
  誤判，每一項都縮到一個路徑加一條規則或一個參數。Zimbra 網頁版：以 JSON 送出的 SOAP 改用 JSON 解析；
  使用者自己撰寫內容的寫入端點（SaveDraft、SendMsg、行事曆、工作、聯絡人、簽名、篩選規則、偏好設定）只計分、
  不阻擋——一封一般的 HTML 草稿得到 35 分，被以「CSFE_SVC_ERROR 403」拒絕；REST 的 `/home/` 路徑。
  Exchange ActiveSync 的 WBXML 內容類型（只限它的路徑，而且不會讓 CRS 預設的清單失效）。Zulip 訊息內容、
  Nextcloud 的工作處理輪詢、Keycloak 的 `redirect_uri`、Cloudflare 的 `/cdn-cgi/rum`、MCP 用戶端的
  `toolUseId` 參數名稱。新增一個部署步驟說明要放在哪裡。單獨測試（engine On、沒有站台排除）21 個案例：
  每一項排除都有需要，其他路徑的路徑穿越、腳本注入與錯誤內容類型仍會被擋。
- 以 Wazuh 4.14.10 驗證（套件發版關卡：全新安裝、升級、叢集，案例全數通過）。

## v1.33.0（2026-11-06）

- **新套件 jt-ai-agent 1.0（規則 133700-133799）：AI 程式代理的稽核記錄。** Claude Code 的 hook
  （`agent/jt-ai-agent-hook.py`，PreToolUse 與 SessionStart）把每一次工具呼叫寫成一行 JSON 到
  `/var/log/jt-ai-agent/actions.log`：誰（作業系統帳號、工作階段、子代理）、在哪裡（主機、工作目錄、
  權限模式）、做了什麼（shell 指令、檔案路徑、網頁讀取的網址、SSH 目的地）。不記錄檔案內容、指令輸出
  與提示詞；指令裡的密碼、token、金鑰在寫入前就換成 `***`（以 7 萬 2 千個真實代理指令驗證）。hook 永遠
  不會擋下或改變呼叫。每個指令、檔案變更、網頁讀取、MCP 呼叫、子代理與工作階段都以 level 3 保存；破壞性
  指令 level 10（經 SSH 送到別台時 level 12）、讀取私鑰或帳密檔 level 9、下載後直接執行 level 8、代理修改
  自己的權限或 hook level 10、關閉所有權限確認的工作階段 level 8、竄改稽核本身（記錄檔、hook、managed
  settings、`disableAllHooks`）level 12，也由檔案完整性監看。以 `/etc/claude-code/managed-settings.json`
  強制啟用。沙箱 54 個案例。
- **新套件 jt-rustdesk 1.0（規則 133600-133699）：RustDesk 伺服器（hbbs／hbbr）。** 中繼連線與短時間
  大量中繼、沒有伺服器金鑰的中繼請求（公開位址 level 5、重複時 level 10）、用戶端註冊依來源分級：私有位址、
  本國公開位址（level 3）或國外（level 7，15 分鐘內 5 次 level 10）；本國位址清單由 `jt-rustdesk-geo.py`
  從區域網際網路註冊機構的分配統計產生（預設台灣，`etc/jt-packs/jt-rustdesk.conf`）。解碼器讀的是伺服器
  自己的記錄格式，已經在收記錄的主機不必改設定。
- **jt-zimbra 3.7：異常的對外寄信（133360-133368）。** amavis 標記為本地送出的每一封外寄信都以 level 3
  記錄（寄件人、第一個收件人、大小）；同一帳號 10 分鐘內 20 封為 level 10、再一輪為 level 12；一封信 20 個
  以上收件人 level 8、50 個以上 level 10；10 MB 以上的信 level 5、同一帳號 10 分鐘內三封 level 10；10 分鐘內
  被外部伺服器退回 20 封 level 10。門檻依兩個月的實際郵件訂定。另外修正：Zimbra 10 的 after-queue 來源
  `ORIGINATING_POST` 原本解不出來，其中被攔下的外寄病毒與垃圾信不會告警，本地送出的中毒信還可能被當成外來信。
- **jt-alert-digest 1.15：daily_groups。** 在 `etc/jt-packs/jt-alert-digest.conf` 設
  `daily_groups = modsecurity`，每日摘要就會替該規則群組多列一段，不論告警等級：各規則的告警數、最常見的
  來源與目標，以及其中有多少來自內網。用在 WAF 上，就是每天一份摘要，而不是每次攻擊一則通知。沒有這個設定時，
  摘要和以前相同。
- **套件看板：每個數字一張卡片**（全部 33 個套件）。說明獨立一整列；全部告警、等級 7–11、等級 12 以上各是
  一張卡片，數字放大並隨卡片縮放，點選照樣能篩選，旁邊是等級分布。要看到新版面，請重新匯入看板（「規則套件」
  分頁 →「匯入所有看板」）。
- **匯入所有看板：** 匯入時鎖住表單，進度清單自動捲到最新一行，憑證選項與覆蓋說明的文字改得更清楚。

## v1.32.3 (2026-11-01)

- **jt-nextcloud 1.2.5：Nextcloud 告警會進 Wazuh Dashboard。** Nextcloud 稽核記錄的每一行（以及 nextcloud.log 的部分行）
  都帶 `"data":{"app":...}` 物件。Wazuh 解成 `data.data`，而 Wazuh 告警索引範本把它定義為 keyword，所以 indexer
  拒收每一筆這類告警（「failed to parse field [data.data]」）：一台 manager 一週 22,779 筆。這些告警在 alerts.json 與
  通知信裡，Dashboard 卻沒有。改索引會動到 Wazuh 自己的索引，所以本套件不這樣做，而是在 Nextcloud 主機新增 rsyslog
  轉存（`agent/jt-nextcloud-relay.conf`）：把兩個記錄複製到 `/var/log/jt-nextcloud/`，只把這個鍵改名為 `context`
  （純文字取代，不可能比對到 JSON 字串內的文字），群組改讀副本。**請先在每台 Nextcloud 主機設好轉存，再更新套件**
  （新的部署步驟 4），否則該主機在完成前不會送出任何 Nextcloud 記錄。rsyslog 停止時，cron 檢查
  （`jt-nextcloud-relay-check.sh`）會在副本寫入一行：規則 131786，level 10，會寄信。沒有任何規則用到 `data.data`；
  180 個案例在 Wazuh 4.14.9 全部通過，原有案例改為轉存後的格式。
- **jt-nextcloud：選用的「帳號名稱」步驟補上 worker 指令。** 叢集中每個節點以自己的名稱檔寄送，但原本的步驟只用文字說
  「把腳本、排程、設定檔與密碼檔複製到每台 worker」，現在列出 `scp` 與 `ssh` 指令（發版關卡的叢集情境發現）。

## v1.32.2 (2026-11-01)

- **套件看板：告警數可點選，版面重新調整**（31 個套件）。告警數面板的三個數字（全部、等級 7–11、等級 12 以上）
  現在可以點選：點下去會把該條件加成整個看板的篩選，並顯示易讀的名稱。面板改用 Vega（Vega-Lite 無法在點選時呼叫
  `opensearchDashboardsAddFilter`）。第一排改為三格等寬並加高，長的套件說明不再被切掉；「觸發最多的規則」表格把寬度
  留給說明欄（規則 90px、告警 100px、等級 70px，透過表格儲存的欄寬設定），代理程式表格變窄。已在
  OpenSearch Dashboards 2.19.6（Wazuh 4.14.9 的 dashboard）實測：欄寬生效、點選加入篩選、所有面板跟著篩選。
  到「規則套件」分頁重新匯入即可取得。
- **jt-nextcloud 1.2.4**：Nextcloud app 的「已淘汰 API」通知（例如 Assistant app 的通知處理程式在每次查詢通知時都寫一筆，
  一台伺服器一週 21,256 筆 L3）降為 level 2（131785）。

## v1.32.1 (2026-11-01)

- **「匯入所有看板」顯示進度。** 對話框改成每個套件送一個請求，顯示進度條、目前匯入的套件
  （「正在匯入 jt-web（5／31）」）並逐一列出結果。位址錯誤、帳密被拒或沒有 `wazuh-alerts-*` 索引樣式時
  在第一個套件就停止（單一套件的匯入路由以 `scope: login` 標示這類錯誤）；單一套件失敗不影響其他套件；
  按「關閉」會中止。密碼只留在瀏覽器的這個函式內，結束時清除。
- **jt-modsecurity 1.1.1**：規則 133527（libmodsecurity3／nginx 有待更新）改為寄信。ModSecurity 主機的 nginx
  通常被鎖定版本，這則通知是得知 nginx 安全更新的管道。

## v1.32.0 (2026-11-01)

- **jt-modsecurity 1.1：Core Rule Set 會自己保持最新。** `agent/jt-crs-update.py` 每天在網站伺服器上執行：
  取目前主版本中最新、已發布滿 7 天的 CRS 版本，只有 `.asc` 是 CRS 發行金鑰（固定主金鑰指紋，金鑰隨套件附上）
  的有效簽章才套用；解開在現有版本旁邊、切換 `crs` 符號連結、執行 `nginx -t`、reload 並檢查 error log，
  任何一步失敗就換回原本的版本。壓縮檔內有越界路徑、內含其他版本或簽章不對時一律拒絕。新的主版本與
  待更新的 libmodsecurity3／nginx 只回報、不安裝。規則 133520-133528 為結果分級（簽章失敗 L12、
  nginx 不接受或 14 天沒有成功檢查 L10）。套件新增 agent 群組 `modsecurity`，帶有記錄收集設定與更新程式。

## v1.31.0 (2026-10-31)

- **新套件 jt-modsecurity 1.0（規則 133500-133599）：ModSecurity v3 的 JSON 稽核記錄。**
  只記錄模式下的 WAF 在 Wazuh 完全看不到（nginx 連接器把警告寫在 info 等級，內建規則只看得到
  被阻擋的請求）。套件讀稽核記錄：收集時加上 `jt-modsecurity: ` 前置字串，讓用戶端位址成為 srcip
  （取自物件開頭，請求無法偽造），回報的是 Core Rule Set 的判定而不是每一條命中：
  公開位址超過異常分數門檻（level 6）、命令／PHP／Java 注入送到了應用程式（level 8）、
  內部位址（level 4）、被阻擋的請求（level 5）、洩漏資訊的回應（959100，level 5）、
  請求本體錯誤（level 4），以及同一位址兩分鐘內重複（level 10）。未達門檻的記錄停在 level 0
  的基底規則。14 個案例取自去識別化的真實記錄，包含試圖在網址裡塞第二個 client_ip 的請求。
- **jt-alert-digest 1.14.1**：Zulip 的記錄行自 1.13 起一直寫「as 0 messages」，但訊息其實都有送達
  （則數是在送出佇列清空之後才計算的）。

## v1.30.0（2026-10-31）

- **jt-alert-digest 1.14：以帳號名稱取代 ID。** Nextcloud 接 LDAP 時以內部 ID（目錄的 entryUUID）記錄使用者，Windows 事件有時只寫帳號的 SID。
  新增選用的名稱對照表（`jt-alert-digest-names` 與 `jt-alert-digest-names.d/` 內的檔案，每行 `id: 名稱`，root 擁有、其他人不可寫），
  所有通知管道都會把這類值顯示成「名稱（3094106c…）」或「名稱（…-1104）」。只取代完整的值與獨立的 UUID／SID，名稱與其他告警文字
  一樣跳脫，檔案路徑與原始記錄保留 ID，webhook 新增 `account_name` 並保留原值；沒有對照表時輸出與先前逐位元相同。
- **jt-nextcloud 1.2.3：`jt-nextcloud-names.py`** 每天從 Nextcloud 的使用者管理 API（每個 ID 的顯示名稱與 email）產生上述對照表，
  使用存放在 root 專屬檔案中的管理員應用程式密碼。執行失敗時保留先前的對照表；規則 131783（更新失敗，level 5）、131784（3 天未更新，
  level 7）。沒有設定檔時不做任何事。

## v1.29.0（2026-10-30）

- **套件看板分成中文版與英文版。** 每個套件附 `<id>.ndjson`（英文）與 `<id>.zh-TW.ndjson`（中文），不再是每個標籤都同時寫兩種語言的
  單一看板。從工具匯入時依介面語言選擇（日文介面使用英文版）；兩版的物件 ID 相同，改用另一種語言匯入會原地取代。
- **告警數依意義上色：** 全部告警為藍色；等級 7–11 有告警時為琥珀色、等級 12 以上有告警時為紅色，沒有告警時為綠色。
  已在 OpenSearch Dashboards 2.19.6 驗證。

## v1.28.0（2026-10-30）

- **一次匯入所有看板。** 「規則套件」分頁新增「匯入所有看板」按鈕：輸入一次 dashboard 帳密，就匯入所有已安裝套件的看板，
  逐一回報每個套件的結果，並提供看板清單的連結。再次匯入同樣是原地取代。
- 淺色主題：標題區改為淡藍漸層，四個數字各有自己的底色（總數藍、已連線綠、已離線紅、等待中琥珀），標題區按鈕也加上色塊。
  所有文字與底色的對比都在 4.5 以上；深色主題不變。

## v1.27.0（2026-10-30）

- **每個套件都附 Wazuh 看板。** 30 個套件都附有 `dashboards/<id>.ndjson`：告警數、各等級趨勢、最常觸發的規則、代理程式、
  來源位址與帳號、套件專屬欄位與最新告警，只看該套件自己的規則編號（rule.id 是 keyword，一般的範圍寫法會連 10051 這種編號
  也算進去；篩選條件精確對應數值範圍）。可在套件視窗匯入（使用 dashboard 使用者而不是 Wazuh API 帳號；開啟多租戶時寫入 global
  tenant；密碼不會被儲存），或下載檔案後在 Dashboards Management → Saved objects 匯入。再次匯入會原地取代，「移除」會刪除。
  已在 Wazuh 4.14.9 使用的 OpenSearch Dashboards 2.19.6 上驗證：30 個都能無錯誤匯入，空資料與以測試案例產生的 2.9 萬筆告警下
  所有面板都沒有錯誤。`tools/build_pack_dashboards.py` 重新產生；檔案過期時測試會失敗。

## v1.26.0（2026-10-29）

- **新套件 jt-sharetech 1.0：ShareTech（眾至）NU 系列防火牆**（CEF syslog：防火牆防護、IPS、WAF、門檻、應用程式控管、
  管理者登入、設定變更、SSL VPN）。以站台 2025 年的規則與真實 NU-8700C 記錄為基礎，並修正讓它們安靜失效的問題：WAF 類別規則比對
  不存在的欄位；所有防火牆防護記錄都被 Wazuh 內建的 firewalld 規則接走（程式名稱 FirewallDefense 開頭剛好是「Firewalld」）；
  每筆 IPS 的 EventLevel 都是 20，所以所有 IPS 都是 level 10；WAF 的客戶端位址在 cs3 而不是 src=。等級改依流量方向決定；
  登入時把帳號輸入成「x outcome=Success」會被當成記錄注入回報，不會讓失敗變成功。沿用原檔名、解碼器名稱與規則編號，安裝時原位取代舊檔。
- **jt-linux-integrity 1.0.1：** syslog 中的 lynis 稽核報告（「Logging failed login attempts」「authentication errors」）
  不再被 2501 當成登入失敗。
- **所有套件的部署說明重寫**為依序、簡短的步驟，必要步驟都附檢查方式；背景說明移到說明欄。修正了數處錯誤（例如群組指派沒有 -q，
  貼上時會被 agent_groups 的確認提示取消）。需要連外的套件新增「管理端（或主機）無法連外時」的步驟，離線安裝頁也新增各套件需求一覽表。
- **不會被套件更新洗掉的站台選項：** /var/ossec/etc/jt-packs/<套件>.cron.local（「<腳本>: <選項>」、NAME=value）會在工具每次寫入排程時套用，
  不必再改那個每次更新都會被重寫的檔案。套件視窗的「重寫排程」按鈕可立即套用。
- **CDB 清單分頁在有大型清單的 manager 上顯示沒有清單**：它向 API 要了每份清單的內容，請求逾時，失敗又被顯示成「沒有清單」。
  現在只讀檔名，清單與解碼器分頁的 API 失敗也會顯示出來。解碼器會顯示父項，並可開啟包含定義的詳細資訊。
- 淺色主題的黃色按鈕改為較亮的底色與更深的文字。約 40 個在中文與日文介面仍是英文的字串已翻譯，並新增瀏覽器旅程檢查兩種語言的所有套件視窗。

## v1.25.1（2026-10-28）

- **jt-alert-digest 1.13.1：以真實 Mattermost 伺服器與各平台公開的格式實測，修正新管道的兩個問題。** Mattermost 的 incoming
  webhook 相容 Slack 語法：伺服器收到後會自己把告警文字中的 `<!channel>`、`<!here>`、`<!all>` 變成真正的提及，發生在摘要跳脫
  之後，所以能在記錄行裡塞字的攻擊者可以通知整個頻道。現在不會有任何 `<` 送到 Mattermost。Slack 的標題可能比上限 150 多兩個
  字元（縮短時省略號加在上限之外），Slack 會因此拒收整則訊息，標題長的告警永遠到不了 Slack。
- 各管道目前的驗證方式：Mattermost 以真實伺服器端到端測試；Teams 卡片以 Microsoft 的 Adaptive Card schema 驗證；Slack、
  Discord、Telegram、LINE 依各平台文件的限制逐項檢查。Teams、Slack、Discord、Telegram、LINE 尚未實際發到真正的服務：設定
  之後請先執行一次 `--test <管道>`。

## v1.25.0（2026-10-28）

- **jt-alert-digest 1.13：新增七個通知管道。** 除了郵件與 Zulip，摘要還能發到 Microsoft Teams（Workflows webhook，
  Adaptive Card）、Telegram（bot）、Slack 與 Mattermost（incoming webhook）、Discord（頻道 webhook，每組一個依等級上色的
  embed）、LINE（Messaging API push），以及通用 webhook（有文件的 JSON，可選 HMAC-SHA256 簽章，給 SOAR、工單系統或腳本）。
  每個管道只由自己的設定啟用，各有自己的讀取位置、重複壓制與待送匣，一個管道中斷不會讓其他管道的訊息遺失或重複，並各自回報
  故障（規則 131131-131196）。每個管道可用 `<名稱>_level` 設自己的門檻，例如手機頻道只收 level 14。告警文字可能受攻擊者影響，
  所以每個管道都依平台會解讀的語法跳脫（組不出 @channel、提及或連結）；webhook 網址、token 與金鑰只從 root 擁有、權限 600 的
  檔案讀取且不經符號連結，本版起郵件密碼與 Zulip 金鑰檔也一樣。LINE 的 push 依收件人計入每月額度，所以每次執行最多送一個請求。
- 發版關卡：依賴相鄰套件的案例，在 `--only` 沒有安裝那個套件時兩種結果都接受，不再判為失敗。
- **jt-zimbra 3.6：Zimbra 伺服器的組態評估。** 新的 SCA 政策隨 zimbra agent 群組派送，檢查決定 web shell 能不能落地、存活、
  提權的設定：網頁應用程式目錄沒有全域可寫、public 與 lib/ext 設為不可變、auditd 執行中（沒有它，檔案完整性監控會靜靜地失去
  「誰寫的」）、管理埠 7071 與信箱埠 8443 不監聽所有介面、已安裝 pax（CVE-2022-41352）、zimbra 帳號沒有不受限的 sudo、/tmp 以
  noexec 掛載。它取代一份站台自製的政策，那份的 sudo 檢查把 Zimbra 原廠規則當成違規、web shell 檢查會在每次升級誤報。多數檢查
  要執行指令，而 agent 只在 sca.remote_commands=1 時才執行 manager 派送的政策中的指令：沒設定時這些檢查被跳過、報告卻看起來
  完整，舊政策就是這樣。部署說明要求只在 Zimbra 主機設定。已在 Zimbra 10.1.20 與 10.1.21 的 agent 上實測，九項全部與主機實際
  狀態相符。
- 新增測試涵蓋所有套件附帶的 SCA 政策：可以解析、檢查編號不重複且在套件的編號範圍內、內容為英文。

## v1.24.0（2026-10-28）

這一版的問題來自兩件事：照客戶的方式在一套乾淨的三節點叢集上安裝全部套件，以及新的發版關卡在拋棄式 manager 上做同樣的事。

- **在叢集上安裝不再回報不存在的成功。** 列出叢集節點的 API 呼叫失敗時（API 帳號沒有讀取叢集的權限，或 API 暫時連不上），
  工具會退回成單一個「manager」，跳過所有 worker 並回報安裝成功；測試叢集的每台 worker 因此有 50 條規則因清單沒宣告而被忽略。
  現在會讀本機 ossec.conf：叢集有開時也詢問叢集服務（cluster_control -l），兩者都列不出節點就停下來報錯。啟用主動回應有同樣的
  缺陷，一併修正。
- **重新載入規則集後，確認每個節點的 analysisd 仍在執行。** 一台 4.14.7 worker 在熱重載時 analysisd 當掉（segfault），而重載
  請求已被接受，沒有任何訊息說這個節點已停止分析事件。現在重載 5 秒後讀取每個節點的服務狀態，analysisd 沒在執行的節點列為失敗。
- **沒有寫入的排程不再回報為已排程。** 官方 wazuh-manager 容器映像沒有 /etc/cron.d：安裝結果說「已排程」，威脅清單卻從此安靜地
  不再更新。現在會說明哪些沒有排程，並附上要加的 crontab 行。在叢集上，安裝與更新結果會點名還需要手動補上腳本與排程的節點
  （叢集不會複製）。
- **套件發版關卡**（tools/pack_gate.py）：用工具自己的路由在乾淨的 4.12.0、4.13.1、4.14 manager 上安裝全部套件、從上一版更新、
  照部署說明設定 master 與 worker，再重放所有測試案例；見 TEST-PLAN 第 6b 層。它找到：
  - jt-docker 1.1：裝了 jt-linux-integrity 時，Docker API 開在 TCP 的 level 12 告警永遠不會出現（被等級較高的同層規則搶走）；
    docker 規則也能在 4.14 以前使用（內建規則在舊版比對 docker.status）。
  - jt-nextcloud 1.2.2：12 項偵測（刪除、改名、勒索軟體副檔名、連結數量）在 4.14 以前從未命中，因為舊版 JSON 解碼器不會對應 user。
  - jt-portable-detect 3.5.1、jt-container-vuln 1.0.1：各修正一條在舊版 manager 或與相鄰套件同時安裝時出錯的規則。
    jt-vc-portal 1.2.1 註明其 docker 規則需要 4.14。

## v1.23.2（2026-10-26）

- **jt-opnsense 1.2.2：每日 pkg audit 告警直接列出有弱點的套件。** 規則 131578 原本只寫「N 個問題、M 個套件」，要知道是
  哪些套件得登入防火牆查。agent 群組的指令現在把 pkg 的報告整理成一行（logcollector 透過 /bin/sh 執行指令），告警內容變成
  「N 個問題、M 個套件：openvpn-2.7.7; openssl35-3.5.9（C 個 CVE）」，仍是每台防火牆每天一則。拿掉了「OPNsense:」前置字串，因為
  pfSense 也可以使用同一個指令與規則。仍在舊指令的 agent 照舊解碼。沙箱工具現在可以檢查描述文字裡的子字串。

## v1.23.1（2026-10-26）

- **jt-runtime-vuln 1.1：OpenVPN 版本。** OpenVPN 在 2026 年幾乎每個 2.6 與 2.7 版本都修了 CVE，其中包括憑證主旨夾帶 NUL 字元
  的身分驗證繞過（CVE-2026-84790，2.7.8 修正），而防火牆發行版自己打包的版本常常落後。版本檢查現在會把 OpenVPN（FreeBSD、
  OPNsense、pfSense 套件與 Windows 安裝）與 GitHub 上同分支的最新版、community.openvpn.net 的支援分支比對：伺服器或防火牆
  落後於說明中列有 CVE 的版本為 level 12 並寄出（133233，附上之後修正的 CVE），已停止維護的分支為 level 12（133234），
  桌機為 level 7，發行版套件只回報一次。防火牆會註明修正要等韌體更新。

## v1.23.0（2026-10-26）

- **jt-zimbra 3.5：基準清單過期現在會發告警。** jt-zimbra 把不在原廠檔案基準清單中的 jar 或 JSP 的任何變動都視為可能的
  web shell（100802，level 14）。Zimbra 每次升級都會改掉帶版本號的 jar 檔名，基準清單停在上一版時，每個例行的權限變動都會
  變成 level 14，真正的 web shell 反而藏在雜訊裡。實際案例：一台伺服器跑 10.1.21 八週，基準清單仍是 10.1.20。新增管理端
  檢查，叢集每個節點每六小時比對各 agent 的 Zimbra 版本（來自套件清單）與基準清單涵蓋的版本：未涵蓋為 level 10 並寄信
  （133301），每週提醒；補上後為 level 3。新的產生程式 jt-zimbra-baseline.sh 改由套件資料庫產生清單，而不是掃描磁碟上的檔案，
  排除未通過套件驗證的檔案並寫入版本標記，所以產生清單當下若有 web shell，不會被當成原廠檔案。
- **套件可以宣告第二段規則編號。** rule_id_range 可以是多段範圍的清單；jt-zimbra 使用 100800-100999 與 133300-133399。
  preflight 會檢查每條規則都在宣告的範圍內、各範圍不重疊。
- **jt-alert-digest 1.12.1** 把 jt-runtime-vuln 與新的基準清單告警歸到它所指的主機底下。

## v1.22.3（2026-10-25）

- **jt-php 1.3.1：更正。** 組態評估與 v1.21.1 的說明把 CVE-2026-115560 標為 CVSS 9.2，但 php.net 並未公布評分：10/23 的公告
  說這個問題需要少見的設定組合（session.serialize_handler 設成 php_binary 或 php_serialize，並在 session_start() 前以
  ini_set() 改成 php，且上傳進度開著），完整公告隨下一版發布。已拿掉分數；暫時解法必須寫在 php.ini 或 FPM pool，
  ini_set() 與 .user.ini 都太晚。

## v1.22.2（2026-10-25）

- **jt-php 1.3、jt-librenms 1.2.2：什麼都沒記錄的檔案完整性設定。** 兩個 agent 群組分別用 restrict="\.ini$|\.conf$"
  與 restrict="\.php$" 限定目錄。restrict 的比對方式與 sregex ignore 相同，只有 ^ $ | ! 是特殊字元，反斜線是字面字元，
  所以從來沒有記錄到任何檔案（4.14.9 實測：/opt/librenms/html 與 /etc/php 都是 0 筆）。更糟的是，php 群組另外列出
  /etc/php，讓該目錄脫離較大範圍的 /etc 監控，裝了套件反而比沒裝時更少監控 php.ini 與 FPM pool。現改為 ".ini$|.conf$"
  與 ".php$"，並新增測試，任何 restrict 出現反斜線或括號都會被擋下。

## v1.22.1（2026-10-25）

- **jt-malware-hash 1.7：不需要 key 的雜湊來源。** abuse.ch 自 2026-10-22 起停止提供不需 key 的 MalwareBazaar 與 ThreatFox
  匯出（HTTP 410），更新程式此後每次都失敗卻沒人發現：失敗告警只有 level 5，停更告警要 72 小時才出現。現在沒有
  Auth-Key 時改讀 Neo23x0 signature-base（Detection Rule License 1.1）、CIRCL OSINT MISP feed（增量讀取，只取 to_ids
  的 SHA256）與 LOLDrivers，預設啟用，並以只增不減的方式併入現有清單，所以由 MalwareBazaar 建立的清單保留原有雜湊。
  abuse.ch 只在有 key 時使用（各 key 專屬的 v2 網址），key 也只送往 abuse.ch。410 視為拒絕。清單的時間只在確實讀到
  來源時才更新；清單停更（預設 36 小時，原為 72）與被拒絕現在都會寄信。新增 20 項測試。

## v1.22.0（2026-10-24）

- **在網站入口直接封鎖（選用）：jt-web 1.1、jt-php 1.2。** 新增兩支主動回應腳本。jt-nginx-deny（在網頁主機上，只用
  Python 標準函式庫）維護 http 層的 nginx deny 清單，不必改任何網站的設定；nginx 在 realip 之後才比對位址，所以經
  Cloudflare 的網站封鎖的是訪客的真實位址。每次變更先跑 nginx -t，失敗就把清單還原到位元組相同。jt-cloudflare-block
  （在 manager 上，API token 不放在網頁主機）建立帶有自己註記的 Cloudflare IP Access Rule，也只會刪除這些規則。兩者
  都拒絕私有、保留、Cloudflare 位址與允許清單內的位址，允許清單解析失敗就完全停止封鎖。提供的回應：真的回了內容的
  敏感檔、已知漏洞端點探測、掃描工具（jt-web）與 PHP-CGI 參數注入（jt-php），逾時一律 24 小時。新規則 133050（L10，
  封鎖或解除失敗）與 133051（L7，告警來源是 Cloudflare 位址，代表該網站沒有還原用戶端位址）。沒有啟用回應就不會封鎖
  任何位址。新增 66 項測試；已對 nginx 1.30.5 實際跑過一輪。

## v1.21.1（2026-10-24）

- **jt-php 1.1：CVE-2026-115560。** 2026-10-23 php.net 公布第二個 session 遠端執行漏洞（CVSS 9.2），10/21 的版本沒有
  修到：session 上傳進度開著（預設如此）時，應用程式在執行時改變 session.serialize_handler 就可能被執行攻擊者的程式碼。
  暫時解法是 session.upload_progress.enabled = 0。php agent 群組現在會派送組態評估政策，每種目錄結構一份（Debian 與
  Ubuntu、RHEL、FreeBSD），在每台主機回報這個功能是否已關閉，以及 serialize handler 是否為 php_binary 或
  php_serialize；檢查失敗會觸發內建的 SCA 告警。部署說明新增一步，附上指令。已在拋棄式 manager 中於套用暫時解法前後實測。

## v1.21.0（2026-10-23）

- **新套件 jt-runtime-vuln 1.0（133200-133299）：Wazuh 評得太低或根本不告警的弱點，以及 Node.js／Python 版本。**
  Wazuh 的弱點告警只依 CVSS 嚴重度分級：列在 CISA 已知遭利用弱點目錄（KEV）中的 CVE 若評為 High 只有 level 10、
  不會寄出；弱點資料還沒評分（「-」）的不符合任何規則，完全不產生告警。某台 manager 上這類有 43 台 agent、2,265 個
  CVE，包括 2026-10-21 PHP 的兩個遠端執行漏洞。現在所有 KEV 弱點一律 level 12 並寄出（清單 jt-kev，由
  jt-kev-update.py 每天從 CISA 更新），未評分的為 level 7。管理端檢查每六小時在叢集每個節點執行，把每台 agent 的
  Node.js 與 nodejs.org 的發行索引（每個版本標示是否為安全性版本）、Python 與 python.org 的發行週期（只收安全修正的
  分支）比對，發布隔天就回報，不必等 CVE 資料：Node.js 在 2026-10-21 的安全性更新修了十個 CVE，隔天弱點資料裡一個都
  沒有。伺服器上的 Node.js 少了安全性版本或位於已停止支援的分支為 level 12 並寄出，Python 為 level 10，桌機為
  level 7；發行版套件只回報一次。以 pip 安裝且低於移除外洩 emSign CA 版本的 certifi、pip、uv、sigstore 為 level 10
  並寄出。Node.js segfault 為 level 10，10 分鐘內 3 次為 level 12。

## v1.20.4（2026-10-23）

- **certifi 2026.10.19。** 內附的 certifi 拿掉「emSign ECC Root CA - G3」：其下的中繼憑證金鑰外洩，可替任何網域簽發
  憑證（2026 年 10 月）。requirements.txt 現在要求 certifi 2026.10.19 以上，所以新安裝與離線安裝包都會拿到新版。介面
  連的是本機 Wazuh API，但只要開啟憑證檢查又沒指定 CA 檔，requests 就會用 certifi。作業系統的 ca-certificates 也請
  一併更新：Ubuntu 20260816ubuntu0.x 與 Debian 13 的 20250419+deb13u1 都已移除同一張根憑證。

## v1.20.3（2026-10-22）

- **淺色主題改得更柔和。** 頁面改為偏冷的灰、面板改為米白而不是純白，表格、統計方塊與程式碼區再深一階，長時間看比較
  不累；不再有大面積的純白。動作按鈕恢復實心色塊，各自保留原本的顏色，但改用較深的色調配白字（黃色維持深色字）；
  停用的按鈕為同色系淺底配灰字。所有組合對比都至少 4.5:1，並有測試檢查。同一列工具列的控制項在兩種主題都統一為
  36 px 高；原本「註冊代理程式」按鈕比旁邊的控制項矮一截。

## v1.20.2（2026-10-22）

- **淺色主題第二版。** 更素淨、更好讀：中性灰底配白色有框面板；只用一種藍色強調；次要按鈕改為外框樣式加彩色文字
  （群組分頁每列不再是八個實心色塊），只有工具列或對話框的主要動作用實心色；「登入」按鈕為深藍底白字；狀態標籤改為
  淺色底深色字；分頁改為文字加底線；表頭為灰色；停用的按鈕改為灰色而不是半透明。所有改過的文字／底色組合對比都至少
  4.5:1，並有測試逐一檢查。深色主題不變。語言與主題選單的下拉箭頭改為較大的圖示，取代 9 像素的文字三角形。
- **jt-php 1.0.2：** macOS 工作站上的 PHP（Homebrew、MAMP）視為開發工具：版本落後或分支不受支援時為 level 7，不是 level 12。

## v1.20.1（2026-10-22）

- **jt-php 1.0.1：版本告警現在會出現在主控台。** 1.0 把每筆結果以「agent 送來的事件」形式（「[id] (名稱) ip->jt-php」）
  寫進 analysisd 的佇列；沒有 agent 的測試 manager 會接受，但只要有任何 agent 已登記，analysisd 就會丟掉這類事件，
  所以在實際的 manager 上第一次執行沒有產生任何告警。現在事件屬於 manager 自己，每則描述都以主機名稱開頭，
  **jt-alert-digest 1.12** 也會把這些告警歸在它們所指的主機底下。

## v1.20.0（2026-10-22）

- **新套件 jt-php 1.0（133100-133199）。** 2026-10-21 php.net 修正了 PHP 處理請求時兩個不需登入就能遠端執行程式碼
  的漏洞（CVE-2026-109618／109619，CVSS 9.2）；過了一天，Wazuh 的弱點資料仍然沒有收錄。管理端的腳本每六小時在叢集
  每個節點執行，把 syscollector 在每台 agent 找到的 PHP 與 php.net 的發行清單比對，並歸屬到該 agent 回報：少了受支援
  分支的安全性版本，或所在分支 php.net 已不再修補，為 level 12 並寄出，每週提醒，出現更新的版本時再次回報，更新後回報
  已修補。沿用 php.net 版本號的套件（deb.sury.org、Remi、FreeBSD、Alpine、Homebrew、Windows）與 php.net 比對；
  回補修正的發行版套件（Debian、Ubuntu、RHEL）只回報一次 level 3，分支已不受 php.net 支援時為 level 5；只裝命令列為
  level 7。另外偵測：PHP-FPM 工作程序被 SIGSEGV 等錯誤訊號終止（PHP-FPM 的記錄原本沒有解碼器）、核心記錄的 PHP 程序
  segfault 與 CPU 錯誤、「in Unknown on line 0」的記憶體耗盡（任何程式執行前），短時間反覆發生為 level 12；php.ini 與
  FPM pool 的差異加上 auto_prepend_file 或 allow_url_include（level 12），或移除 disable_functions、open_basedir、
  security.limit_extensions（level 10）；上傳與 media 目錄出現 PHP 檔、.user.ini、.htaccess；php-cgi.exe（Sysmon）或
  網頁伺服器帳號（選用的 auditd 規則）啟動 shell 與探查工具；PHP-CGI 參數注入，包含 CVE-2024-4577 的軟連字號寫法。
- **淺色主題。** 語言選單旁（登入頁也有）新增「主題」選單，可切換深色（原本的樣子，預設）、淺色與跟隨系統。選擇
  保存在瀏覽器，並在頁面繪製前套用，所以淺色頁面不會先閃一下深色；已開啟的設定編輯器會一起切換。淺色主題的文字
  在其背景上符合 WCAG AA 對比（有測試檢查 4.5:1）。寬度 760 px 以下的螢幕，標題列、統計與分頁現在會換行，不再把
  語言、設定與登出按鈕擠出畫面。
- **離線安裝與升級。** install.sh --offline 從解開的發行版與放在旁邊的 Python wheel（或 --wheels 目錄）安裝或升級，
  不需要網路，manager 上也不需要 pip；新環境先驗證過才取代舊的。專案網站新增說明頁（English、繁體中文、日本語），
  涵蓋準備安裝包、安裝、升級、回復與 wheel 不相符的處理；README 有連結。安裝程式現在也會下載介面用到的所有圖示，
  不只 logo。

## v1.19.0（2026-10-22）

- **jt-account-guard 1.1：內部機器在多台主機上猜登入。** 既有規則忽略內部位址；新規則跨主機累計，因為被入侵的機器
  對鄰近主機試密碼時，每一台都不會超過單機的暴力破解門檻。在某個網路上，一個設定錯誤的工具一週對七台伺服器 SSH
  登入失敗 8,856 次，每台兩分鐘內從未超過六次，也從未出現高於 level 5 的告警。10 分鐘內在其他主機失敗 10 次是
  level 11、30 次 level 12，之後從該位址登入成功是 level 13。計入 SSH、PAM、各套件標記的服務與 Windows 登入；
  Windows 失敗經 authentication_failed 群組計數，讓內建 60204 與 40111 仍然有效。轉送別人登入的位址（反向代理、
  NAT、把密碼送到目錄服務的伺服器）列在新的清單，出廠為空。兩個選用的主動回應會在每個 Linux agent（firewall-drop）
  與 Windows agent（netsh）封鎖該位址 30 分鐘。
- **jt-alert-digest 1.11：** 訊息裡的來源位址會標出所屬的 agent，例如 192.0.2.10 (web1)，從摘要程式本來就在讀的
  告警學來。

## v1.18.0（2026-10-20）

- **新套件 jt-web 1.0（133000-133099）：網頁探測與外洩。** 攻擊特徵仍由 Wazuh 自己的網頁規則（31100-31170、
  31500-31540）負責；本套件在 combined 記錄格式上補上它們沒有的部分。敏感檔案（.env、.git、.svn、雲端與套件庫憑證、
  私鑰、資料庫傾印、網站封存）與已知漏洞端點、web shell 的請求是 level 6，同一來源五分鐘內六次是 level 10。回應 2xx
  是 level 10；伺服器記錄回應內容類型且不是 HTML 時是 level 12；HTML 的回應是單頁應用或 CMS 的備援頁，降到 level 3。
  弱點掃描工具的 User-Agent 是 level 6。內部監控（從本機或私有位址輪詢 server-status、憑證與運作時間檢查得到 4xx）
  是 level 2。WebDAV 路徑一律不算探測：同步程式會上傳 .git 資料夾與 .env 檔。agent 群組 web 讀取 /var/log/apache2、
  /var/log/httpd、/var/log/nginx 底下所有存取與錯誤記錄；agent 預設只讀 access.log。

## v1.17.1（2026-10-20）

- **jt-alert-digest 1.10：每日摘要不再把重啟過的 agent 列為已停止。** agent 啟動原本只認規則 503。站台若有規則接走
  這個事件，所有啟動都看不到，結果 43 台刻意重啟的 agent 被列成「停止後沒有再啟動」；新 agent 的第一次啟動（501）
  也沒算進去。現在依事件文字判斷啟動、停止與斷線，不論是哪條規則接到。
- **Zulip 的每日摘要改成和告警卡片相同的排版**：綠色色塊（有管道失敗時是紅色）、狀態表格，各等級告警數與最常見
  的規則以會換行的文字列出，agent 清單太長時收合。原本是要在手機上左右捲動的程式碼區塊。郵件版不變。

## v1.17.0（2026-10-19）

- **新套件 jt-linux-integrity 1.0（132900-132999）：Linux 主機完整性，適用所有主機。** 帳號檔（passwd、shadow、
  group、gshadow）、sudo、所有可以放排程的位置（`/etc/crontab`、anacrontab、`cron.d` 到 `cron.yearly`、使用者
  crontab、at 工作、systemd timer）、systemd 單元與 drop-in、generator、啟用連結、PAM 設定與模組、`ld.so.preload`
  與 `ld.so.conf`、SSH `authorized_keys`，包括刪除。等級依「是誰寫的」決定：編輯器、shell 或腳本是高等級（12-13），
  檔案自己的工具（passwd、useradd、visudo、crontab）較低，套件管理或組態管理是 3-5，主機沒有 whodata、不知道是誰
  寫的則介於中間。root 以外的 UID 0 帳號、`NOPASSWD: ALL` 或 `!authenticate` 的 sudo 規則、`pam_permit`／`pam_exec
  expose_authtok` 是 level 14。帳號工具的鎖定檔、暫存檔與備份檔、套件留下的檔案、內容相同的重寫是 level 2。
  **shadow 檔一律不記差異**，密碼雜湊不可能進到告警；有測試檢查每個發佈的 agent 群組。在此之前，`/etc/shadow`
  被改和 `/etc` 裡任何檔案一樣是 level 7，`/etc/crontab` 或刪除 sudoers 則完全沒有涵蓋。
- **jt-zimbra 3.4：** 移除通用主機規則 100936-100942（sudo、cron、systemd、PAM、authorized_keys）：它們放在 Zimbra
  套件裡卻對所有主機生效，現在由 jt-linux-integrity 取代。更新時請一併安裝它以保留涵蓋範圍。參照這些 ID 的站台
  規則，`analysisd -t` 會以警告回報並略過。

## v1.16.6（2026-10-19）

- **jt-alert-digest 1.9：Zulip 卡片的標題上方加一條色塊。** 一排與等級同色的方塊（14 以上紅、12-13 橘、10-11 黃、
  其餘藍）。Zulip 沒有標題語法也不能放大字，靠這條色塊看出每則告警從哪裡開始。

## v1.16.5（2026-10-19）

- **更新套件不再產生假的「排程被修改」告警。** 工具每次更新套件都會重寫 `/etc/cron.d/jt-<套件>`，即使內容完全沒變。
  變的只有檔案的修改時間，但 `/etc/cron.d` 的檔案完整性監控會把它當成排程被修改（jt-zimbra 100940，level 13），
  每更新一次就一則。現在排程內容沒變就不會動它。

## v1.16.4（2026-10-19）

- **jt-alert-digest 1.8.1：Zulip 訊息不再出現反斜線。** Zulip 不支援反斜線跳脫，所以記錄會顯示成 `sshd\[4242\]`、
  欄位顯示成 `user\_name`。告警文字改用其他方式失去格式作用：星號與反引號換成外觀相近的字元，連結語法、@ 提及、
  LaTeX 與刪除線以零寬空白拆開。告警內容仍然無法 @ 任何人或藏連結。

## v1.16.3（2026-10-19）

- **jt-alert-digest 1.8：Zulip 訊息改成以手機為準的卡片。** 標題一行，接著是兩欄表格，放短的值：主機、位址、
  時間、規則（連到 dashboard）、MITRE，以及來源位址、帳號這類短的解碼欄位。Zulip 的表格儲存格不會換行，所以
  超過手機欄寬的值（約 28 個字元，程式碼約 20 個）放在表格下方的引用區塊，在那裡會換行。展開的記錄改成會換行的
  文字，不再是要左右捲動的程式碼區塊。

## v1.16.2（2026-10-19）

- **jt-alert-digest 1.7：Zulip 訊息改用 Zulip 本身的 markdown 排版。** 每個等級一個顏色標記（14 以上紅、12-13 橘、
  10-11 黃），標題粗體，接著一行是主機、位址、規則（連到 dashboard）、時間與 MITRE。解碼出的欄位放在引用區塊、
  標籤粗體，路徑與雜湊以程式碼格式顯示；原始記錄收在可展開的區塊，沒有其他解碼欄位時直接以引用顯示。1.5、1.6
  用 `_x_` 表示斜體，Zulip 會連底線一起顯示；欄位的程式碼區塊遇到長行要左右捲動。容器映像的群組標題改成各映像
  共通的部分，不再是「Container image ...」。`--test zulip` 會附一則虛構的告警，讓人先看到版面。單數也改成
  「1 alert」「1 rule」。

## v1.16.1（2026-10-18）

- **套件排程一律寫系統的 `python3`。** 工具原本把「正在執行工具的直譯器」寫進 `/etc/cron.d/jt-<套件>`。
  若是用 Wazuh 的 framework python 執行（例如更新腳本），排程就會指向它，而它沒有任何 CA 憑證：摘要程式發到 Zulip
  時憑證驗證失敗，直到排程改回來為止。現在 `/usr/bin/python3` 存在時一律用它，不存在才用正在執行的直譯器。
- **jt-alert-digest 1.6.1：** 直譯器自己的憑證庫是空的時候，憑證檢查會載入系統的 CA 憑證庫，所以在 Wazuh 的
  framework python 上也能用。

## v1.16.0（2026-10-18）

- **新套件 jt-container-vuln 1.0（132800-132899）：Docker 容器內的弱點。** Wazuh 的弱點偵測只讀主機自己的套件，
  容器映像裡的軟體（SSO 伺服器、網頁入口）從來沒被檢查過。每台主機每天在夜間時段的隨機時間，把執行中容器的映像
  匯出，用以摘要值鎖定的 Trivy 映像掃描。Trivy 執行時沒有網路、沒有任何 capability、根目錄唯讀、有資源上限，
  而且**不掛 Docker socket**：唯讀掛載 socket 仍然可以控制整個 daemon。每個映像一則告警：有 CISA 已遭利用清單
  （KEV）裡的 CVE 是 level 12、有嚴重弱點是 level 10，即使 `email_alert_level` 是 12 也會寄出；可修補的高風險弱點
  在第一次掃描時 level 5。掃描程式自己記錄狀態，只有映像有變化時才再回報：新增嚴重或 KEV 弱點、已回報的弱點有了
  修補版本，或仍有 KEV／可修補的嚴重弱點時每週提醒。連不到 Docker、掃描器不存在、弱點資料庫超過 48 小時、映像掃描
  失敗、KEV 清單過舊都是 level 10；掃描程式被移除或停用由檔案完整性監控抓到。Linux 核心標頭套件（其中一個映像
  1,281 個 CVE 裡佔 1,028 個）不列入。每台主機以 `jt-container-vuln-install.sh` 安裝（systemd timer，或 cron）。
- **jt-alert-digest 1.6：** 容器映像的掃描結果在郵件與 Zulip 裡每個映像列一行，不再只列三筆範例加「還有 N 筆」。

## v1.15.1（2026-10-18）

- **jt-alert-digest 1.5：告警也能送到 Zulip。** 選用，在站台的 `jt-alert-digest.conf` 設定（伺服器、bot 帳號、
  串流、主題，以及一個必須由 root 擁有、權限 600 的金鑰檔）。Zulip 收到的分組、一小時內重複暫緩與每日摘要和郵件
  相同，以 Zulip markdown 呈現並依訊息長度上限切分；告警內容無法 @ 任何人或藏連結。兩個管道彼此獨立：任一個失敗
  都不會讓另一個漏送或重送。Zulip 送不出去會變成告警（131121-131126）：金鑰被拒或 bot 沒有發文權限是 level 12 的
  設定問題，伺服器連不上是 level 10、兩小時後升到 12。`--check` 會檢查登入與 bot 能否在該串流發文，
  `--test zulip` 會送一則測試訊息。第一次設定 Zulip 時從告警檔的結尾開始，不補送舊的積壓；送到 Zulip 是
  「至少一次」；`max_per_hour` 只限郵件。沒有任何 `zulip_` 設定時行為完全不變。

## v1.15.0（2026-10-15）

帳號安全，郵件優先。

- **jt-zimbra 3.3：解碼器可以被餵值。** Zimbra 會把請求網址與用戶端的 user agent 寫進記錄行，
  3.2 取的是行內第一個 `oip=`、`ua=`、`account=`。精心構造的請求可以指定來源位址（讓選用的暴力破解
  主動回應去封鎖任何人）、把一次成功登入變成另一個帳號的失敗，或讓登入完全不出聲。現在每個 regex
  都錨定位置、逐欄讀取。另外新增：SMTP AUTH 密碼噴灑後從同一位址登入成功（level 14）、第二因素
  失敗；「第一次從新的公開位址登入」之後的接管鏈加入密碼變更、關閉兩步驟驗證、應用程式密碼與復原
  信箱變更。網頁介面自己的整個信箱匯出（`/home/<帳號>/?fmt=tgz`）現在抓得到，登入失敗也不再重複告警。
- **jt-zpush 1.3：** 依 Z-Push 自己記錄的「待下載項目數」判斷整個信箱被拉走（新裝置在可疑登入後
  拉 5,000 筆以上為 level 13）；經 ActiveSync 大量寄信；登入被拒後緊接的新公開位址裝置（level 12）；
  同一帳號 15 分鐘內出現三台新裝置；經 webservice 移除裝置、遠端抹除，或一個帳號管理別人的裝置。
- **jt-account-guard 1.0（新）：跨服務的帳號安全。** 各套件把每一次登入嘗試標上
  `jt_auth_success`、`jt_auth_failure` 或 `jt_auth_lockout`（不用 Wazuh 的
  `authentication_success`，那會讓每個夜間登入都升到 level 9），本套件據此關聯：同一個公開位址在
  多個服務、多個帳號登入失敗（10／12）、剛做完這件事的位址登入成功（13）、同一帳號從多個位址在多個
  服務失敗（10）、帳號或位址被鎖定後在別處登入成功（12）。jt-ioc 也會拿這些登入比對威脅清單。
  12 個套件加上了標記（版本 x.y.1）。
- **三個套件互相干擾**，把全部套件裝進同一台 manager 才發現：Zimbra 代理記錄的解碼器會吃掉其他
  網站伺服器存取記錄裡的 IPv6 行；Zimbra 一條針對任何 authorized_keys 的規則蓋掉了 jt-proxmox
  自己的規則；LibreNMS 認領了 `/api/v1`，而 jt-ipam 與許多其他應用程式都用這個路徑。
- `tools/pack_sandbox.py`：`sandbox_packs` 把關聯型套件需要的套件一起裝進同一個容器；FIM 案例可帶 `tags`。

## v1.14.1（2026-10-11）

- **規則套件：篩選列。** 輸入名稱、ID、說明的一部分，或一個規則 ID（會顯示範圍涵蓋它的套件），
  並可選擇全部、可更新、已安裝或未安裝；統計列會顯示目前顯示幾個。
- **規則套件：操作按鈕排整齊。** 按鈕排成等寬的兩欄：第一列是「詳細資訊」與「部署說明」，
  第二列是「更新」與「移除」（或「安裝」）。版本欄的標題不再斷行。
- **語言按鈕重新與「設定」「登出」對齊。** 選單箭頭原本變成標籤下方的第三列，現在放在標籤旁邊。

## v1.14.0（2026-10-11）

- **套件清單同時顯示兩個版本。** 每個套件旁邊列出這台 Wazuh manager 上已安裝的版本，以及這份 jt-wazuh-mgr
  提供的版本。這裡的版本較新時標示「可更新」，清單上方統計可更新的數量；詳細資訊視窗列出兩個版本並附「更新」按鈕。
  版本依數字比較（3.10 比 3.9 新，1.2 等於 1.2.0），manager 上已經是較新版本時，不再被當成「更新」而降版。
  手動複製進去、沒有安裝記錄的檔案，會顯示它們相符的版本。
- **每個套件都依第一手資料強化**，並新增一個套件 **jt-docker**（共 23 個）。每個套件都對照廠商文件、產品原始碼
  中實際的記錄格式、資安公告與 CVE（含 CISA KEV）以及 MITRE ATT&CK 檢查過，每條規則在拋棄式 Wazuh manager
  裡都有命中案例與不該命中的反例。重點：
  - **jt-alert-digest 1.4：** 1.3 在午夜輪替時會丟掉當天的積壓（輪替後舊檔的尾端從來不讀），積壓超過 5,000 則就
    永遠卡住；現在會跟著輪替讀完、只讀完整的行、大量積壓分批寄出。收件人只取 `<global>`。站台設定檔可選用
    STARTTLS、AUTH 與連接埠；Windows 與弱點告警會列出欄位；一小時內重複的群組會暫緩並彙總，不會丟掉；每日摘要；
    寄送失敗只在狀態改變時告警（131111-131116）。
  - **jt-zpush 1.2（資安修正）：** 登入名稱可以夾帶自己的 `from=`，而 1.1 讀的正是那一個，所以選用的防火牆主動回應
    可以被誘導去封鎖任意位址。可信的欄位現在從行尾讀取。後端回 401 但不是密碼錯誤的情況，不再算成登入失敗。
  - **jt-ioc 1.5：** 在完整清單之外加上高信心清單（兩個獨立來源都列出，或來自精選來源）；移除已停更的來源、研究用
    掃描器與非出口的 Tor 節點；開始比對 Suricata 連線；有商業使用限制的來源預設關閉。本站實測：五天 11,915 筆告警
    降到約 100 筆。
  - **jt-malware-hash 1.6：** Sysmon 雜湊比對（程序、映像載入、驅動程式、下載、寫檔、刪除）、Windows 的檔案完整性
    群組、站台 IOC 清單、允許清單、有弱點的驅動程式、Suricata 檔案雜湊，以及更新失敗或清單過期時的告警。
  - **jt-portable-detect 3.5：** Linux 上有一條內建規則搶先接走所有 Python 執行，從暫存位置執行的腳本因此從來看不到；
    新增依 LOLRMM 目錄判斷的遠端管理工具、改名的穿隧工具、穿隧 DNS、WinRAR CVE-2025-8088／CVE-2025-6218、
    Defender ASR；移除 AppLocker 的大量告警。
  - **jt-zimbra 3.2：** SMTP 指令注入（CVE-2026-73570、CVE-2024-45519）、audit.log 的管理變更、PAM 與 sudoers 變更、
    `/public/` 以外的 JSP web shell；level 0 的規則不再擋住 Zimbra 路徑裡已知的惡意程式雜湊。
  - **jt-ucs 1.2：** Samba JSON 稽核的路徑從來沒有命中過；現在涵蓋 ADIDNS 萬用／WPAD 記錄、LDAP 與 Samba 密碼噴灑、
    AdminSDHolder／DCShadow／委派／GPO 變更、Kerberoasting、Zerologon 式的爆量，以及機密與 CA 檔案的變更。
  - **jt-opnsense 1.2：** 在套件內為 Suricata 告警分級、NAT 與過濾規則變更、竄改記錄設定、LDAP 過濾器注入
    （CVE-2026-34578）、稽核記錄偽造（GHSA-jjm2-jg4p-3v9q）、每日 `pkg audit`。
  - **jt-proxmox 1.2：** `/etc/pve` 的檔案完整性雜訊從每天約 2,500 筆降到約 1 筆；監看安全相關檔案、hookscript 與
    原始 QEMU 參數、第二因素、密碼變更、叢集成員變動、破壞性工作。
  - **jt-keycloak 1.2、jt-pbs 1.2、jt-pmg 1.2、jt-synology 1.2、jt-nextcloud 1.2、jt-adguard 1.4、jt-zenarmor 1.6、
    jt-librenms 1.2、jt-odoo 1.2、jt-jitsi 1.2、jt-fail2ban 1.3、jt-ipam 1.2、jt-vc-portal 1.2：** 修好了永遠不會
    觸發的規則（Zenarmor 未封鎖的威脅、Synology 帳號保護、PMG 8.1.7 之前的隔離放行、Jitsi 權杖失敗、phpIPAM 登入
    失敗、Keycloak 移除憑證、PBS 經 syslog 的登入失敗、Nextcloud 35 的 WebDAV 暴力破解），並各自補上公告中描述的
    攻擊手法（權杖重放、移除備份保護、刪除快照、BCC 規則、匯出、上傳模組）。
  - **jt-docker 1.0（新）：** 健康檢查的 exec（本站 `docker exec` 告警的 92%）降到不告警；容器內的 shell、傾印機密、
    下載執行、反向 shell、逃逸與挖礦會告警；沒有 TLS 的 TCP API、runc 的逃逸阻擋訊息與 `daemon.json` 變更會告警；
    選用的設定盤點會把特權容器與掛載主機路徑各報一次。
- **更新套件時要注意：** jt-alert-digest 不再寄給 `<reports>` 的收件人，並會每天寄一封摘要；每個節點都要重新載入
  規則集。站台若已用自己的規則為 Suricata 分級，安裝 jt-opnsense 1.2 時應一併退役。abuse.ch 的來源（ThreatFox、
  Feodo，以及 jt-malware-hash 用的 MalwareBazaar）免費條款只涵蓋非營利用途，公司使用請確認授權。更新前已啟用的
  主動回應，會沿用舊的規則清單，直到停用再啟用一次。
- **MITRE ID：** 有五個 ID 不在 Wazuh 4.14.7 的資料庫裡（這類規則的每筆告警都會寫一行警告），已改成上層技術；
  新增測試逐一對照該資料庫。
- **沙箱：** `tools/pack_sandbox.py` 現在可以測試檔案完整性規則（案例把 syscheck 事件送進沙箱的 analysisd）、
  跨主機關聯（每筆事件各自的來源）以及必須在檔案變更之前出現的記錄行。

## v1.13.1（2026-10-11）

每個套件裝上去、清單維持出廠的空白狀態，就已經安靜而且有用。登入成功本身不再是告警：一般帳號從私有位址
登入記為 level 2。仍會告警的是：產品內建管理帳號的登入、來自公開位址的登入、多次失敗後緊接的成功登入，
以及套件自己的解碼器能做到時，某帳號第一次從某位址出現。以前必須填的站台清單（服務帳號、DNS 解析器、
網域控制站）現在只是選用的微調。以本站實際資料量測，例如：

- **jt-synology 1.1：** 儲存外掛輪詢造成的每天 49,000 筆告警，不必列入帳號，總共只剩五筆「第一次出現」。
- **jt-proxmox 1.1：** 監控帳號每天 20,880 次登入不再告警；root 登入維持可見；同一帳號失敗六次後的登入為 level 12。
- **jt-zimbra 3.1：** 登入與委派讀取信件的寄信告警，從每天約 2.5 筆降為 0；修正把手機換行動網路位址誤判為
  帳號被盜的規則。
- **jt-ucs 1.1：** 以機器帳號辨認網域控制站，不再需要 DC 清單；每天約少 4,600 筆告警。
- **jt-zenarmor 1.5：** 從 DNS 記錄本身辨認解析器與郵件過濾主機，它們的查詢不再像用戶端在 beaconing。
  所有關聯時間窗都在 analysisd 實際記得住的範圍內（15 分鐘）。
- **jt-pmg、jt-keycloak、jt-opnsense、jt-odoo、jt-nextcloud、jt-ipam、jt-pbs、jt-adguard、jt-librenms、
  jt-jitsi、jt-zpush、jt-vc-portal** 依同樣原則調整；jt-vc-portal 改以自己的解碼器讀稽核檔，因此也有了
  用戶端位址與選用的主動回應。
- **jt-portable-detect 3.4.1：** 註解不再使用真實的使用者名稱。
- **jt-malware-hash 1.5：不再遮蔽內建告警。** 1.4 在內建規則與它的告警之間還有四條規則：一條讓 VirusTotal
  的「No positives found」消失，一條把所有帶 sha256 欄位的 osquery 結果丟掉，兩條接走任何帶 sha256 欄位的
  JSON 事件。現在每個查表都是單一規則，只在雜湊列於清單時命中。更新程式改以特徵名稱作為標籤（1.4 存成
  MIME 類型），永不列入空內容的雜湊，清單突然變成三倍以上時拒絕寫入。
- `tools/pack_sandbox.py` 遇到 analysisd 的任何警告都會讓安裝失敗（analysisd 就是用警告告知某條規則被忽略），
  會等到 logtest 真的有回應，也能執行多行序列。

## v1.13.0（2026-10-11）

- **主動回應：由套件提供、由你啟用。** 套件現在可以描述回應，例如封鎖暴力破解的來源；安裝套件不會啟用任何一項。
  套件詳細頁逐項列出：封鎖什麼、在哪裡封鎖、由哪些規則觸發、封鎖多久，以及風險。啟用時會把加了標記的
  `<active-response>` 區塊寫進叢集每個節點的 `ossec.conf`，並逐一檢查各節點的設定；任一節點不接受，所有節點
  都會還原。停用會把檔案完整還原，移除套件也會一併移除它的回應。manager 尚未載入的規則、節點沒有定義的指令、
  讀不到的節點（除非選擇只套用到這台 manager）、以及 60 秒到 7 天以外的封鎖時間，都會被拒絕。頁面也會顯示
  各節點的 `white_list`，以及哪些 manager 還需要重新啟動。
- **新增十四個套件：** jt-proxmox（Proxmox VE 與 Ceph）、jt-pbs（Proxmox Backup Server）、jt-pmg（Proxmox
  Mail Gateway）、jt-keycloak、jt-ucs（Univention Corporate Server 與 Samba AD）、jt-opnsense（防火牆本身的
  登入、設定變更、VPN 與 CARP）、jt-ipam、jt-nextcloud、jt-librenms、jt-synology（DSM syslog）、jt-odoo、
  jt-zpush（Z-Push ActiveSync）、jt-jitsi（Jitsi Meet）與 jt-vc-portal。每個套件都附部署說明，適合封鎖的
  套件另附選用的主動回應，並寫明風險。
- **jt-zimbra 3.0。** 2.9 用到了套件裡沒有附的解碼器，在乾淨的 manager 上整個規則集都無法載入；現在一併附上。
  用戶端位址取 `oip` 的第一個位址，而不是前面那台代理。修好幾條永遠不會觸發的規則（`<action>` 是完全比對），
  壓掉 Zimbra 自己的 sudo、su、postdrop 雜訊（以 41 天實測：每天約 104,800 筆降到約 1,700 筆），並新增
  MTA、amavis/ClamAV 與服務相關規則。
- **jt-zenarmor 1.4。** 每次封鎖的威脅只告警一次（原本同一件事有三份），描述裡寫出被封鎖的名稱，並把解析器與
  郵件過濾主機和用戶端分開（實測：7.5 天 6,459 筆降到 73 筆）。
- **jt-adguard 1.2。** 名稱含有「error」之類字詞的威脅查詢會被內建的通用規則接走、從未分級，解碼器也誤收了
  AdGuard Home 的服務記錄，兩者都已修正。用戶端第一次查詢某個威脅網域時等級較高，並涵蓋服務記錄裡的登入。
- **套件在拋棄式 manager 中測試。** `tools/pack_sandbox.py` 會在 Wazuh manager 容器裡安裝套件，並以
  `tests/pack_cases/` 的案例檔驗證（去識別化的真實記錄與合成記錄，每條重要規則都有不該命中的反例）。新增的
  測試會擋下任何以內建 `json` 解碼器為父解碼器的解碼器：只要有一個，manager 上所有 JSON 事件的欄位都不再解碼
  （4.14.7 實測）。

## v1.12.2（2026-10-10）

- **站台改寫套件規則不再算衝突。** `overwrite="yes"` 是 Wazuh 讓站台改變其他檔案中某條規則的等級或描述
  的方式，也是調校套件的正規做法。規則 ID 衝突偵測卻把這種改寫當成撞號，用這種方式調過的套件因此無法
  安裝或更新。現在改寫不列入衝突；套件詳細頁與更新計畫會另外列出它們，並說明改寫仍然有效（改寫的檔案
  載入得比較晚）。這是在登記一台以調校檔改寫了 jt-zimbra 某條規則等級的 manager 時發現的。

## v1.12.1（2026-10-10）

在把我們自己 manager 上手動複製的套件透過「安裝」登記起來（以便日後更新）時發現：

- **在套件自己的檔案上安裝，會把它們當成「原檔」。** 已在原位、內容與套件完全相同的檔案，被當成
  「套件取代的檔案」備份起來，之後移除時會把它還原回去，而不是刪掉。內容相同的檔案與腳本，現在視為
  套件自己的。
- **群組已存在時什麼都不記錄**，下一次更新就會把群組裡每個檔案都顯示成「已在這台 manager 上修改」。
  現在與套件內容相同的檔案會記為套件的，其他的仍算站台的。
- **jt-alert-digest 1.3**：信件結尾的主控台連結改從 `etc/jt-packs/jt-alert-digest.conf`
  （`dashboard = URL`）讀取。安裝或更新套件時會依 manifest 重寫排程，手動加在那一行的 `--dashboard`
  會不見；這個設定檔安裝程式永遠不會寫入。部署指南新增這一步，並改用安裝程式實際寫的排程檔名
  `/etc/cron.d/jt-jt-alert-digest`。

## v1.12.0（2026-10-10）

- **已安裝的規則套件可以直接更新。** 新版工具會帶來新的套件目錄，但已安裝的套件停在舊版，
  唯一的辦法是先移除再安裝。這有三個問題：移除時，站台自己維護的清單會擋下移除，強制移除則會
  被刪掉，例如核准清單、內部網段、每晚由更新程式重寫的 IOC 清單；已存在的 agent 群組完全不會動到，
  新增的檔案到不了 agent，jt-portable-detect 3.2 的通道監看腳本就是一例；也沒有任何地方說明
  哪些 agent 端步驟是新的。現在「規則套件」分頁會在過期的套件旁提供**更新**：
  - 先顯示**計畫**，不寫入任何東西。每個檔案都同時比對「套件安裝時寫入的內容」與「現在磁碟上的
    內容」，標示為新增、更新、移除、取代同名檔案，或「已在這台 manager 上修改」。
  - **在 manager 上修改過**的檔案（調過的規則、改過的 agent.conf）保持原狀，除非操作者勾選取代；
    被取代時會保留備份。
  - manifest 標為**站台資料**（`keep`）的檔案，存在之後就永遠不會被取代：核准清單、Zimbra 的
    基準與內部網段，以及 IOC 與惡意雜湊更新程式填入的清單。
  - 套件後來新增的 **agent 群組檔案**會放進已存在的群組；套件變更過的檔案，若沒有人改過就會更新。
  - 在所有節點宣告或取消宣告 CDB 清單、重寫排程，並以 `wazuh-analysisd -t` 驗證結果。
    **任何一步失敗，都會把檔案、清單宣告與排程全部回滾。**
  - 結果會列出從已安裝版本以來新增的 **agent 端步驟**（部署步驟現在可以標示 `since`），
    並提供在所有節點重新載入規則集。
- **移除時保留站台資料。** 標為 `keep` 的清單若被站台修改過，會留在原處而不是擋下移除；
  強制移除也不再刪除它。本版之前安裝的套件同樣適用，由套件目錄說明哪些清單屬於站台資料。
  更新之後再移除，仍會還原套件當初安裝時取代的檔案。
- 瀏覽器測試新增第 22 條旅程，涵蓋更新流程。mock manager 的排程檔現在寫進它自己的臨時目錄；
  先前若有旅程安裝含更新程式的套件，會寫進真正的 `/etc/cron.d`。

## v1.11.5（2026-10-09）

**jt-portable-detect 3.4。** 每一項都在 Windows 與 Linux 主機上用真實事件驗證過。

- **經由 WMI 啟動的程式，不會觸發套件任何位置規則。** 內建的 `0800-sysmon_id_1.xml` 用
  `<if_group>sysmon_event1</if_group>` 在每個處理程序建立事件上掛了 level 0 規則。其中範圍最廣的是
  92069：父程序只要是 WmiPrvSE 就命中。這些規則與 61603 底下的規則同層，先命中時事件就停在 level 0。
  實測從類似 Temp 的位置經 WMI 啟動四支程式，全部無聲。經 WMI 啟動丟進來的程式，是在另一台主機上
  執行東西的常見方式。套件所有處理程序建立規則現在都同時掛在 92069、92025、92028、92042 底下，
  日後新增的規則若漏掛，測試會失敗。
- **新增：從 C: 或 D: 根目錄下自建的資料夾（`C:\Tools\`）執行程式**為 level 3（906177）。只給 level 3，
  是因為 `C:\Python312`、`C:\msys64`、`C:\tools` 也是同樣形狀；遠端控制與穿隧工具在這裡仍會升到
  level 12。**從資源回收筒執行程式**為 level 10（906178）。
- **Sysmon 片段**：補上上述位置，以及 `C:\Windows` 內使用者可寫入資料夾（906174）的處理程序建立過濾條件。
  在 include 模式的設定下，906174 之前什麼都看不到。已經合併過舊版片段的主機請再合併一次。
- **auditd 檔**：新增監看 `/var/crash`（Ubuntu／Debian 上任何人可寫入）與 `/run/user`（每次登入掛載、
  沒有 noexec 的 tmpfs）；規則載入之後才掛上的登入工作階段也在範圍內。`/dev/mqueue` 與 `/run/lock`
  不需要監看，兩者都以 noexec 掛載。已經裝過的主機請重新複製這個檔案。

## v1.11.4（2026-10-09）

**jt-portable-detect 3.3**，依四天的正式告警調整。以下每一項都在主機上用真實事件驗證過
（audit 那項用 wazuh-logtest），也都驗證了「仍然必須告警」的反例。

- **內建規則 92213 四天發了 137 筆 level 15。** level 15 是 Wazuh 的最高等級。其中約 50 筆
  來自三種一般的寫入者，現在各有自己的規則：
  - git 把 repository 簽出到 Temp：level 3（906127）。從簽出的內容執行任何東西，仍會被 906102 抓到。
  - 透過 SSH 上傳到 Temp 的腳本或執行檔：level 10（906128），與 906181 同等級。
  - 以 SYSTEM 執行的 PowerShell Add-Type 會在 `C:\Windows\SystemTemp` 編譯，現在是 level 6
    （906129），與一般使用者的情況相同。
- **906126（Add-Type）漏了新版 .NET Framework**：新版改在同名子目錄裡編譯
  （`Temp\1sqktor0\1sqktor0.dll`），這些編譯一直停在 level 15。906125（NSIS）改為比對 NSIS
  暫存目錄的確切形狀：`ns`、一個字母、再加 1-4 位十六進位。
- **906168（Defender 更新暫存）漏了三種現行形狀**，一週造成 5 筆 level 10：`C:\Windows\SystemTemp`、
  GUID 後面直接接 `MpCommU`，以及 `mpam-*` 更新包。規則同時改為要求 System 完整性：
  `C:\Windows\Temp` 一般使用者可以寫入，原本在那裡放一個同名檔就會被靜音。
- **新增：從 `C:\Windows` 底下一般使用者可寫入的資料夾執行程式**為 level 12（906174），
  涵蓋 Tasks、tracing、`spool\drivers\color` 等公開的 AppLocker 繞過清單。核准清單不會降低它。
- **Linux**：從建置或測試工具自己的暫存目錄執行程式，現在是 level 3（906237），目錄清單與 906234
  相同。一台主機的測試套件曾在四天內產生 906211 全部 96 筆 level 12。在暫存目錄建立的 Python
  虛擬環境中，數百 bytes 的 `pip`、`wheel` 入口腳本現在是 level 3（906238）；同名但體積正常的
  真實程式維持 level 10。

## v1.11.3（2026-10-08）

- **一打開 Wazuh Dashboard，這邊就出現「連線中斷」。** Chrome 與 Edge 對自簽憑證按下的「繼續前往」
  是以主機為單位記住的，不分 port；而且只要在該主機看到有效憑證，就會把這些例外收回
  （Chromium `content/browser/ssl/ssl_manager.cc`）。Dashboard 在同一台 manager 上、憑證又由瀏覽器
  信任的 CA 簽發時，一打開它，本工具依賴的例外就被取消。之後每個請求都在 TLS 握手失敗，畫面顯示
  「連線中斷」；工具的記錄則什麼都沒有，因為請求根本沒送到。現在 `--ssl-auto` 在 Dashboard
  位於同一台主機時直接使用 Dashboard 的憑證。路徑從 `opensearch_dashboards.yml` 讀取（各版 Wazuh
  的檔名不同），並先確認憑證與金鑰能載入；否則照舊產生自簽憑證。明確指定的
  `--ssl-cert`／`--ssl-key` 仍然優先。
- **資安：`--ssl-auto` 下 session cookie 沒有 Secure 旗標。** Secure 原本只在環境變數設了
  `WEB_SSL_CERT` 時才打開，所以照文件的方式執行，服務雖是 HTTPS，cookie 卻也會被瀏覽器以純 HTTP 送出。
  這顆 cookie 帶著 Wazuh API token（有簽章、未加密），而瀏覽器會把它送往同一主機的每個 port。
  現在只要啟用 HTTPS，cookie 一律是 Secure，並命名為 `__Host-jtwm_session`，同主機上的其他程式
  無法設定或放寬它。HTTP 下則是 `jtwm_session`，不再使用 Flask 共用的預設名稱 `session`。
  升級後每個人需要重新登入一次。
- 產生的憑證現在會在 subjectAltName 寫明主機。瀏覽器不看 CN，所以先前的憑證即使按了「繼續」
  也通不過名稱檢查。既有、沒有 SAN 的自產憑證會在啟動時換掉；私鑰以 0600 寫入。
- 文件：疑難排解頁新增這個症狀的條目（三語）。README 改為建議使用本工具專屬的 API 帳號，
  不要與 Dashboard 共用 `wazuh-wui`。SECURITY 不再宣稱 token 存放在伺服器端。

## v1.11.2（2026-10-07）

- **jt-portable-detect 3.2：Windows 事件通道無聲中斷。** Wazuh agent 只在啟動時訂閱一次事件通道，
  之後不會再訂閱。Microsoft Defender 每次引擎啟動都會用 `wevtutil` 刪除並重建自己的通道：
  開機時（比 agent 晚幾秒）與每次平台更新時都會。從那一刻起，agent 不是記下一行
  `Could not EvtSubscribe() ... returned (15007)`，就是握著一個再也不送事件的訂閱，
  manager 端完全沒有錯誤。兩台 Windows 主機的 Defender 事件已經兩週以上沒送到 manager，
  而本機每天照常寫入約 60 筆。套件新增 `agent/jt-channel-watchdog.ps1`，以排程在開機時與
  每 15 分鐘執行：Defender 或 Sysmon 比 agent 晚啟動時就重啟 agent，並以規則 906190 回報
  （重啟失敗為 906191）。Sysmon 升級時也會以同樣方式重建通道。部署指南附有指令。
  排程執行的是本機副本而非 agent shared 目錄裡的檔案，因為 manager 能替換那個檔案。
  上游已有同樣「無聲中斷」的回報（wazuh/wazuh-agent#11），以 not planned 結案。
- 測試：套件附帶的 PowerShell 腳本必須是純 ASCII。Windows PowerShell 5.1 以系統字碼頁讀取
  沒有 BOM 的腳本，非 ASCII 字元在中文與英文 Windows 上會被解成不同的內容。

## v1.11.1（2026-10-06）

- **jt-ioc 1.4**：906032（Windows 處理程序主動連往清單位址，level 13）現在只看 TCP。上線第一晚的
  7 筆全是台灣地震預警軟體與家用網路 P2P 節點之間的 UDP 流量，那些家用 IP 被來源列入。
  連往清單位址的 UDP 改由 906036 以 level 6 記錄。
- **jt-portable-detect 3.1**：內建規則 92213（level 15）底下再處理兩種固定形狀。NSIS 安裝程式把外掛
  解到 `Temp\nsXXXX.tmp` 降為 level 3（906125）；PowerShell Add-Type 在 Temp 編譯 8 碼檔名的 DLL
  降為 level 6（906126）—— 看得到但不寄信，因為惡意的 PowerShell 也會用 Add-Type。
- **jt-zimbra 2.9**：100940／100941（排程或 systemd 單元被修改，level 13）不再對刪除告警。原本約一半
  的 level 13 是刪除事件，刪除仍由內建 553 以 level 7 記錄。

## v1.11.0（2026-10-06）

- **jt-ioc 1.3：威脅情資改在真正有意義的事件上比對。** 原本每條規則都掛在內建規則 1（syslog
  通用範本）底下，只有剛好經過它的事件才會和清單比對：sshd 與 Windows 事件從來沒被比對過。
  實際上整個套件只比對到一件事 —— 網站請求的 remote_addr，而那在一台反向代理上一週產生
  29,845 筆 level 12，佔所有記錄到的公網位址的 98.5%，幾乎全是拿到 404 的掃描器；
  因為清單的 26 萬個位址大多是整段掃描器網段。現在：
  - 清單位址**成功登入**為 level 14（906050／906051，掛在所有 `authentication_success` 規則下）；
  - **Windows 處理程序主動連往**清單位址為 level 13（906032，掛在 Sysmon 事件 3；舊版欄位名稱不存在）；
  - 清單位址的網站請求**被拒**為 level 5、不寄信（906040）；只拿靜態內容為 level 6（906041）；
    同一位址 10 分鐘被拒 30 次觸發 906043（level 10）；拿到動態內容維持 level 12。
  已用 wazuh-logtest 驗證 9 個情境（含反例）。

- **清單裡的網段終於能比對。** `address_match_key` 只查完整位址與以八位元組為界的前置碼
  （`203.0.113.`），從不查 CIDR 寫法的鍵，所以清單裡的 1,276 筆網段一直是死的。更新程式現在
  會把每筆網段展開成 Wazuh 查得到的鍵。實機驗證：只靠前置碼 `106.12.` 列入的位址能比對到。

- **清單變動後會重新編譯。** 兩支更新程式（jt-ioc、jt-malware-hash）寫完清單後都會重新載入
  規則集（重新編譯 CDB）；以前編譯版會落後文字檔將近一整天。叢集 worker 會收到清單但 master
  不會替它重載，所以 IOC 更新程式新增 worker 用的 `--reload-if-stale` 模式：自上次重載以來
  任何清單文字檔有變動，就重載一次。（比對文字檔與 `.cdb` 的時間行不通：叢集連編譯檔也一起
  複製；沒宣告的清單永遠不會被編譯，會變成每 5 分鐘重載一次。）

- 掛在群組上的規則移到 `zz-906050-jason_tools_ioc_late.xml`：`<if_group>` 只會掛到已載入的
  規則上，而 `01-906000-…` 排在內建 Windows 規則檔之前（「Group 'sysmon_event3' was not found
  ... will be ignored」）。新測試要求用到 `<if_group>` 的套件檔必須在內建規則之後載入，
  除非該群組來自套件自己較早的規則。

- Cloudflare 的節點網段永遠不列入：經過 CDN 的請求，代理欄位放的是節點位址，來源列入節點，
  就等於把所有經過它的訪客都標成惡意。

## v1.10.2（2026-10-05）

- **告警摘要信的長內容會在卡片內換行。** Suricata 告警唯一的欄位是整行 EVE JSON，而表格在
  自動版面下，一串沒有空白的內容會把欄位撐出卡片 —— 儲存格裡的 `word-break` 在那種情況下無效。
  欄位表格改用固定版面，任何內容都會換行。
- **IDS 告警改為摘要，不再整段印出**：特徵碼、含埠號與協定的來源與目的、動作與分類、介面。
  jt-alert-digest 1.2。

## v1.10.1（2026-10-05）

- **告警摘要信標明每一組是哪台主機。** 原本 agent 名稱以灰色小字擠在等級那一行裡，
  也沒有 IP，讀信的人看不出是哪台機器。現在每組多一列「Host」：主機名稱以標籤突顯，
  後面附上 IP 與 agent ID；信件頂端的摘要也列出主機名稱。jt-alert-digest 1.1。

- **jt-zimbra 2.8：100807 與 100809 不再對刪除事件告警。** 它們問的是「攻擊工具出現在
  暫存目錄」，檔案消失不是這個訊號。實測一個測試腳本結束時刪掉自己的暫存檔，就寄出兩封
  level 12。刪除事件仍由內建規則 553 以 level 7 記錄。

- **測試不再寫入 /etc/cron.d。** 套件安裝程式的 cron 目錄寫死在程式裡，所以每跑一次測試，
  就會在執行測試的機器上真的寫一個 root 的 cron 檔、一秒後刪掉 —— 而那台機器自己的檔案
  完整性監控正確地把它回報成 level 13 的持久化。現在這個目錄是模組層級的設定，測試把它
  導向暫存目錄，並有測試確認主機的 `/etc/cron.d` 沒被動到。

## v1.10.0（2026-10-05）

- **安裝程式不再用 pip 裝進系統 Python。** Ubuntu 24.04 與 Debian 12 會直接拒絕
  pip 寫入系統（PEP 668），一行安裝因此在那裡中途失敗。在能裝的系統上，Flask 被裝到
  `/usr/local/lib/python3.10`，而 Python 3.12 不會讀那裡：作業系統從 22.04 升到 24.04
  後服務就起不來，而且要到下次重開機才會發生，因為執行中的程序還是舊的直譯器。
  相依套件現在以 `pip --target` 裝進 `/opt/jt-wazuh-mgr/vendor`，先建在新目錄、能匯入
  才換上，程式啟動時自己把該目錄加進路徑。已驗證：為 3.10 編譯的套件在 3.12 下仍可載入，
  各自退回純 Python 的實作。

- **介面裡有兩個語法標色從來沒有作用過。** 它們的正則寫在一般（非 raw）的 Python
  字串裡，`\b` 送到瀏覽器時變成退格字元而不是字詞邊界，`\\[^u]` 變成字面的方括號。
  JSON 檢視器從未標出 `true`、`false`、`null`，記錄檢視器從未標出 IP。Python 3.12
  也會對那幾行其餘的跳脫發出警告，之後的版本會改成錯誤，屆時服務將無法啟動。
  新測試以「警告即錯誤」編譯所有原始檔，另一項確認頁面裡沒有退格字元。

- **語言按鈕改成選單。** 原本每按一下換到下一種語言，要到自己的語言得先經過一個
  可能看不懂的。現在列出 English、繁體中文、日本語，各用自己的文字。

- **規則套件附部署說明。** 有些套件依賴管理端無法代勞的設定：Sysmon 過濾條件、
  auditd、把 agent 加進群組、防火牆的 syslog 轉送。每一步現在註明在哪裡做、是否必要、
  要執行的指令、怎麼確認成功，並附上需要的 agent 端檔案，可就地檢視或下載。
  套件詳細資訊的字級加大，冗長的說明也縮短了。

- **能辨識手動複製進去的套件。** 我們自己的管理端跑著全部八個套件，都是在工具開始保存
  安裝紀錄之前裝的；目錄卻顯示一個都沒裝，還把每個套件自己的規則 ID 列成和自己衝突。
  套件自己的檔案不再算衝突；檔案在位置上但沒有紀錄的套件顯示為「已安裝（未登記）」，
  按安裝即可登記。

- **jt-portable-detect 3.0：規則 906200 讓內建的檔案完整性告警靜音了一個月。**
  它是內建規則 550、553、554 底下 level 1、no_log 的子規則，涵蓋 `/tmp`、`/home`、
  `/root` 等路徑，註解說用 1 而不是 0 就不會遮蔽任何東西。這對關聯成立，對告警不成立：
  Wazuh 回報命中的最深一層規則，所以沒有被它的子規則接走的事件全部停在 level 1、
  從未寫出。上線 30 天後實測，所有 agent 在這些路徑都沒有任何內建檔案完整性告警；
  一台正式主機的 `/root/.ssh/known_hosts` 變更在 agent 的資料庫裡，卻不在任何告警裡。
  該規則已退役，每條 Linux 規則改為自帶路徑條件；監控某路徑帶來的雜訊改在 agent 端忽略，
  也因此不佔用有上限的資料庫。

- 3.0 的其他 Linux 修正：906204（30 天 3,006 筆，全錯）改為只看家目錄中新增、且有執行位元
  的檔案；906230／906231 改讀被執行的腳本路徑而非直譯器，終於能命中套件安裝腳本；
  906213 不再和 906211 搶同一筆紀錄；Playwright、Puppeteer 的瀏覽器與會自我更新的命令列工具
  從自己的版本目錄執行時降為 level 3（30 天 971 筆 level 10 與 181 筆 level 12 關聯全是這些）；
  debconf 在 `/tmp` 的設定腳本也降為 level 3。

- Windows：直接在壓縮檔裡執行程式；從家目錄自建資料夾、OneDrive 重新導向的桌面／文件／下載、
  `C:\Windows\SystemTemp` 執行；非 PowerShell 的程序把執行檔寫進下載位置 —— sftp、SMB、
  從 USB 複製，這正是我們環境實際使用的交付方式，之前完全沒有告警；從上述位置執行的免安裝
  遠端控制工具（依檔案內的產品名稱判斷）與穿隧工具，level 12；以及搭配 Sysmon 15 時，
  執行檔內容被存成非執行檔名稱。下載標記規則原本比對到 Sysmon 兩筆事件中錯的那一筆，
  906122 因此不可能觸發；現在讀 `Zone.Identifier` 那一筆。套件群組會收集 AppLocker 事件，
  906110／906111 之前從沒看過任何一筆。

- 規則 906167 修正內建規則 92213：它的副檔名比對沒有結尾錨點，`.json` 會被當成 `.js`。
  30 天內它的 level 15 告警有 82% 根本不是執行檔。

- **jt-malware-hash 1.3。** 它的 level 1「基礎」規則幾乎命中同類的每一個事件，可能把旁邊的
  內建偵測靜音，和 906200 是同一種錯。檔案完整性的查詢讀的是規則端不存在的欄位名稱，
  所以從未執行過；現在直接掛在內建規則下。Sysmon 的查詢已移除：其中兩條掛錯了事件，
  而且 Sysmon 把雜湊印成一串合併的字串，CDB 查詢無法比對。jt-portable-detect 不再依賴
  本套件的規則，兩者請一起更新。

- **jt-zimbra 2.7：規則 100808 終於能觸發。** 它回報「原廠 Zimbra 檔案內容被改寫」（level 13），
  卻從未觸發過：同層的 100800 先接走網站目錄裡的每一個事件，而 100800 的子規則 100801 把所有原廠檔案
  變更定為 level 0。現在 100801 只收內容沒變的變動；100808 改為 100800 的子規則，接手其餘的，`lib/ext`
  也適用。已用真實檔案完整性事件驗證：改權限不告警，改內容出現 100808。Zimbra 每次升級都會改寫原廠
  檔案，升級後會有一批這條告警，請重新產生基準清單。

- syscheck 的 `<ignore type="sregex">` 是 OS_Match，特殊字元只有 `^ $ | !`。套件 agent
  設定裡用了方括號、括號或反斜線的樣式，實際上是在找這些字元本身。已全部改寫，並有測試把關。

- 已測試 Wazuh 4.14.8：API 與 4.14.7 逐一相同，套件的規則 ID 也不與其內建的 4,515 條規則衝突。
  瀏覽器測試改以模擬的 4.14.8 執行，並涵蓋語言選單與部署說明（共 21 條旅程）。

- preflight 的「文件宣稱的數量」檢查把「第 1、2、12 項」讀成「共 12 項」。項目編號不再被計數。

## v1.9.0（2026-09-16）

- **新套件 jt-alert-digest。** Wazuh manager 的郵件管道通常本來就有、也本來就通，
  讓它沒有用的是格式：`wazuh-maild` 會把 `full_log` 原文加上每個解碼欄位再印一次，
  還把一小時內的告警串成一封。在正式機實測，一封信有 17 則通知、數千行，
  而其中唯一真正的偵測被壓在 14 則來自建置主機的告警底下。
  這個套件把相同（規則, 主機）的告警折成一組，只留能說明發生什麼事的欄位，
  每次執行送一封；同樣那 17 則會變成約 40 行。

- 它沒有自己的設定檔。`smtp_server`、`email_from`、`email_to` 與 `email_alert_level`
  都從 manager 的 `ossec.conf` 讀 —— 那裡本來就為了 `wazuh-maild` 設好了，
  所以兩邊不會走樣。

- 信件是 HTML，並附純文字備援。這不是裝飾：第一版用空白對齊欄位，
  結果每個郵件客戶端都把長行重新折行、對齊全毀，讀起來並不比它要取代的東西容易。
  主旨固定用純 ASCII 也是同一類理由 —— 只要有一個非 ASCII 字元，
  主旨就會變成 MIME 編碼字串，而有些客戶端會原封不動顯示給讀信的人看。

- 規則 131100 存在的理由是：通知程式沒辦法用通知宣告自己壞了。
  失敗改成寫進 manager 的事件佇列，讓它出現在使用者本來就會看的主控台。

- **jt-zimbra 2.6 補上了一個從 v1.7.2 起就在我們自己的 manager 上運作、
  卻從來沒有回到套件裡的修正。** 規則 100807 原本是一條涵蓋 `jsp` 到 `elf`
  全部副檔名、而且不看檔案權限的規則；在一台開發主機上 15 天產生 6,133 筆 level 12，
  其中 5,538 筆是 `.py`，多數是沒有執行權限位元的原始碼，根本不可能被執行。
  現在依「這個副檔名要不要 x 位元」拆開：100807 留下由容器載入、不看權限的
  網頁應用產物，100809 收下腳本與二進位檔並要求執行權限位元。
  實測：0755 的 `.py` 命中 100809，同一個檔案 0644 時不告警。

- **排除建置與測試工具鏈的暫存目錄**，由 jt-portable-detect 的規則 906234
  與 jt-zimbra 的規則 100810 負責。在一台共用建置主機上實測，
  光那一台一天就產生 399 筆 level 12，佔全站 level 12 以上的 91%，
  把同一天 36 筆真正的偵測 —— 掃描器在探測反向代理有沒有外露的組態檔 ——
  整個壓在底下。

- 也要說清楚這條規則做不到什麼。那台主機有 116 個這種目錄、13 萬 1,953 個檔案，
  名字由寫 CI 腳本的人各自決定，前置字串清單永遠追不完。
  這條規則涵蓋的是跨站台穩定的工具鏈慣例；站台自己的路徑請用保留的
  906225-906229 號段。而在建置主機上，更好的做法是在規則之前就處理掉：
  被規則排除的路徑不會產生告警，卻仍然佔用一個檔案完整性條目，
  而那個資料庫有全域上限。

- **第 21 項發版前檢查。** 建置暫存目錄的樣式在兩個套件裡各有一份，
  因為套件可以各自獨立安裝，誰都不能假設對方的規則存在。
  重複本身可以接受，重複悄悄走樣不行，所以 preflight 現在會在兩份不一致時擋下發版。

## v1.8.0（2026-09-14）

- **全面支援日文。** 介面、兩份 README 份量的文件、安全政策、測試計畫、
  整份變更記錄、專案頁面與疑難排解頁，現在除了英文與繁體中文之外，
  都有日本語版本。安裝腳本會依機器語系選擇疑難排解頁，
  日文系統會連到日文那一份。

- 介面每種語言翻譯 629 條字串與 111 條帶變數的規則式。引擎幾乎不需要改 ——
  `I18N[lang]` 本來就以語言為鍵 —— 真正改的是切換鈕，
  現在循環 EN → 中文 → 日本語，並顯示下一個要切換到的語言。

- **有七條翻譯規則式從來不可能命中任何東西。** 為了翻譯而逐行讀過那個區塊時發現，
  七條正則字面量寫成了雙反斜線：JavaScript 正則裡的 `\\d` 比對的是
  「一個反斜線加上字母 d」，不是數字。它們從寫下來那天起就是死的，
  位置都在規則套件與規則集重載那一帶。這種錯沒有任何東西會抓 ——
  檔案解析得過、項目載入得了，字串就只是保持英文。現在有測試會抓了。

- **兩個新測試與兩項新的發版前檢查，四個第一次跑都失敗。**
  各語言必須翻譯相同的鍵集合，否則缺少的鍵會在已翻譯的頁面中間露出英文。
  文件必須連結到自己的每一種語言版本 —— 用「看實際存在什麼」來判斷，
  而不是靠一份要有人記得擴充的清單。

- **除了那七條死掉的規則式，新檢查還找到這些。** 舊的專案名稱在改名兩週後仍留在
  `SECURITY.md` 與兩份變更記錄的標題裡，因為名稱檢查列的是五個檔案、
  而不是看所有發佈內容；現在它看全部。`SECURITY.md` 的支援版本還寫著 1.4.x。
  專案頁面宣稱 163 項測試、62 項瀏覽器檢查、十七條旅程、十六項機械檢查 ——
  四個數字全都落後三個版本以上。測試計畫裡那份檢查的編號清單，只列到第十一項。

## v1.7.5（2026-09-14）

- **新增可搜尋的安裝與升級疑難排解頁，安裝腳本會在失敗時指向它。**
  腳本以 `set -e` 執行，第一個失敗的指令就會結束整個流程 ——
  而那個指令自己的錯誤訊息往往已經捲過去了。使用者看到的就只是一個提示字元，
  沒有任何說明。

- 安裝腳本現在會攔下失敗，印出行號與結束碼，並給出對應語言的頁面網址。
  它也補上了先前抓不到的情況：`systemctl start` 只要服務被啟動就回報成功，
  所以「起來後隨即死掉」的服務會被當成安裝完成。現在會等待、確認，
  並顯示最後十五行記錄。

- **連結依機器的語言決定。** 中文系統連中文頁，其餘一律連英文頁。
  由於 `curl ... | sudo bash` 通常會重設環境變數，
  語系的判斷先看 shell 變數，再看 `/etc/locale.conf` 或 `/etc/default/locale`
  —— 後者才是能撐過 sudo 的那一份。

- 頁面回答的是安裝腳本真正在做什麼、真正會斷在哪裡：
  Debian 12 與 Ubuntu 23.04 以後的 `externally-managed-environment`、
  沒有 `pip` 或連不到 PyPI、隔離網段的 manager 下載失敗、服務起不來、
  升級看起來什麼都沒變，以及完整的離線安裝與升級步驟。
  頁面有目錄、有搜尋（搜尋整則答案而不只是標題 ——
  使用者多半會直接貼他拿到的錯誤訊息），並有另一種語言的連結。

- 其中兩則記錄的是行為而非故障，因為知道就等於解決：
  `config.yaml` 永遠不會被覆蓋；而服務設定檔每次執行都會被重寫，
  所以客製過的設定應該放進升級碰不到的 systemd drop-in。

## v1.7.4（2026-09-09）

- **套件自己的檔案監控正在破壞它周圍的檔案完整性監控，而這件事比它產生的告警更重要。**
  在一台建置主機上實測：`/tmp` 底下有 104,019 個檔案，而 Wazuh 預設的整個 FIM
  資料庫上限是 100,000。agent 的記錄檔充滿
  「Reached maximum files limit monitored」與
  「Real-time inotify kernel queue is full. Some events may be lost.」。
  後果不是雜訊 —— 是 `/etc`、`/bin`、`/usr/bin`、`/root/.ssh` 不再被可靠地監控，
  而除了那兩行警告之外沒有任何東西會告訴你。

  agent 設定現在把暫存目錄的遞迴限制在深度 2：104,019 個檔案變成 2,021 個，
  而套件要找的形狀 —— 安裝程式解壓到 `/tmp/<某目錄>/setup` —— 仍在深度 2。
  在那台主機上產生誤報的東西全都在深度 3 以上。

- **syscheck 算不出雜湊的檔案，不再被當成可執行檔。**
  同一台主機五天內產生 3,755 筆 level 10 告警（單日最高 2,791 筆），
  其中 3,496 筆 —— 93% —— 有同一個形狀：權限 `rwxrwxrwx`、大小不為零、
  而 SHA-256 是「完全沒有內容」的雜湊。那是符號連結。
  符號連結的權限永遠是 0777，所以在只看權限的規則眼中每一個都像可執行檔；
  光是 pytest 就貢獻了 1,957 筆 —— 它每次執行都會重寫 `pytest-current` 連結。

  這是 `/dev/shm` 那個教訓的另一個方向：上次權限位元是真的但沒有意義，
  這次那個權限位元屬於連結而不屬於檔案。雜湊才是誠實的判別式 ——
  程式有內容，Wazuh 算得出它的雜湊。

- 一併排除：git hook 範例（每個倉庫都以 0755 附帶，貢獻 194 筆），
  以及資產類副檔名（色彩描述檔、字型、網頁資產）加入既有的非執行檔清單。

- 代價寫在規則裡，與 `/dev/shm` 的處理一致：一個位在暫存目錄、指向所有受監控路徑
  之外的酬載的符號連結，會落進這條排除。但執行仍然由規則 906211 抓到 ——
  auditd 提供的證據，是檔案權限偽造不來的。

## v1.7.3（2026-09-08）

- **Linux 執行規則第一次有了資料，同時 v1.7.1 記下的一個結論被證明是錯的。**
  兩件事來自同一次作業：把套件的稽核規則放到一台真的有 auditd 的主機上，
  然後看一筆真實事件跑完整條鏈。

- **真正缺的只有一個檔案。** 套件所屬 agent 群組裡的兩台都產不出執行事件
  —— 一台自二月起就斷線，另一台沒有稽核服務 —— 而真正在跑 auditd 的兩台
  不在該群組裡。它們也不需要進來：既有群組本來就在送
  `/var/log/audit/audit.log`，而管理端規則看的是 audit key，不是群組成員身分。
  把套件的規則檔放進 `/etc/audit/rules.d/` 就是全部的解法，
  下一次從 `/tmp` 執行時規則 906211 隨即以 level 12 觸發。

- **更正 v1.7.1。** 該版記載「`audit.exe` 與 `audit.execve.*` 永遠不會出現在
  同一個事件裡」，並據此改寫了一條規則。真實事件推翻了它：同一筆告警同時
  帶有來自 SYSCALL 的 `exe`／`key`／`uid`、來自 EXECVE 的 `execve.a0`／`a1`，
  以及來自 PATH 的 `file.name`／`file.inode`／`file.mode` —— Wazuh 會把它們組起來。
  錯的是方法：`wazuh-logtest` 一次只重播一行，因此只看得到那一行的欄位，
  無法用它推斷哪些欄位會共現。規則本身仍然可用、未更動，錯的只是它的理由。

- **執行類告警改為指出檔案，而不是解譯器。** `-w /tmp -p x` 的監看命中的是路徑，
  但 `audit.exe` 存的是被執行的映像：帶 shebang 的腳本會顯示 `/usr/bin/dash`，
  於是告警說的是「一個 shell 從暫存檔案系統執行」，讀的人什麼也得不到。
  `audit.file.name` 才是命中監看的那個檔案。兩者現在都放進告警、檔案在前 ——
  已在正式 agent 上驗證，同一個探針從
  `- /usr/bin/dash uid: 0` 變成
  `- /tmp/jt-portable-probe2.sh via /usr/bin/dash uid: 0`。

## v1.7.2（2026-09-08）

- **三個誤報來源，每一個都以 47 天的正式環境資料量測，不是憑推測。**
  回頭檢視套件實際產生了什麼，比 v1.7.1 新增的涵蓋更有價值 ——
  同一份檢視顯示，那些新規則在這個環境裡幾乎不會觸發。

- **Windows：WinGet 與 DISM 正在以 level 10 告警。** 使用者 Temp 執行的
  37 筆告警中，4 筆是 WinGet 在暫存它正在安裝的套件，3 筆是
  `DismHost.exe` —— Windows 的服務元件。一條對微軟自家工具都判斷錯誤的
  level 10 規則，會教會維運人員 level 10 不代表什麼；這正是本套件在檔案類
  規則上已經記錄過的教訓，如今在執行偵測這一側重演。兩條排除比對的都是
  這些工具產生的**路徑形狀**而非檔名：一個叫 `DismHost.exe` 但不在服務用
  GUID 目錄下的執行檔，仍然會告警。

- **盤點把套件管理器的快取當成未簽章執行檔。** 該規則四分之一的量
  —— 221 筆中的 53 筆 —— 來自 `uv`：內附的 CPython 直譯器與解開的
  wheel 快取。它們未簽章是因為 Python 發行版本來就沒簽，不是因為有人
  帶了工具進來。套件**早就排除了這些路徑**，但只掛在檔案完整性規則底下，
  盤點規則從來沒被加進那條排除。這與 v1.7.1 在 Linux 執行規則上發現的是
  同一種形狀的錯誤（執行規則零排除、檔案規則四條）：排除式存在，
  卻沒有掛上所有會產生該誤報的父規則。

- 已在正式的 4.14.7 主機上驗證。盤點排除以 `wazuh-logtest` 確認，
  包含反例：同一個目錄樹下的 Ventoy —— 一個真正的免安裝工具 —— 仍然回報，
  而雜湊與簽章不符仍維持 level 12。Windows 的比對式則以正式告警中取出的
  真實路徑檢查。

- 值得記下的一點：當父規則被後載入檔案中的 `overwrite="yes"` 取代時，
  **子規則仍然有效**。本環境正是以那種方式把盤點規則降級，而新的排除
  正確地掛上了取代後的版本。這是測出來的，不是假設的。

## v1.7.1（2026-09-08）

- **可攜式程式偵測改成問「程式有沒有被執行」，而不只是「檔案在哪裡」。**
  套件共六項變更，每一項都是修掉可驗證的錯誤，而非為了擴大涵蓋而擴大。

- **Windows：有五種執行路徑原本看不到。**
  使用者目錄那條規則把 `Public` 寫在路徑的第三段，代表的是
  `C:\Users\<使用者>\Public\` —— Windows 沒有這個目錄。真正的共用資料夾
  `C:\Users\Public\` 少一段，因此完全漏掉；那個分支從寫下來的那天起就沒命中過
  任何東西。另外補上：使用者家目錄根層、系統 Temp 目錄、ProgramData，
  以及**直接從網路共享執行**。最後一項影響最大 —— 該區段每條規則都以
  `^[A-Z]:` 開頭，UNC 路徑沒有任何一條規則接得住，而從共享執行工具
  正是可攜式程式最常見的來源之一。

- **Windows：新增一條規則讀「怎麼被啟動的」。** 檔案放在 Downloads 說明不了它有沒有被用；
  父程序是 `explorer.exe` 代表有人親手雙擊。這才是本套件存在的目的，
  而在此之前沒有任何規則在問這件事。

- **Linux：執行類規則完全沒有排除**，而檔案類規則有四條。
  Ansible 會把每個要跑的模組放進暫存目錄再執行，所以跑一次 playbook
  就是每個 task 一則 level 10；Salt、Chef、Puppet、cloud-init 與 RPM
  安裝後腳本都是同一個形狀。新增兩條排除涵蓋它們，比對的是這些工具
  自己產生的暫存路徑，而不是攻擊者可以自選的程序名稱。
  **刻意不排除 `/dev/shm`**：沒有任何組態管理工具在那裡作業。

- **Linux：以解譯器執行的腳本原本完全看不見。** `-p x` 的稽核監看是在
  「檔案被以執行權限存取」時觸發，而 `bash /tmp/tool.sh` 不會觸發它 ——
  被執行的是 `/bin/bash`，腳本只是被讀取。而可攜式工具有很大一部分就是腳本。
  新規則改讀解譯器的參數，而不是它的路徑。

- **修掉一條永遠不可能觸發的關聯規則。** 重複執行的關聯規則帶著
  `same_source_ip`，但它要求的欄位在 auditd 事件裡並不存在 ——
  那是本機的行程執行，沒有網路對端。Wazuh 自己的兩個 auditd 規則檔
  使用該條件的次數是 0，本套件的 Windows 對應規則也沒有用。

- 已在正式的 4.14.7 主機上驗證。`wazuh-analysisd -t` 可乾淨載入；
  `wazuh-logtest` 逐情境確認 Linux 規則，**包含「不該命中」的反例**。
  Windows 的比對式則以正式環境取出的真實欄位值檢查 ——
  那些值每個分隔符都帶兩個反斜線。

- 過程中記下的一件事，因為它讓規則重寫了一次：`audit.exe` 與
  `audit.execve.*` **永遠不會出現在同一個事件裡**。auditd 一次執行會產生
  SYSCALL 與 EXECVE 兩筆記錄，Wazuh 當成兩個獨立事件解碼，且沒有任何機制
  把它們接起來 —— 所以同時指定兩邊欄位的規則會乾淨地載入、然後永遠不觸發。

## v1.7.0（2026-09-05）

- **本工具現在同時支援 Wazuh 4.x 與 5.x，而且是「問了才決定」。**
  伺服器版本在**建立連線當下**讀取一次——依序試 `/cluster/nodes`、
  `/cluster/local/info`，最後才是 `/manager/info`（它只存在於 4.x，
  因此不能排第一）——再轉成一張特性表供各路由查詢。

  這不是「4 或 5」的二選一開關。每項特性都帶著「哪個主版本加入／移除」，
  未來出新版時只要加一個界限，不必回頭找散落各處的判斷。

- **為什麼需要。** Wazuh 5.0-beta5 移除了本工具呼叫的 49 個 API 端點中的 21 個。
  對照官方規格實際比對：端點從 150 個降為 73 個，
  `/rules`、`/decoders`、`/lists`、`/logtest`、所有 `/manager/*`、
  `/syscollector/*` 與 `/active-response` 全部消失。
  原始碼樹中 `etc/rules` 已不存在，`analysisd` 由新的 engine 取代、
  規則集改為 YAML 而非 XML，CDB 清單則變成 key-value 資料庫。

- **連到 5.x 伺服器時會看到什麼。** 規則、規則套件、資產清單三個分頁會隱藏，
  因為它們背後的東西都被移除了；代理程式、群組、節點、使用者、統計、
  記錄分頁維持不變。功能已不存在的路由回應 **501** 並指明伺服器版本與缺少什麼，
  而不是把已移除端點的 404 原封轉出——那會讓人以為是本工具的臭蟲，
  而不是伺服器版本的差異。

- **讀不出版本時一律全部啟用。** 因為讀不到字串就默默關閉功能的工具，
  比起「照常嘗試並回報伺服器真正的錯誤」更難診斷。
  本版之前建立的既有 session 也基於同樣理由繼續正常運作。

- 已對正式 4.14.7 manager 驗證：偵測到 `4.14.7`、11 項特性可用、
  1 項（5.x 專有的端點）正確判定為不可用。5.x 的行為則由瀏覽器旅程中的
  第二台 mock 伺服器涵蓋——在沒有真實 5.x 環境可指向時，那是唯一的驗證方式。

- 178 項測試、19 條旅程 81 項瀏覽器檢查，其中 12 項測試涵蓋版本層，
  包含一項由應用程式自己的路由表推導的測試，
  確保日後新增的路由不會無聲地漏掉守衛。

## v1.6.21（2026-09-04）

- **/dev/shm 的修正已在實際引擎上完成端到端驗證。**
  在 manager 上暫時監控 `/dev/shm` 並建立兩個檔案就分出來了：
  `jt_probe_kdevtmpfsi` 觸發規則 906203（level 6），
  `jt_probe_mailbox_0_shm` 則**完全沒有告警**，如預期被 906224 抑制。
  設定事後已還原。

  這一步有其必要，因為這條規則沒有別的方式可驗。
  `wazuh-logtest` 是把記錄行送進解碼器重放；
  而檔案完整性事件是在 manager 內部產生、從不經過解碼器，
  所以它只會被當成一般 JSON，走不到任何規則。
  而「等真實事件重現」也證明不了什麼——原因見下。

- **更正 v1.6.20 的說明。** 該處寫「一週 53 筆誤報」，讀起來像是持續發生。
  實際上它們是在單一主機上、**四小時內一次爆發**，前後各七天毫無動靜。
  修正內容不變，而且拿掉數量論證之後理由反而更紮實：
  那 53 筆**每一筆都是錯的**，而且不論頻率高低，
  FIM 在結構上就分不出 ELF 執行檔與共享記憶體段。
  爆發型分布正是應用程式重啟時的樣子，所以它會重複發生。

- **README 不再放版本更新內容。** 英文版原本有一段「What's New」停在 1.6.1，
  而它上方的 badge 寫著 1.6.19——多一個地方記錄版本，就多一個地方會忘記更新。
  發版前檢查現在會在這種區段重新出現時失敗。
  更新記錄只放在 CHANGELOG，README 附連結即可。

## v1.6.20（2026-09-04）

- **Linux 的免安裝程式偵測裡，有一條 level 12 規則每次觸發都是錯的。**
  規則 906203 只要 `/dev/shm` 出現任何具執行權限的檔案就告警。
  在正式環境實測，它在單一主機上於**四小時內一次爆出 53 筆**，
  前後各七天則毫無動靜。這 53 筆**每一筆都是 POSIX 共享記憶體物件**——
  某郵件應用程式建立的記憶體段、互斥鎖與事件物件，權限 0777，
  那是 `shm_open()` 的正常行為。爆發型的分布很重要：
  應用程式重啟、或 FIM 第一次掃到該目錄時就是這個樣子，所以它會重複發生，不是一次性事件。

  這條規則對權限的判斷沒錯，錯在它以為那代表什麼。
  FIM 回報的是路徑、權限、大小與雜湊，**看不到檔案的 magic bytes**，
  因此分不出 ELF 執行檔與共享記憶體段。現在降為 level 6 並如實描述它知道的事，
  IPC 命名慣例由規則 906224 排除。已對全部 53 筆真實路徑逐一驗證，
  也驗過 `kdevtmpfsi`、`xmrig` 等七個惡意程式常用名稱——那些仍然會告警。

  從 `/dev/shm`「執行」維持 level 12（規則 906211），
  因為 auditd 證明的是程式真的跑了，而不只是檔案出現了。

- **套件現在會安裝 Linux 規則所依賴的 agent 端收集設定。** 先前完全沒有。
  註解中提到的 auditd 規則檔**根本不存在**，所以規則 906210、906211
  從來不可能觸發；而檔案類規則依賴的監控，也從來沒有人設定過。

  新增：agent 群組 `portable-detect`，以即時模式監控 `/tmp`、`/var/tmp`、
  `/dev/shm`，以排程掃描監控使用者下載目錄，並讀取稽核記錄；
  另附 auditd 用的 `jt-portable.rules`，它會隨群組目錄**送達 agent**，
  而不是留在管理端。`/home` 的監看預設註解關閉，並寫明理由：
  它準確但吵，這個取捨該由管理者決定。

- **新增規則 906212**：從 `/tmp` 執行一次可能是安裝程式；
  十分鐘內執行六次，就是有東西住在不該住人的地方。

- 套件的 agent 群組現在可以攜帶 `agent.conf` 以外的檔案（`agent_group.files`）。
  檔名會驗證、既有檔案永不覆蓋，安裝失敗回滾時也會一併移除。

- 發版前檢查原本會拒絕合法的 agent 設定檔：`agent.conf` 是片段而非完整文件，
  含多個 `<agent_config>`（不同 `os` 屬性）是它的正常形態。現已改為整體解析。

- 已在正式 4.14.7 叢集驗證：`wazuh-analysisd -t` 乾淨、
  兩節點重載無警告且檔案 md5 一致，每種情境都用 `wazuh-logtest`
  在 master 驗過、再到 worker 驗一次——包含一個「不該命中」的反例。

## v1.6.19（2026-09-01）

- **授權改為 AGPL-3.0。** 專案原本是 Apache-2.0，那允許他人做出閉源衍生品。
  GPL-3 可以擋住閉源**散布**，但這是一套**線上管理主控台**，
  而 GPL 的義務由「散布」觸發：把修改過的版本架成服務給別人用，並不算散布。
  AGPL 第 13 條堵住這個缺口，介面中也已附上該條要求的原始碼提供連結。

- **瀏覽器旅程，已自動化。** `tests/e2e/run.sh` 會在真實瀏覽器中、
  對 mock 過且有狀態的 Wazuh API 執行 17 條旅程、65 項檢查。
  單元測試只能觸及 Flask 路由、只能確認前端語法可解析；
  而使用者真正在做的事——切換分頁、勾選列、確認對話框、閱讀表格——
  跑的是沒有任何測試碰過的程式碼。

  這套工具**以與正式環境相同的方式啟動應用程式**。早期版本直接呼叫 `app.run()`，
  那會跳過標頭強化，於是檢查立刻回報 `Server` 標頭洩漏 werkzeug 版本。
  那是「測試工具測到了另一支程式」，也正是現在共用啟動路徑的原因。

  寫這些旅程時也發現了一件關於介面的事：它會定時自動更新，
  而更新若落在「輸入完」與「按下按鈕」之間就會重繪對話框——
  前一刻還檢查正常的對話框，按下去時按鈕已經不在了。

- **新增五項發版前檢查**，而且**第一次執行時全部都失敗**：

  README 的標題也帶著版本號，但一直沒有任何機制在看它——
  它停在 v1.6.0 長達九個版本，而下方的 badge 是正確的。
  「一種授權，各處寫法一致」，而不是 badge 寫 AGPL、七個套件 manifest 寫 Apache。
  專案名稱統一為小寫的 `jt-wazuh-mgr`，而不是三種寫法並存。
  圖示資產存在且有被引用。介面有提供原始碼——在 AGPL 之下，那是授權條款，不是貼心功能。

- **專案有自己的圖示了。** 先前用的是作者的公司標誌。
  這個是專案自己的：一個管理者連著一群代理程式，
  以「在 16 像素下仍可辨識」為前提繪製，隨附 SVG、六種尺寸的 PNG，以及多尺寸的 `.ico`。

- **專案網站終於說明了這個專案在做什麼。** 規則套件先前完全沒提到，
  而那正是 Wazuh 本身沒有對應答案的部分。
  新增：七個套件各自偵測什麼；叢集會同步什麼、又把什麼留給你自己處理；
  以及發版前會驗證什麼——包含「沒有驗證什麼」。

- 對外名稱統一為 `jt-wazuh-mgr`，介面內也是。

## v1.6.18（2026-09-01）

- **規則集重載現在會顯示 analysisd 的警告。** 當某個節點載不進某份 CDB 清單時，
  重載的回應長這樣：

  ```
  error: 0   message: "ok"
  data: ["List 'etc/lists/x' could not be loaded. Rule '199990' will be ignored."]
  ```

  一個「成功」的重載，卻夾帶著「某條規則剛剛被停掉」的消息。
  單節點重載原本只讀 `failed_items`，於是回報乾淨的成功、把警告丟掉。
  現在會回傳並以對話框顯示（而非 toast），
  因為「規則有載入、卻永遠不會命中」值得讓人停下來看一眼。

  這是實測得到的，不是推論：在正式叢集上，一條讀取未宣告清單的探測規則
  在 worker 上產生了完全相同的警告、什麼都沒命中，
  而在補上宣告的那一刻就開始正常命中。

- **叢集重載不再把固定的成功訊息當成警告列出。** 原本每次乾淨重載，
  每個節點的警告欄都會顯示「Ruleset reload request sent successfully.」，
  這會訓練人略過那一欄——而真正的警告就是出現在那裡。

- v1.6.17 的說明寫「載入不報錯、重載不警告」。前半對，後半錯：
  analysisd 會警告，只是出現在一個看起來成功的重載回應裡。
  本版已更正該處說明、測試計畫與程式註解。
  這也正是本版存在的理由——資訊一直都在，是工具把它丟掉了。

## v1.6.17（2026-09-01）

- **含 CDB 清單的套件，現在會在叢集的每個節點上宣告，而不只是工具所在的那一台。**
  叢集會同步 `etc/rules`、`etc/decoders` 與 `etc/lists`，
  但 `ossec.conf` 在它自己的 `excluded_files` 裡（與 `ar.conf` 同列）。
  於是規則和清單檔都送到了每台 worker，它們依賴的 `<list>` 宣告卻留在 master——
  而清單未宣告的規則會被載入、卻永遠不可能命中。analysisd 其實有講，
  但那是**「成功」重載回應裡的一則警告**——不是錯誤、不會擋下任何事，很容易被忽略。
  worker 正是處理 agent 事件的節點，所以在 master 加 worker 的叢集上，
  這些偵測根本沒有運作，而且沒有任何機制說出來。

  七個套件中有四個含 CDB 清單、受此影響：`jt-ioc`、`jt-malware-hash`、
  `jt-portable-detect`、`jt-zimbra`。

  宣告現在改走 Wazuh API（`PUT /cluster/{node_id}/configuration`），不需要任何前置設定。
  若失敗則退回 SSH，使用的是節點設定編輯器早就在用的那份**選用**的逐節點設定。
  每次寫入之後都會**讀回驗證**——因為回應 200 只代表上傳被接受，
  不代表檔案裡真的就是送出去的內容。

- **連不到 worker 時該怎麼辦，現在是一個明確的決定，而不是預設行為。**
  安裝會中止並回滾，並列出節點名稱、位址與原因，同時說明該怎麼做：
  替該節點設定 SSH，或手動把 `<list>` 加進它的 `ossec.conf` 再重載。
  若只要裝在本機一台，請在請求中加上 `local_only` 重送。

  選擇這麼做時，缺少宣告的節點會被記進套件的安裝狀態，
  而且每次開啟套件詳細資訊都會顯示。安裝當下閃過一次的警告，
  等到有人開始納悶「worker 怎麼都不告警」時，早就不見了。

- 移除套件時也會從其他節點撤掉宣告，連不到的節點會寫入記錄，
  而不是留著一個沒人知道的宣告。

- 新增 13 項測試，總數 159 項，涵蓋宣告文字本身、peer 寫入路徑、
  「接受寫入卻沒生效」的節點、重複宣告不會再寫一次、中止並回滾的路徑，
  以及 `local_only`。

## v1.6.16（2026-09-01）

- **三個輸入驗證缺口，是在補寫缺少的測試時發現的。** 82 條路由中有 45 條
  完全沒有任何測試。補寫的過程揪出三個真實缺陷，全都在「會改動東西」的路由上：

  `..` 是合法的群組與節點名稱。兩個驗證器背後的樣式都允許 `.`，
  所以全部由點組成的名稱可以通過，而這些名稱會被代入 API URL 與路徑中。
  兩個驗證器現在都會拒絕 `.`、`..`，以及任何含有 `..` 的名稱。

  兩條群組成員異動的路由，會把收到的代理程式 ID 原封不動往下送、完全沒驗證，
  儘管專案裡早就有一個做對的輔助函式，而且已經有六條路由在用它。

  三者之中最嚴重的：Queue DB 清除直接迭代 `agent_ids`。字串是可迭代的，
  所以 `{"agent_ids": "001"}` 會變成 `['0', '0', '1']`——三個各自都能通過驗證的
  ID——而這條路由會刪除 queue DB 檔案並重新啟動它收到的每一個 ID。
  代理程式 `0` 就是 Manager 本身。四條路由現在都改用共用的輔助函式，
  它要求必須是非空的清單。

- **新增第二個測試模組 `tests/test_ui_operations.py`，涵蓋會改動東西的路由。**
  20 項測試，涵蓋群組、節點、代理程式、套件與設定操作：不安全的名稱、
  路徑遍歷、非清單的請求內容、XML 外部實體，
  以及「以關鍵字而非路徑指定檔案」的下載路由。

  破壞性路由只走被拒絕的路徑。其中好幾條在驗證通過後會呼叫外部指令或刪除檔案，
  而執行這些測試的機器通常是正式運作中的 Manager。值得斷言的是防護本身。

  認證測試現在改由 app 自己的 `url_map` 推導路由清單，
  不再是手寫的八條，所以日後新增的路由會自動被涵蓋，不必靠人記得補測試。
  測試總數為 146 項。

- **新增測試計畫，中英文各一份**（[TEST-PLAN-zh-TW.md](TEST-PLAN-zh-TW.md)），
  涵蓋五個層次——自動化測試、機械檢查、資安掃描、瀏覽器人工清單、部署——
  並直接寫明目前仍未涵蓋的部分：沒有 DOM 層級自動化、沒有負載測試、
  沒有跨版本升級測試，偵測規則是人工驗證而非在 CI 中驗證。

- **IOC 套件的 IP 清單更名為 `jason_tools_threat_ip`。** 原名是
  `jason_tools_blacklist`。這個字帶有與檔案內容毫無關係的種族意涵，
  而「情資來源中出現過的位址」本來就能講得很清楚，不需要用它。
  更新程式一併改名，30 處規則參照也全部跟著改。

  CDB 清單改名不是單純的字串取代，因為叢集會同步 `etc/lists`、
  **但不同步 `ossec.conf`**。每個節點都要有自己的 `<list>` 宣告，
  而指向未宣告清單的規則會被**無聲忽略**——載入時不報錯、
  重載時不警告，就只是永遠不觸發。目前兩份宣告刻意並存；
  等新名稱運作夠久、確認穩定後，才會移除舊清單。

- **兩個情資來源修回來了，先前是被我漏掉的。** v1.6.14 改寫更新程式時
  無聲漏掉原設定裡的三個來源，清單從 259,839 筆掉到 220,957 筆——
  15% 的覆蓋率損失，而且沒有任何機制回報，因為變短的清單仍然是有效的清單。
  Tor 出口節點與 matthewroberts 情資清單已復原；第三個 maltrail 則是
  上游確實已停止服務。清單回到 247,383 筆。

  更新程式本來就會拒絕安裝「筆數少掉一半以上」的清單。這個門檻太寬鬆，
  攔不到這次的情況；而且該檢查只跟前一次執行結果比較，
  所以「損失發生在改寫程式的那次變更裡」這種情形，程式本身抓不到。
  現在來源改為一行一個、並標註各自貢獻的筆數，
  少一個來源用讀的就看得出來，不必等到去數輸出結果。

- **Zimbra 規則 100990 選擇移除而非修復。** 它比對的雜湊清單隨附時
  只有一筆佔位符，所以這條 level 15 規則從未觸發、也不可能觸發。
  檢查時又發現兩個問題：它讀取名為 `sha256` 的欄位，
  但檔案完整性事件帶的是 `syscheck.sha256_after`；
  而且 jt-malware-hash 套件的規則 100141 早就在做同一件事，
  比對的是每晚重建、約 110 萬筆的清單。
  要對檔案完整性事件做雜湊比對，請安裝該套件。

- **可攜式程式白名單改為真正的空清單。** 原本有一筆捏造的項目，
  讓清單看起來有內容、實際上沒有核准任何東西。空的才是白名單的正確預設值。
  該檔案改為說明鍵值格式——必須是 Sysmon 回報的完整 `hashes` 欄位、
  含 `SHA256=` 前置字串。這一點並不直覺，而先前只靠一筆假資料的長相來暗示。

- 發版前檢查新增一項：任何仍含佔位符的 CDB 清單一律判定失敗，
  避免再次發佈「指向不可能命中的清單」的規則。

## v1.6.15（2026-09-01）

- **可攜式程式偵測：依一週實際流量調校。** 套件自己的規則其實是好的 ——
  在真實主機上從 Downloads 與 Temp 執行程式，端對端驗證命中 906100 與 906102。
  它們沉默一週是因為那個環境沒有人在執行可攜式程式，這和「壞掉」是兩回事。

  真正壞掉的與真正吵的都在別處。906120、906121、906122 永遠不可能觸發：
  第一條掛在沒有任何 agent 監控的 syscheck 路徑上，另外兩條依賴目前 Sysmon 設定不會產生的事件。
  而 Wazuh 自己的 Sysmon 檔案建立規則七天內產生 4,245 筆告警，幾乎全是噪音：

  | 規則 | 等級 | 七天 | 實際內容 |
  |---|---|---|---|
  | 92205 | 9 | 3,122 | PowerShell 探測自己的執行政策 |
  | 92217 | 6 | 799 | .NET 原生映像產生 |
  | 92200 | 6 | 278 | Windows pool tag 傾印，每次寫兩遍 |
  | 92213 | **15** | 33 | 瀏覽器更新程式解壓縮自己下載的檔案 |
  | 92207 | 12 | 5 | Chrome 安裝程式寫入公用桌面捷徑 |

  規則 906160-906166 精確壓制上述各項，每一條都綁在具體的路徑或檔名上，
  而不是綁在「這個程序可信」—— 因為程序名稱是攻擊者可以自己選的。
  實機驗證：量測期間觸發八次 PowerShell 腳本執行，告警數為零，
  而先前大約每兩分鐘就有一筆。

  一條每次都錯的 level 15 規則比沒有規則更糟，因為它會讓人學會「level 15 不代表什麼」。

- 906120 直接移除而非改寫。Wazuh 的 92200-92217 已經偵測使用者目錄的可執行檔落地，
  而我們加在同一群組下的規則是同層，一旦內建規則先命中就永遠到不了 ——
  在真實主機建立檔案後看到命中的是 92203，證實了這一點。

## v1.6.14（2026-09-01）

- **套件現在會安裝「讓它真正運作」所需的東西。** 先前套件只把規則、解碼器與清單放到 manager 就結束，
  這讓其中幾個套件實際上什麼都沒做：jt-ioc 有 30 條規則比對一份沒人填的 CDB 清單；
  jt-fail2ban 的規則看不到 agent 從未讀取的記錄檔。套件現在可以多帶兩樣東西：

  **更新腳本與排程。** jt-ioc 與 jt-malware-hash 各自帶一支重寫過的更新程式，
  安裝到 `etc/jt-packs/bin/` 並透過 `/etc/cron.d` 排程。兩支都只用標準函式庫（manager 不需要裝任何 pip 套件），
  且全程使用絕對路徑：它們取代的舊工作用相對路徑，cron 沒有 `cd` 就無聲失敗了十個半月，
  而它負責餵養的清單就這樣凍結著。兩支都會在「新清單少掉一半以上」時拒絕覆蓋 ——
  因為來源改格式和威脅變少了，看起來一模一樣。

  **agent 群組。** jt-fail2ban 與 jt-zimbra 帶著規則所依賴的記錄收集設定。
  同名的既有群組永遠不會被覆寫 —— 上面可能已指派 agent，也可能有套件不知道的設定。

  安裝一支以 root 排程執行的程式是特權行為，因此它明列在 manifest、
  安裝前顯示在詳細視窗、結果會回報、移除套件時一併刪除。

- 順帶移除已失效的 maltrail 來源（而不是讓它永遠記錄 404），
  並加入保留位址與知名公共服務的絕不封鎖清單，不論情資來源怎麼說。

## v1.6.13（2026-08-31）

- **fail2ban 的記錄收集與 Zimbra 群組脫鉤。** 套件本身原本就是獨立的，
  但餵給它的 localfile 設定當初加在 Zimbra 的 agent 群組底下 ——
  這讓「我們有監控 fail2ban」實際上變成「我們只監控郵件伺服器上的 fail2ban」。
  fail2ban 會跑在網頁伺服器、跳板機等任何對外主機上；
  收集設定現在放在獨立群組，可指派給任何跑 fail2ban 的 agent，與該主機的其他角色無關。

## v1.6.12（2026-08-31）

- **新增套件：fail2ban。** Wazuh 完全沒有內建 fail2ban 的解碼器與規則 ——
  這是驗證出來的而非假設：每一種真實記錄格式餵給 `wazuh-logtest` 都回 No decoder matched。
  兩台郵件伺服器擋了好幾個月的攻擊，卻沒有任何地方記錄下來。

  封鎖與解除封鎖都會告警，因為這一對才能讓事後判讀完整。
  封鎖對象若是 RFC 1918 位址，等級高於外部位址：外部位址認證失敗是網路日常，
  內部主機這樣做，不是用戶端留著舊密碼，就是那台機器在逐一試帳密。
  關聯規則會把反覆被封鎖的來源升級，內部主機反覆被封鎖則視為可能已遭入侵。

  位址解碼到 `srcip` 欄位，因此可與規則集其他部分關聯，也能被主動回應指令使用。

- 發版前的隱私檢查現在認得 CIDR 記法。帶 `/nn` 後綴的是範圍定義而非主機位址，
  而要分類 RFC 1918 來源的規則本來就必須寫出這些範圍。

## v1.6.11（2026-08-31）

- **所有截圖改以 mock 過的 API 重新拍攝。** 先前發佈的圖片是對正式主控台拍的，
  等於把整份網路資產清冊公開出去：41 台 agent 的名稱、位址、作業系統與版本、
  叢集節點名稱、網址列裡的管理主機名，以及操作者的登入帳號。
  現在改用無頭瀏覽器對完全 mock 的 Wazuh API 拍攝，資料全是虛構的 ——
  而且是刻意挑選來說明每個畫面用途的，這點真實主控台反而做不到。

  有三處外洩是**看了算繪後的圖片才發現、讀程式碼看不出來的**：
  本機節點會標上主機自己的名稱、ossec.conf 檢視器讀的是磁碟上的真實檔案、
  記錄檢視器顯示應用程式最後寫入的內容。截圖沒辦法用 grep 檢查，
  只能發佈前用眼睛看過 —— 發版清單已寫明這一點。

- 補上九個從未有文件的畫面：升級流程、資產清單搜尋、規則套件與其詳細視窗、
  依檔名檢視規則，以及統計。GitHub Pages 的圖庫現在列出全部 19 張。

## v1.6.10（2026-08-31）

- **`tools/preflight.py`：發版清單改成會自己跑。** 裡面每一項檢查，都是因為曾經漏掉過才存在。
  README 與 Pages 網站的版本 badge 停在 1.6.0 連續九個版本沒被發現，而清單上明明就寫著要更新；
  套件裡也曾夾帶真實主機名與客戶端 IP 發佈出去，而規範明文禁止這件事。現在兩者都由機器攔下。

  檢查項目：版本號與 badge 一致、CHANGELOG 有本版條目、`github/` 未與工作目錄分歧、
  發佈內容不含私有位址或內部主機名、套件 manifest 雜湊與 rule ID 範圍、`INDEX` 一致、
  規則描述僅限英文、i18n 字典確實已嵌入、模板 JavaScript 可解析、
  README 引用的截圖都存在，以及沒有任何關聯規則掛在 level 0 的父規則下（那種永遠不會觸發）。

- 隱私比對樣式以測試釘住 —— 一個悄悄失效的檢查會「失敗開放」。
  測試也涵蓋了最初讓它誤判的情況：Zimbra 的 `10.1.20.1762506875` 是版本號不是位址。

- 一併修好新檢查找出的問題：過期的版本 badge、AdGuard 解碼器註解裡的真實主機名與客戶端 IP、
  原始碼註解中的內部主機名，以及工作目錄的 `install.sh`／`uninstall.sh` 仍沿用改名前的產品名。

## v1.6.9（2026-08-31）

- **規則階層搜尋可以輸入檔名了。** 先前只接受規則 ID，那能回答「這條規則跟誰相關」，
  卻回答不了「這個檔案到底裝了什麼」—— 而後者才是檢視套件或稽核單一規則檔時真正在問的。
  現在非數字的查詢一律視為檔名片段：`zenarmor`、`ZENARMOR`、`zenarmor-rule`、
  `zenarmor-rule.xml` 都會找到同一個檔案，符合的檔案會成為樹狀圖的根節點，
  其規則依父子關係巢狀顯示在底下。

  不可能是檔名的查詢 —— 含路徑分隔符號、或超過 64 字元 —— 會直接拒絕而不進行搜尋。
  查詢值只會與「已從磁碟讀出的檔名」做子字串比對，不會碰到檔案系統本身。

## v1.6.8（2026-08-31）

- **AdGuard：規避封鎖仍會告警，持續嘗試另外彙整。** 規避規則維持 level 3 ——
  擋下來就是控制生效了，每一筆都應該看得到。它背後的量確實不小：
  四台 Apple 與 Chrome 裝置一天產生 152 筆封鎖，全部指向同樣五個加密 DNS 端點，
  因此新增一條關聯規則，改以「每台每小時一次」回報，而不是把這個模式留給人眼去發現。

## v1.6.7（2026-08-31）

- **套件名稱與說明改為依讀者語言顯示。** 「規則套件」表格與其詳細視窗原本無條件讀取
  `name_zh` 與 `summary_zh`，英文使用者打開分頁會看到整份套件目錄都是中文。
  現在兩處都依目前介面語言選擇，與先前已修正的套件說明一致。
  這是看截圖時發現的，不是讀程式碼發現的。

- 補上「資產清單」與「規則套件」兩個分頁的截圖 —— 它們自 1.5.0 與 1.6.0 起就一直沒有圖。
  截圖是對著 mock 過的 Wazuh API 拍的而非正式環境，所以公開的圖片裡是示範用的主機名稱與位址，
  不含任何真實資訊。

## v1.6.6（2026-08-30）

- **Zimbra 基線依實機重建。** `zimbra-webfiles` 是告訴 FIM 規則「哪些檔案是原廠的」的清單，
  它已經與現況脫節。以前七天的告警實測：新基線加上一條新的抑制規則，
  **消除了 78% 的 Zimbra 檔案完整性誤報**。

  背後有兩個真實缺口。基線裡**完全沒有 `/opt/zimbra/lib/ext` 的任何項目**，
  而規則 100806 對該目錄是 level 15 —— 34 個原廠擴充 jar，只要被改動一次，
  就會產生一則「可竊取全體使用者明文密碼」的 CRITICAL 告警。
  另外基線只收 `*.jar`，但 100806 對該目錄下**任何**檔案都告警，
  隨附的 `.wsdl`、`.xsd`、`.properties` 因此全部沒被涵蓋。

  加入白名單的每個檔案都先查證過：擁有者、修改時間是否對應已知的升級日期；
  唯一的一個 JSP 還比對了兩台的 SHA256 完全相同，並掃過 Web Shell 特徵。

- **套件管理的暫存檔不再告警。** dpkg、ucf、rpm 會先寫入 `.dpkg-new` 之類的名稱，
  幾秒後才改名到位。這種名稱永遠不可能出現在基線裡，而真正被安裝的檔案仍會以最終檔名告警。
  已在 Zimbra FIM 規則與持久化規則上一併抑制，這也順帶解決了 `apt-compat.dpkg-new`
  在每台主機上觸發的 level 13「排程工作遭異動」告警。

- Zimbra 套件說明補上了正確的重建指令，並明講**每次升級後都必須重建基線** ——
  升級會替換帶版本號的 jar，新檔名對舊基線來說是未知的。

## v1.6.5（2026-08-30）

- **新增套件：AdGuard Home。** AdGuard 查詢記錄的解碼器與規則，使用規則 ID 130900-130999。

  這個套件是所有 DNS 偵測的**溯源層**。遞迴解析器或防火牆只看得到解析器自己的位址，
  惡意查詢無法追回到是哪一台主機發出的。實測數據：**17% 的 DNS 流量是經由 AdGuard 才到解析器**，
  這些在解析器端完全無法溯源——其中包括產生最多可疑活動的那台用戶端，
  它在解析器的記錄裡從未出現過。

  一般廣告與追蹤器封鎖維持不告警。只有兩種情況直接浮現：命中威脅類過濾清單，
  以及命中規避類清單（DoH、Private Relay 之類）。單一用戶端的量交給關聯規則判斷——
  一次封鎖沒有意義，四百次就代表那台主機值得檢查。

- 基礎規則設在 level 2 而非 level 0，套件說明也記錄了原因：
  `if_matched_sid` 對 level 0 的規則**完全不會觸發**。這是直接量測出來的——
  45 筆符合條件的事件送進去，頻率規則毫無反應，只把等級改成 2 就在第 41 筆觸發。
  level 2 仍低於告警門檻，所以不告警但可供關聯使用。
  其他套件既有的關聯規則已全部依此檢查過，35 條都沒有問題。

## v1.6.4（2026-08-30）

- **套件現在會說明自己需要什麼前提才會運作。** 有幾條隨附規則其實永遠不會觸發，
  卻沒有任何地方寫明：906121 / 906122 需要 Sysmon 事件 ID 15，
  906142 與 100990 比對的 CDB 清單隨附時只有一行佔位符，906120 需要 syscheck 監控 `C:\Users`。
  儀表板上顯示這些規則已安裝，看起來像有防護，實際上是空的。各 manifest 現在都標明了前提條件。

- **套件說明會依讀者語言顯示。** 詳細面板原本只讀 `notes_zh`，英文使用者看到的是中文或空白。
  現在每個 manifest 都另外帶有英文 `notes`，面板會依目前介面語言選擇。

- **Zenarmor：寄放網域降為 level 0。** 這個分類實測誤判極為嚴重 ——
  單一用戶端一天產生約 2,900 筆，佔本套件全部告警量的 88%，
  全部指向一個 CDN 前置的 App 後端，只因為它的 apex 網域沒有 A 記錄。
  真正的 DGA 活動已由 Zenarmor 自己的 Botnet DGA Domains 標籤涵蓋，不會漏掉。

## v1.6.3（2026-08-30）

- **所有套件的規則描述改為英文。** 隨附的 179 條規則中有 128 條以繁體中文描述自己，
  這讓告警文字在作者自己的主控台之外難以閱讀 —— 而這些套件是公開發佈供一般使用的。
  現在描述全為英文，`$(欄位)` 變數與 `[CRITICAL]` / `[HIGH]` / `[WARN]` 前置字串維持不變，
  既有的儀表板與下游解析程式不受影響。

  標點一律改為半形，先前混入的全形冒號與破折號已清除。

- 套件版本隨之更新：jt-zimbra 2.1、jt-portable-detect 1.3、jt-zenarmor 1.2。
  各 manifest 的 `name_zh` / `summary_zh` / `notes_zh` 不受影響 ——
  那些是刻意保留的雙語欄位，介面上仍會顯示中文的套件名稱與注意事項。

## v1.6.2（2026-08-30）

- **Zenarmor 套件依實際流量重做。** 第一版所有分類都靠 `security_tags`，
  實測發現這樣會漏掉真正的訊號：Zenarmor 的 `security_tags` 與 `category`
  是**互斥出現**的（有其一時另一個為 null），因此有一半的風險事件掉進
  level 0、完全不告警。現在兩個欄位都會比對。

  內容分類被明確定位成弱訊號：Proxy 為 level 5、Parked Domains 為 level 3，
  因為 `is_blocked` 多半只代表上網政策封鎖而非威脅。真正的威脅標籤維持原本分級，
  並新增一條關聯規則，用來抓「連線一直被擋、卻仍持續重試」的主機。

- 標籤比對的短詞一律加上 `\b` 邊界。少了它，`Tor` 在不分大小寫的情況下會誤中
  `Torrent`，把一般 P2P 流量報成使用匿名代理。

## v1.6.1（2026-08-30）

- **新增套件：Zenarmor（OPNsense）。** 針對以 syslog 轉送進來的 Zenarmor NGFW 事件，
  提供解碼器與分級規則，使用規則 ID 130800-130899。

  告警等級同時依「威脅分類」與「防火牆是否真的擋下」決定，並刻意讓
  **未被阻擋的惡意連線比已阻擋的更嚴重** —— 沒擋下代表連線已經成立，
  該主機可能已經被入侵。惡意程式、Botnet、C2、勒索軟體若未被阻擋為 level 12，
  已阻擋則為 level 7；釣魚、挖礦、DGA 分別為 10 與 5；駭客工具、代理、Tor
  與已遭入侵主機為 7。同一台內部主機五分鐘內出現六次未被阻擋的惡意連線，
  升為 level 13。

  本套件刻意**不提供 catch-all 規則**：無安全分類的一般連線停在 level 0 不告警，
  正常上網不會灌爆主控台。例行的政策阻擋記錄建議直接看 Zenarmor 自己的報表，
  不必重複灌進 Wazuh。

- 套件現在可以包含解碼器，與規則、清單享有相同的備份、驗證與回滾流程，
  安裝至 `etc/decoders/`。
- 隨附的套件目錄納入測試：manifest 雜湊、安裝路徑、XML 合法性、
  跨套件規則 ID 不重複、`INDEX` 一致性都會驗證。改了規則卻忘記更新 manifest 雜湊，
  會在測試階段就失敗，而不是等到移除套件時才發現。

## v1.6.0（2026-08-30）

- **新增「規則套件」分頁。** Jason Tools 維護的偵測規則系列目錄。它被設計成**套件管理員**
  而非「規則」分頁的另一個唯讀檢視 —— 安裝與移除是有狀態的生命週期操作，
  與規則檢視的用途不同，因此獨立成一個分頁。

  每個套件以 manifest 打包規則、解碼器與 CDB 清單。點入可看到它會安裝哪些檔案、
  裝到哪裡、佔用哪些規則 ID，以及生效所需的注意事項。安裝流程刻意保守：
  會偵測與既有規則的 ID 衝突並拒絕安裝（除非強制），所有將被覆蓋的檔案先備份，
  安裝後以 `wazuh-analysisd -t` 驗證規則集，**任何一步失敗就整包回滾** ——
  檔案與清單宣告一併還原，不會留下半套狀態。

  移除時會還原被該套件覆蓋的原檔。若你安裝後修改過其中的檔案，移除會先停下來
  告訴你是哪些，而不是默默刪掉你的修改。

  首批四個套件：可攜式程式偵測（Windows/Linux/macOS）、IP 威脅情資、
  惡意程式雜湊比對、Zimbra 偵測套組。

- 套件路徑改為讀取 `config.yaml` 的 `wazuh_path`，不再假設 `/var/ossec`。
- `install.sh` 會一併下載套件目錄。

## v1.5.2（2026-08-29）

- **節點設定漂移偵測。** `ossec.conf` 正好是 Wazuh 叢集**不會**同步的東西，
  因此 worker 可能悄悄少了某個 `<list>` 宣告，於是所有用到該清單的規則全被忽略 ——
  而 Wazuh 本身沒有任何機制會提醒這件事。新增 `GET /api/nodes/config-diff`，
  透過 API 讀取各節點設定，就「真正影響偵測」的區段
  （`ruleset`、`wodle`、`syscheck`、`rootcheck`、`localfile`、`active-response`、`command`）
  與 master 比對，列出節點上缺少的項目與僅該節點才有的項目。
  「節點」分頁新增 **設定差異** 按鈕。
  比對是語意層級而非純文字，因此註解與排版差異不會造成雜訊。
  在正式叢集上實測，立刻找出四處真實落差，包括 worker 完全缺少主動回應指令、
  以及 FIM 未啟用 `realtime`。

## v1.5.1（2026-08-29）

- **在「規則」分頁一鍵重新載入整個叢集的規則集。** 在 master 改規則後，worker 並不會
  自動生效：叢集只同步檔案，每個節點的 `analysisd` 仍使用自己記憶體中的舊規則，
  直到被明確要求重載。因此修好的規則可能看起來已生效，實際上真正處理那些 agent 的
  節點還在跑舊規則 —— 這正是正式環境發生過的事：一條已修正的規則因為只有 master
  重載過，在 worker 上又持續誤報了四個小時。
  新增 `POST /api/cluster/reload-ruleset`，一次重載所有節點
  （`PUT /cluster/analysisd/reload` 不帶 `nodes_list`），單機環境則自動改用
  `PUT /manager/analysisd/reload`，並逐節點回報結果與規則集警告。
  已直接對 `analysisd` 驗證：這是熱重載，程序不會重新啟動。

## v1.5.0（2026-08-26）

盤點 Wazuh 4.14.7 API 全部 150 個 endpoint 後，補上 11 項 Dashboard 缺少或藏太深的能力。

**新增「資產清單」分頁**
- `GET /api/inventory/search` 會平行查詢所有代理程式的同一個 syscollector 類別，
  彙整成單一表格：套件、開放連接埠、處理程序、服務、本機使用者、修補程式、
  網路介面、作業系統、瀏覽器擴充功能。可直接回答「哪些機器裝了這個套件 /
  開著這個連接埠」——這是 Dashboard 逐台檢視做不到的。結果可匯出 CSV。

**「規則」分頁升級為規則集工作台**
- **記錄測試** —— 貼上一行 log，看到命中的規則與解碼器、擷取到的欄位，
  以及 analysisd 的訊息（`PUT /logtest`）。
- **解碼器** —— 瀏覽、搜尋解碼器並檢視其 XML。
- **CDB 清單** —— 列出、新增、編輯、刪除 CDB 清單。

**更安全的設定變更**
- **驗證** —— 重新啟動節點前先檢查 `ossec.conf` 是否有效。
- **重新載入規則集** —— 套用規則變更而不必重新啟動 Manager。

**代理程式**
- **自訂 WPK 升級** —— 使用 Manager 上既有的 WPK 檔升級，這是離線環境唯一可行的方式。
- **主動回應** —— 對選取的代理程式下達指令。
- **註冊代理程式** —— 依名稱預先註冊並取回 ID 與金鑰。
- **生效中的設定** —— 代理程式實際套用的設定，可確認群組 `agent.conf` 是否真的生效。
- **代理程式金鑰** —— 取回註冊金鑰，用於重新註冊故障的代理程式。

**節點 / 群組**
- **健康狀態** —— 各節點的 analysisd / remoted / wazuh-db 計數。
- **檔案** —— 瀏覽並檢視群組目錄下的所有檔案，不再侷限於 agent.conf。

**其他**
- 新增 127 個繁體中文字典項目與 57 條規則式，涵蓋以上所有功能。
- 測試套件擴充至 85 項。
- OWASP ZAP baseline 與 1.4.3 相同：0 failure、8 warning、59 pass。

## v1.4.3（2026-08-26）

**資安強化**（已用 OWASP ZAP baseline 掃描驗證：警告從 12 降至 8、0 個 failure；
剩下的 Medium 是架構上無法避免的 CSP `unsafe-inline`）：

- 所有回應都加上**安全標頭**：`Content-Security-Policy`、`X-Content-Type-Options`、
  `X-Frame-Options: DENY`、`Referrer-Policy`、`Permissions-Policy`、
  `Cross-Origin-Opener-Policy`、`Cross-Origin-Resource-Policy`、
  `Cache-Control: no-store`，以及 HTTPS 模式下的 HSTS。
- 為 cdnjs 載入的 CodeMirror 資源加上 **Subresource Integrity**。原本沒有任何完整性
  驗證，若 CDN 回應遭竄改，就會在持有 Wazuh API token 的管理介面中執行任意 JavaScript。
- **登入表單加上 CSRF token**。JSON API 有 `SameSite=Lax` 保護，但登入表單原本沒有。
- **WSGI 伺服器不再於 `Server` 標頭洩漏版本資訊**。

**規則分頁**

- **新增：對所有規則的完整 XML 做關鍵字搜尋**（`GET /api/rules/search`），
  支援以空白分隔的多個關鍵字，並可選擇全部符合或任一符合。原本的表格篩選只看得到
  id/level/description/file/groups，因此 `<field>`、`<regex>`、`<decoded_as>`、
  `<options>` 裡的字串完全搜不到。由於改用原始文字比對，連 XML 解析失敗的檔案裡的
  規則也找得到。
- **修正：階層檢視無法捲動。** 該區塊本身沒有任何尺寸樣式，導致
  `.rules-content` 的 `flex:1; overflow:auto` 完全失效，較長的規則樹會被面板切掉
  且沒有捲軸。

**代理程式分頁**

- **新增：「離開選取」按鈕**，位於已選取數量旁，可一次清除批次選取，
  不必逐列取消勾選。

**翻譯**

- 大幅補齊繁體中文：以全模板掃描比對所有使用者可見字串與字典後補上缺口，
  包含完整的代理程式升級流程（對話框、選項、進度表格、狀態值、統計數字）、
  各種確認對話框，以及帶有變數的視窗標題。新增 40 多個字典項目與 38 條規則式，
  也包含你回報的「Found N related rules」。
- 調整「升級至 Manager 版本」標籤結構，讓其文字節點不再夾帶結尾的 `(`
  ——原本因此無法翻譯。

**測試**

- **專案現在有測試套件了**（`tests/test_web_ui.py`，46 項測試）：
  以 `python3 -m unittest discover -s tests` 執行。完全離線運作
  （Wazuh API 以 mock 取代、ruleset 為模擬資料），涵蓋認證、請求驗證、
  規則相關端點、安全標頭、CSRF、反射型 XSS 的轉義、SRI、版本比較器與翻譯一致性。

## v1.4.2（2026-08-24）

- **「規則」分頁會回報無法解析的規則檔。** `parse_rule_file()` 原本會吞掉 XML 錯誤，
  導致格式有誤的檔案中的規則在分頁裡直接消失，而且完全沒有任何提示。
  `GET /api/rules` 現在會回傳 `parse_errors` 清單，分頁上會顯示警告，
  點選後可看到每個檔案與解析器的錯誤原因。
  （Wazuh 4.14.7 本身就有一個這樣的檔案：`0910-ms-exchange-proxylogon_rules.xml`，
  其 `pcre2` 正規表示式含有 `\<` 與 `\>`，ElementTree 在第 57 行拒絕解析，
  使該檔的規則被隱藏。）解析失敗的記錄層級也從 DEBUG 提升為 WARNING。

## v1.4.1（2026-08-24）

維護版本。已對 **Wazuh 4.14.7** 完整驗證 —— 不需要任何 API 或 CLI 的配合修改，
本工具用到的每個 endpoint 與路徑在該版本都存在且未被標記為 deprecated。

- **修正：規則階層會讓「規則」分頁當機。** `find_children()` 遞迴時沒有深度限制，
  遇到較長的 `if_group` / `if_sid` 鏈會拋出
  `RecursionError: maximum recursion depth exceeded`，請求以 500 失敗。
  現已限制遞迴深度（截斷時會寫入記錄）。
- **修正：沒有 JSON body 的請求會回 500。** 當呼叫端未帶 body 或 `Content-Type`
  不是 JSON 時，`request.get_json()` 會拋出 werkzeug 的 `BadRequest`，
  而各路由的通用例外處理把它回報成伺服器錯誤。20 個路由改用
  `get_json(silent=True)`。
- **新增：代理程式批次操作的輸入驗證。** `restart`、`reconnect`、`delete`、
  `upgrade` 現在會拒絕缺少或空的 `agent_ids`，並驗證每個 ID，
  不再帶著空清單去呼叫 Wazuh API。
- **新增：`POST /api/groups` 會驗證群組名稱**（`DELETE` 路由原本就有），
  名稱格式錯誤或缺少時回 400，而不是真的建出一個叫 `None` 的群組。
- **修正：版本比較函式被定義了三次**，而且實際生效的版本與最先寫的那個行為不同。
  已整併為單一的數值比較器，`4.14.7` 會正確排在 `4.9.0` 之上。
- **移除無效程式碼：** 取得角色清單時的 `wazuh-user` CLI 備援
  （Wazuh 並沒有這支執行檔，RBAC 僅能透過 API 管理），以及五個未使用的 import。
- 為新增的驗證訊息補上繁體中文翻譯。

## v1.4.0（2026-06-11）
- **雙語介面（English / 繁體中文）**：標題列一鍵切換語言，偏好依瀏覽器記住。翻譯完全在前端套用（文字節點 + `placeholder`／`title`），並以 `MutationObserver` 讓動態產生的內容也持續翻譯。UI 字串集中於 `lib/i18n_engine.js`，由 `tools/build_i18n.py` 內嵌進 `lib/web_ui.py`。
- **獨立倉庫**：專案由 `jt_wazuh_agent_mgr` 更名為 **`jt-wazuh-mgr`**，並獨立為 `jasoncheng7115/jt-wazuh-mgr`。安裝路徑改為 `/opt/jt-wazuh-mgr`，systemd 服務改為 `jt-wazuh-mgr`。
- **一行安裝／升級／移除**：強化 `install.sh`（可重複執行的更新模式），並新增 `uninstall.sh` 以完整移除。
- **授權**：改採 **Apache-2.0**。

## v1.3.136（2026-03-18）
- **瀏覽所有規則**：規則分頁新增「All Rules」模式
  - 可排序、分頁的規則表格（內建 + 自訂）
  - 可搜尋規則 ID、等級、說明、檔案與群組
  - 篩選：等級範圍（最小／最大）、檔案、類型（自訂／內建）
  - 點選任一規則 ID 跳至階層檢視
  - 新增 API 端點 `GET /api/rules`

## v1.3.135（2026-02-25）
- **電子郵件警示儲存驗證**：儲存前先驗證規則 ID、群組與等級確實存在於 Wazuh ruleset
- **多組 ossec_config 支援**：修正含多個 `<ossec_config>` 區段（Worker 節點常見）時的警示同步

## v1.3.134（2026-02-24）
- **電子郵件警示視覺化管理**：以表單管理 Master 節點 ossec.conf 中的 `<email_alerts>` 規則
- **同步到所有 Worker**：一鍵將電子郵件警示設定同步到所有 Worker 節點（自動備份）
- 僅修改 `<email_alerts>` 區塊，其餘設定內容、註解與格式皆保留

## v1.3.133（2026-02-23）
- **延長 Web Session**：Session 逾時預設改為 2 小時（可由 `web.session_timeout` 設定）
- **JWT Token 自動續期**：到期前自動重新認證，Session 期間免重新登入
- **設定頁 SSH 設定指南**：快速存取 SSH 設定教學

## v1.3.131（2026-02-22）
- **批次清除 Queue DB**：選取 Agent 後批次刪除 queue DB 檔並自動重啟 Agent
- **精準節點定位**：僅連線到實際擁有 queue DB 檔的節點
- **詳細結果顯示**：以對話框顯示各 Agent、各節點的刪除結果與重啟狀態
- **安裝腳本改進**：安裝時自動建立並啟動 systemd 服務、更新時自動重啟、`install.sh` 自我更新

## v1.3.10x（2026-01-04）
- **分布圖**：Agent 列表上方新增視覺化統計長條（狀態／作業系統／版本／群組／節點／同步狀態），可點選區段快速篩選，含左至右與滑入動畫
- **統計自動重新整理**：上方統計每 10 秒自動更新
- 多項分布圖樣式、對齊與動畫修正

## v1.3.3x（2026-01-02）
- **新增規則分頁**：規則階層檢視器 — 可搜尋規則 ID、父子關係（`if_sid`、`if_matched_sid`）、可收合樹狀圖、XML 語法上色、全部展開／收合
- 支援內建（`/var/ossec/ruleset/rules/`）與自訂規則（`/var/ossec/etc/rules/`）

## v1.3.2x（2025-01-01）
- **安全強化**：輸入驗證器（`validate_node_name`、`validate_agent_id`、`validate_group_name`、`validate_username`）、路徑白名單（`validate_path`、`ALLOWED_PATHS`）、Shell 參數跳脫（`safe_shell_arg` / `shlex.quote`）、記錄淨化、上傳採用 `secure_filename()`、以 `ALLOWED_SYNC_ITEMS` 白名單防範路徑穿越
- **統計欄位可排序**與語意化版本排序
- **同步狀態**樣式與載入指示；**Favicon** 與 `/images/` 靜態路由

## v1.2.x
- Agent 升級功能、升級檔案管理與升級進度追蹤

## v1.1.x（2024-12-31）
- **Agent 表格欄位自訂**（顯示／隱藏欄位，儲存於 localStorage）
- **Queue DB 多節點支援**（透過 SSH）；節點下載／重啟透過 SSH
- **響應式寬度**；統一 24 小時制時間格式；同步篩選修正

## v1.0.8x – v1.0.9x（2024-12-31）
- Worker 節點 SSH 遠端管理（讀寫 ossec.conf、重啟服務、下載 cluster.key）
- SSH 設定指南含一鍵複製；設定對話框（API 連線、SSH 狀態、關於）
- 多項節點偵測、版本解析與 JavaScript regex 跳脫修正

> 1.4.0 之前更完整、細項的歷程，請參考專案早期的發行說明。
