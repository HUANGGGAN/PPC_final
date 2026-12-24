# CanaryOrder 目前進度

> 給隊友看的說明：每個檔案在做什麼、目前完成了哪些流程、怎麼執行、結果和限制。
> 設計和各階段的進度在 [DESIGN.md](DESIGN.md)。英文的安裝和執行細節在 [README.md](README.md)。

**目前階段**：DESIGN.md 的 **M1–M5 已完成**：品牌和供應商、四種誘餌、供應商外洩、話術拆成三個部分、分波寄送、可能來源推論和跨品牌聯防通知、**事件層、中文儀表板、一鍵 Demo**。之後又加上**新品牌上線**：品牌表存在資料庫（新增品牌不用改程式）、只替單一品牌產生誘餌、正常信件白名單。

## 一句話說明

電商品牌在自己的會員和訂單資料裡**放入誘餌客戶**（canary）。誘餌是不存在的人，
所以一旦有詐騙信寄到誘餌的信箱，就代表資料**已經流出去，而且正在被利用**。
資料不只放在品牌那裡，也會存在它的**開店平台、金流、物流**，任何一方外洩都可能讓誘餌被打到。
系統接著分析這些詐騙信：讀信、哪個品牌被打到、**可能是哪一方外洩**、該提醒哪些品牌、寄件來源、相似話術。

## 目前完成的流程

```
 ⓪ ManageBrands.py   品牌、供應商、寄件白名單存在 customers.db 的資料表；新品牌用 add-brand 加入
      ▼
 ① Faker.py          產生誘餌：每個品牌 × 4 種誘餌（每種至少 5 個），每筆訂單都有平台、金流、物流各自的編號和時間
      │               --brand 只替一個品牌產生（從它開始使用服務那天起註冊）
      │               → data/customers.db、data/emails.txt
      ▼
 ② SendMail.py       模擬：品牌或供應商外洩（只外洩該方持有的欄位）→ 攻擊者買資料
      │               → 依手上的資料挑話術（故事和管道自己選）→ 分波寄信
      │               → 寄到本機 Mailpit（SMTP 1025）；標準答案寫入 scenarios.jsonl 和 --plan 檔
      │               --notices N 改寄 N 封正常通知（電子報、訂單、付款、出貨），測試白名單
      ▼
 ③ Mailpit           本機的假信箱伺服器，攔下所有信，不會寄到外面（網頁 http://localhost:8025）
      ▼
 ④ CatchMail.py      從 Mailpit API 抓信，存進 data/emails.db（含完整標頭，標準答案另外存放）
      │
      │    legitimate.py      ⑥–⑩ 分析前，先排除白名單上的正常信件；冒用白名單網域的信會被標示
      ├──► ⑥ DetectLeak.py     哪個品牌的誘餌被打到、外洩時間範圍、外洩了哪些欄位
      ├──► ⑦ DetectSource.py   可能是品牌本身還是哪一家供應商外洩、跨品牌聯防通知
      ├──► ⑧ DetectSender.py   寄件來源關聯群組（依標頭、連結、回撥電話、LINE ID）
      └──► ⑨ DetectSimilar.py  相似話術群組，並和寄件來源交叉比對
                 │
                 ▼
 ⑩ incidents.py     事件層：用 Mailpit ID 把 ⑥–⑨ 關聯成「一個可能來源 = 一個事件」，產生建議行動和事件報告
      ▼
 ⑪ Dashboard.py     中文儀表板：事件總覽 → 事件詳情 → 寄件來源與話術 → 供應商調查 → 正常信件與白名單 → 原始信件；可切換「觀看身分」
```

`run_demo.py` 一個指令跑完 ①–⑦。①–⑪ 全部都**實際透過 Mailpit 和瀏覽器跑過**。自動測試共 127 個，全部通過。

## 每個檔案在做什麼

### 主要程式

| 檔案 | 做什麼 | 讀入 | 輸出 |
|---|---|---|---|
| `vendors.py` | **預設**的 5 個虛構品牌和 6 家供應商（平台 X/Y、金流 P/Q、物流 L/M）、每一方持有哪些欄位（`HOLDINGS`）、四種誘餌各自被哪些角色看到（`CANARY_KINDS`）；新增品牌和供應商時的檢查規則（`check_brand`、`check_supplier`）。實際使用的品牌表從資料庫載入 | — | 給其他程式匯入 |
| `db.py` | 所有 SQLite 資料表的定義和讀取函式；舊資料庫會自動補上新欄位。**品牌表**（`brands`、`suppliers`、`sender_domains`）也在這裡：新資料庫自動寫入預設表，`load_registry()` 讀出來給所有程式使用 | — | 給其他程式匯入 |
| `ManageBrands.py` | **新品牌上線**：`list` 列出品牌、供應商、白名單；`add-brand` 加入品牌和它的三家供應商；`add-supplier` 加入供應商；`allow-sender`、`remove-sender` 管理寄件白名單。會拒絕和其他品牌用完全相同三家供應商的組合 | `customers.db` | 寫入 `customers.db` |
| `legitimate.py` | **正常信件白名單**：寄件網域在白名單上、通過我們收信伺服器的 DKIM/SPF 驗證、而且寄件方本來就該知道這個誘餌，才算正常信件，不列入分析。冒用白名單網域（沒通過驗證）、或寄給不該知道的誘餌的信會被標示 | 信件、誘餌 | 給分析程式和儀表板使用 |
| `Faker.py` | 產生誘餌客戶（`--brand` 只替一個品牌產生，`--since` 指定最早的註冊日，`--min-per-kind` 每個品牌每種誘餌的最低數量，預設 5，已有的也算；`--count` 不夠時會列出還缺多少）：所屬品牌、誘餌種類、姓名、電話、email、註冊日；以及訂單：商品、金額、付款方式、平台訂單編號、金流交易序號、物流託運單號、收件人、地址、下單／付款／出貨時間 | — | `data/customers.db`、`data/emails.txt` |
| `SendMail.py` | **模擬外洩和攻擊者**：品牌或供應商在某天外洩；3 個攻擊者各自用自己的寄件設定、回撥電話、LINE ID，從 8 份話術（每份 2–3 個改寫版本）中挑資料足夠的來寄；依品牌分波寄送。`--source` 指定外洩來源，`--plan` 和 `--wave` 分波寄送，`--dry-run` 只印出計畫；`--notices N` 改寄 N 封品牌和供應商的正常通知 | `customers.db` | 寄到 Mailpit；標準答案寫入 `scenarios.jsonl` 和 `--plan` 檔 |
| `CatchMail.py` | 從 Mailpit 抓信並存檔，不會重複存；`--watch` 會持續抓取。標準答案標頭（`X-PPC-*`）另外存放，分析程式讀不到 | Mailpit API | `data/emails.db` |
| `DetectLeak.py` | **哪個品牌的誘餌被打到**：推估外洩時間（強、弱證據分級，並檢查矛盾）、外洩的欄位（姓名、訂單、送禮收件人）。`--truth` 會計分，還沒收到信的品牌不算漏報 | `customers.db`、`emails.db` | 文字報告 |
| `DetectSource.py` | **可能來源和聯防通知**：用誘餌種類、信中欄位、共用供應商，推論是品牌本身還是平台、金流、物流外洩；**檢查一次共用外洩是否說得通**（同一批詐騙集團有沒有寄到每個被打到的品牌、各品牌被打到的誘餌是不是停在同一個日期），說不通就分開判斷；外洩時間依角色計算；提醒使用同一家供應商、但還沒被打到的品牌。每則提醒都會註明依據，並列出「也可能是各自外洩」。`--truth` 會計分 | `customers.db`、`emails.db` | 文字報告 |
| `DetectSender.py` | **寄件來源關聯群組**（共用基礎設施，不代表同一個人）：強特徵是 Reply-To、Message-ID 網域、連結網域、**回撥電話、LINE ID**（誘餌自己的電話會排除）、From、Return-Path；弱特徵是 X-Mailer、時區。`--truth` 會計分 | `emails.db` | 文字報告 |
| `incidents.py` | **事件層**：每個可能來源就是一個事件，用 Mailpit ID 把命中品牌、寄件來源、話術關聯起來；依規則產生建議行動（聯絡哪家供應商、保存證據、通報 165、評估通知會員、發出聯防通知）；匯出 Markdown 事件報告 | 各分析程式 | 給儀表板使用 |
| `Dashboard.py` | **中文儀表板**（給沒有資安背景的老闆看）：6 個分頁（含「正常信件與白名單」）；側邊欄可切換「觀看身分」為營運中心或某個品牌，品牌只看得到自己的事件和聯防通知；可下載事件報告；勾選後可顯示模擬評分。信件內容只以純文字顯示 | `customers.db`、`emails.db` | 網頁 http://localhost:8501 |
| `run_demo.py` | **一鍵 Demo**：`--reset` 只做準備（產生誘餌、寄 20 封正常通知、收信，儀表板沒有警告）；不加參數寄第一波詐騙信 → 收信 → 排除正常信件後推論來源；`--wave 2` 寄第二波；`--new-brand` 加入新品牌並模擬它的平台外洩；`--reset` 重來；`--clear-mailpit` 清空 Mailpit | — | `demo/` 資料夾 |
| `Experiment.py` | **嚴苛條件實驗**：只寄出部分名單、同時多起外洩、每種誘餌數量不同時，推論還剩多少準確率；不需要 Mailpit | — | 文字表格；`--out` 寫成 `docs/EXPERIMENT.md` |
| `BrandsExperiment.py` | **品牌數量實驗**：供應商固定 6 家、每個品牌 20 個誘餌，品牌從 5 個加到 40 個，分開統計「來源是供應商」和「來源是品牌自己」時找到真正來源的比例（簡報第 12 張） | — | 文字表格；`--out` 寫成 `docs/EXPERIMENT_BRANDS.md` |
| `DetectSimilar.py` | **相似話術群組**：把姓名、地址、金額、編號、日期換成佔位符號，聯絡方式那一句換成 `<CTA>`，再用 3 字片段的 Jaccard 相似度分群；列出寄件來源和話術的交叉表；每群顯示**最低相似度**，串接造成的群會標示 `CHAINED`。`--like <ID>` 可以找出和某封信最像的信。`--truth` 會計分 | `emails.db`、`customers.db` | 文字報告 |

### 測試（`tests/`）

| 檔案 | 測什麼 |
|---|---|
| `fixtures.py` | **共用的測試資料**：每個品牌、每種誘餌都有的客戶，以及把信轉成 CatchMail 存檔格式的工具 |
| `test_db.py` | 資料庫讀取、最新 10 封的排序 |
| `test_generate_send.py` | 供應商對應表的性質、誘餌和訂單的編號和時間、每一方只外洩自己持有的資料、供應商外洩會影響所有使用它的品牌、話術需要的欄位、故事不受外洩來源限制、分波寄送和 `--plan` |
| `test_catch_mail.py` | 抓信、分頁、不重複存、標頭和標準答案分開存放 |
| `test_detect_leak.py` | 外洩判斷、時間區間、矛盾檢查、同一品牌被多次外洩、尚未收到信的品牌、送禮收件人 |
| `test_detect_source.py` | 證據**從不排除真正的來源**（180 次模擬）、誘餌種類和欄位的排除規則、依角色的時間、單一外洩一定推論正確或並列、第一波後提醒還沒被打到的品牌、只有一個品牌被打到時標示「無法區分」、不同詐騙集團的兩起品牌外洩不會被併成平台外洩、真正的平台外洩不會被拆開、同時 2 起外洩時推錯至少減半 |
| `test_detect_sender.py` | 特徵抽取（含回撥電話、LINE ID、排除誘餌電話）、分組、冒充多個品牌的攻擊者仍被分在同一組 |
| `test_incidents.py` | 事件用 Mailpit ID 正確關聯所有分析、品牌視角、建議行動和報告；**用 Streamlit AppTest 實際執行儀表板**的各種視角 |
| `test_registry.py` | 新資料庫寫入預設品牌表、舊資料庫沿用預設表、用 `ManageBrands.py` 加品牌和供應商、拒絕不合規則的品牌、白名單網域增刪、`Faker.py --brand` 和開始使用日、新品牌被外洩時分析仍正確 |
| `test_safety.py` | 產生的誘餌地址都在 `.test` 保留網域、沒有 `ppc.` 標記；寄信和正常通知遇到非保留網域時，連線前就整批拒絕 |
| `test_run_demo.py` | `--reset` 只寄正常通知、不寄詐騙信；之後的第一、二波不再重寄正常通知；沒準備過時先準備再寄第一波 |
| `test_experiment.py` | 實驗的每個條件都跑得完、證據從不排除真正來源、寄送比例 0 時一封都沒寄到 |
| `test_kind_minimum.py` | 每個品牌每種誘餌至少 5 個（20 組亂數種子都成立）、有訂單的種類一定有訂單、`--count` 太少時平均分配並警告、第二次執行只補缺的、單一新品牌四種都有、`--min-per-kind 0` 關閉 |
| `test_legitimate.py` | 正常通知只來自持有該誘餌資料的一方、正常信件不影響任何分析、冒用網域仍算命中、驗證標頭必須來自我們的伺服器且只有一個且對齊、子網域、寄給不該知道的誘餌會被標示、計分 |
| `test_detect_similar.py` | 佔位符號、`<CTA>`、網址後面接中文、複製的信會被分在一起、**改寫認不出來**（已知限制）、串接檢查 |

### 文件和其他

| 檔案 | 內容 |
|---|---|
| `PROJECT_STATUS.md` | 這份文件 |
| `DESIGN.md` | 設計：品牌和供應商、四種誘餌、話術的三個部分、分析、事件層、儀表板，以及**各階段的進度** |
| `README.md` | 英文的安裝、執行、資料格式說明 |
| `docs/DEMO.md` | 報告現場的 Demo 腳本 |
| `docs/CanaryOrder_final.pptx` | 期末報告投影片 |
| `docs/archive/` | 最初的架構筆記（`final.md`、`Setup.md`）和期中提案（`midterm_proposal.pdf`） |
| `requirements.txt` | Python 套件：Faker、requests、streamlit |
| `data/`、`demo/` | 程式產生的資料庫和清單，**不放進 git**；依下面的步驟產生 |

## 怎麼執行

### 1. 安裝（第一次）

```bash
python -m venv .venv
```

Windows：

```bash
.venv\Scripts\activate
```

macOS / Linux：

```bash
source .venv/bin/activate
```

```bash
python -m pip install -r requirements.txt
```

### 2. 啟動 Mailpit（需要 Docker）

**只綁定 127.0.0.1**，避免同一個網路的人連進來：

```bash
docker run -d --name mailpit -p 127.0.0.1:8025:8025 -p 127.0.0.1:1025:1025 axllent/mailpit
```

之後重開機，只要執行：

```bash
docker start mailpit
```

### 3. 一鍵 Demo（建議）

```bash
python run_demo.py --reset
python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
```

`--reset` 只做準備：誘餌和 20 封正常通知，儀表板上沒有任何警告。接著寄第一波，再按瀏覽器的 F5：

```bash
python run_demo.py
```

第一波只打到部分品牌，推論出平台 X，並提醒還沒被打到的品牌。在側邊欄把「觀看身分」切到**星河商城**，就會看到聯防通知。然後寄第二波，再按瀏覽器的 F5（資料庫有變動就會重新分析）：

```bash
python run_demo.py --wave 2
```

最後示範新品牌上線：加入日出市集、替它產生誘餌，再模擬它的平台星點商店外洩：

```bash
python run_demo.py --new-brand
```

**報告現場的完整步驟、要看哪裡、可以說什麼，見 `docs/DEMO.md`。**

Mailpit 裡如果有其他測試留下的信，會顯示成「寄到未知地址」。想從乾淨的 Mailpit 開始，可以加 `--clear-mailpit`（**會刪除 Mailpit 裡所有信件**）。

### 4. 手動逐步執行（看每一步在做什麼）

所有檔案都放在 `demo/` 資料夾，這個資料夾不會被上傳：

```bash
python Faker.py --count 150 --seed 42 --db demo/customers.db --email-list demo/emails.txt
python SendMail.py --db demo/customers.db --seed 1 --source platform-x --plan demo/plan.json --wave 1 --scenario-log demo/scenarios.jsonl
python CatchMail.py --db demo/emails.db
python DetectLeak.py --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
python DetectSource.py --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
```

這時只有部分品牌被打到，DetectSource 會推論是平台 X，並**提醒還沒被打到的品牌**。接著寄第二波：

```bash
python SendMail.py --plan demo/plan.json --wave 2 --scenario-log demo/scenarios.jsonl
python CatchMail.py --db demo/emails.db
python DetectLeak.py --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
python DetectSource.py --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
python DetectSender.py --emails-db demo/emails.db --customers-db demo/customers.db --truth
python DetectSimilar.py --emails-db demo/emails.db --customers-db demo/customers.db --truth
python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
```

不分波、隨機挑外洩來源的話：

```bash
python SendMail.py --db demo/customers.db --seed 1 --leaks 3 --scenario-log demo/scenarios.jsonl
```

每支程式都可以加 `--help` 查看參數。

### 5. 新品牌上線（例：日出市集）

`python run_demo.py --new-brand` 會一次做完下面前兩步，並模擬它的平台外洩。手動做的話：

```bash
python ManageBrands.py --db demo/customers.db add-brand sunrise --name 日出市集 --domain sunrise-market.test --platform platform-y --payment payment-q --logistics logistics-m
python Faker.py --db demo/customers.db --email-list demo/emails.txt --brand sunrise --count 20
python ManageBrands.py --db demo/customers.db allow-sender sunrise --domain news.sunrise-market.test
python ManageBrands.py --db demo/customers.db list
```

- `add-brand` 會印出它和哪些品牌共用供應商，也就是之後能互相聯防的品牌。
- 品牌的開始使用日預設是今天（`--joined` 可以指定）。`Faker.py` 會替它每種誘餌各做 5 個，`--count 20` 剛好補滿；但加入不到 4 天時還不能有已出貨的訂單，只會做出「只註冊」誘餌，並列出還缺哪幾種，過幾天再執行一次就會補上。
- `allow-sender` 加入品牌另外用來寄信的網域，例如電子報服務。
- 儀表板會自動出現新品牌，不用改程式。

### 6. 跑測試

```bash
python -m unittest discover -s tests -v
```

## 目前的結果（模擬資料）

**兩波 Demo**（150 個誘餌，平台 X 外洩，波及品牌 A、B、C；Mailpit 裡另有 87 封前一次測試的信）：

| 時間點 | 結果 |
|---|---|
| 第一波後（68 封） | 品牌 A、C 被打到。DetectSource 推論 **平台 X（雲帆開店）**，依據是：兩個品牌只共用平台 X、只註冊會員的誘餌排除了金流和物流。**提醒品牌 B（星河商城）**：同平台的其他品牌已被打到，你還沒有。真正的外洩日 2025-09-21 落在推估區間 [2025-08-29, 2025-10-03) 內 |
| 第二波後（再 28 封） | 品牌 B 也被打到，證實了提醒。三個品牌都由「平台 X 一次外洩」解釋 |
| 寄件來源 | 2 組，precision 100%、recall 100%；攻擊者 B 的 LINE ID 也成為特徵 |
| 話術 | 4 群，precision 100%、**recall 50%**（改寫版本被分開）；每群的最低相似度都 ≥ 0.87，沒有串接問題 |
| 另外 87 封信 | 前一次測試的信，收件人不在這次的誘餌表中，正確顯示為「unknown addresses」 |

**多次隨機模擬**：

| 項目 | 結果 |
|---|---|
| 證據會不會排除真正的來源 | 180 次模擬，**0 次** |
| 每次只有一個外洩 | 60/60 推論正確（或和真正來源並列為無法區分） |
| 同時有 2–3 個外洩 | 仍是最大弱點：品牌 A、B 各自外洩，可能被解釋成「它們共用的平台外洩」。加入「一次共用外洩說不說得通」的檢查後，推錯從 20%／51% 降到 6%／22%（見下面的嚴苛條件實驗） |
| 寄件來源分組 | 全部正確 |
| 外洩時間（DetectLeak） | 強證據區間 100% 正確，弱證據區間約 74% |
| 話術相似度 | 同一版本的複製 0.78–1.00；**改寫版本 0.15–0.30**；不同話術 ≤ 0.33 |

**嚴苛條件實驗**（`python Experiment.py --runs 100 --out docs/EXPERIMENT.md`，每個條件 100 次，簡報第 11 張）：

| 條件 | 外洩起數 | 找到真正來源 | 和其他來源並列 | 推錯 | 沒寄到誘餌 | 有多推出錯誤來源的模擬 | 聯防通知正確（多品牌共用） | 聯防通知正確（只有一個品牌被打到） | 證據排除真正來源 |
|---|---|---|---|---|---|---|---|---|---|
| 基準（目前的模擬） | 100 | 100% | 0% | 0% | 0% | 0% | 19/19（100%） | 35/140（25%） | 0 次 |
| 寄送比例 30% | 100 | 93% | 5% | 0% | 2% | 0% | 15/15（100%） | 41/183（22%） | 0 次 |
| 寄送比例 10% | 100 | 65% | 16% | 0% | 19% | 0% | 6/6（100%） | 43/188（23%） | 0 次 |
| 同時 2 起外洩 | 200 | 78% | 16% | 6% | 0% | 11% | 26/34（76%） | 83/254（33%） | 0 次 |
| 同時 3 起外洩 | 300 | 66% | 12% | 22% | 0% | 32% | 27/50（54%） | 163/374（44%） | 0 次 |
| 每種誘餌 2 個、寄送 30% | 100 | 66% | 21% | 0% | 13% | 0% | 8/8（100%） | 48/192（25%） | 0 次 |
| 每種誘餌 10 個、寄送 30% | 100 | 100% | 0% | 0% | 0% | 0% | 21/21（100%） | 33/144（23%） | 0 次 |
| 最差：3 起、寄送 10%、每種 2 個 | 300 | 20% | 17% | 15% | 48% | 12% | 10/16（62%） | 77/224（34%） | 0 次 |

- 單一外洩時很穩：詐騙集團只寄出 30% 時仍有 93% 找到、5% 並列；每種誘餌 10 個時回到 100%。
- 寄得很少時，問題是**根本沒寄到誘餌**，不是推錯：多放誘餌就能改善。
- **同時多起外洩仍是最大弱點，但已改善**：檢查「一次共用外洩說不說得通」後，2 起時找到 62% → 78%、推錯 20% → 6%；3 起時找到 38% → 66%、推錯 51% → 22%。主要靠詐騙集團分群（只用分群：2 起 80%、3 起 62%），外洩日期檢查在 3 起時再多 4 個百分點。每種誘餌只有 2 個、或只寄出 10% 時證據太少，這個檢查不會觸發，結果和原本一樣。
- 這個檢查假設詐騙集團會從買到的整份名單挑人寄；如果他們只挑某個品牌的顧客寄，真正的共用外洩可能被誤拆成各自外洩。
- **只有一個品牌被打到時，聯防通知只有約 25% 正確**（分不出是品牌自己還是供應商），所以儀表板標為預防性提醒；多個品牌被打到時，通知在單一外洩下 100% 正確。
- 在全部 1,300 起模擬外洩中，證據從來沒有排除真正的來源。
- 這個實驗仍然和分析共用同一份「誰持有什麼資料」的模型；資料流到模型外的第三方時，系統只能指向品牌或平台。

## 一定要知道的限制

- **準確率是在受控模擬中的結果。** 攻擊者的基礎設施沒有重疊，所以寄件來源很好分。不能代表真實詐騙信的準確率。
- **品牌本身永遠無法被排除。** 品牌持有自己全部的資料，所以只看它自己的誘餌，無法排除「是品牌自己外洩」。只有一個品牌被打到時，結果一定是「無法區分」。
- **「共用供應商外洩」和「各自外洩」很難分。** 系統採用比較簡單的解釋（一家共用的供應商），除非同一批詐騙集團沒寄到某個被打到的品牌、或各品牌的外洩日期對不上；同時有多個外洩時仍可能是錯的。所以提醒永遠只是「建議向供應商確認」，**不是證據**，報告也會一併列出「也可能是各自外洩」。
- **認不出改寫的話術。** 目前的方法只能認出「複製」的信。之後可以嘗試以語意為基礎的方法。
- **白名單擋不住被盜用的寄信帳號。** 寄件方自己的帳號被盜用時，詐騙信也會通過驗證，所以正常信件仍保留在儀表板上供人工抽查。正式環境的收信伺服器還要先刪除外來信件中假冒我們伺服器的驗證標頭（模擬中沒有這一步）。
- **只偵測 email。** 台灣最常見的「解除分期」詐騙主要透過電話進行。
- **用語要保守**：「寄件來源關聯群組」不等於同一個人，From 可以偽造；「沒觸發」也不代表沒外洩。
- **標準答案隔離**：`X-PPC-*` 標頭、`scenarios.jsonl` 和 `--plan` 檔只能用來**計分**，分析程式絕對不能讀。

## 下一步

照 [DESIGN.md](DESIGN.md) 的階段進行：

1. **市場規模**：見 [docs/MARKET.md](docs/MARKET.md)（潛在／可服務／可取得市場、競品，全部附來源；目前不討論定價）。
2. **M6**：嚴苛條件實驗已完成（`Experiment.py`、[docs/EXPERIMENT.md](docs/EXPERIMENT.md)）；還沒做的是改寫話術和門檻敏感度。
3. **簡報和 Demo 影片**（12/24 繳交）：簡報在 `docs/CanaryOrder_final.pptx`，Demo 腳本在 `docs/DEMO.md`。
