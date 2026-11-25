# CanaryOrder 目前進度（第一版）

> 給隊友看的說明：每個檔案在做什麼、目前完成了哪些流程、怎麼執行、結果和限制。
> 下一版的設計在 [DESIGN.md](DESIGN.md)。英文的安裝和執行細節在 [README.md](README.md)。

## 一句話說明

電商品牌在自己的會員資料裡**放入誘餌客戶**（canary）。誘餌是不存在的人，
所以一旦有詐騙信寄到誘餌的信箱，就代表品牌的資料**已經流出去，而且正在被利用**。
系統接著分析這些詐騙信：

1. **讀信**：收到哪些詐騙信。
2. **誰洩漏的**：哪家品牌的誘餌被打到，大約什麼時候外洩。
3. **寄件來源**：哪些信來自相關的寄件來源。
4. **話術**：哪些信使用相似的詐騙話術。

## 目前完成的流程

```
 ① Faker.py          產生誘餌客戶（每個客戶屬於一個品牌）
      │               → data/customers.db、data/emails.txt
      ▼
 ② SendMail.py       模擬：某些品牌在某天外洩 → 攻擊者買到資料 → 寄詐騙信
      │               → 寄到本機 Mailpit（SMTP 1025）
      │               → 標準答案記在 data/scenarios.jsonl
      ▼
 ③ Mailpit           本機的假信箱伺服器，攔下所有信，不會寄到外面
      │               （網頁 http://localhost:8025）
      ▼
 ④ CatchMail.py      從 Mailpit API 抓信，存進 data/emails.db（含完整標頭）
      │
      ├──► ⑤ Display.py        Streamlit 頁面，顯示最新 10 封信（讀信）
      ├──► ⑥ DetectLeak.py     哪家品牌外洩、外洩時間範圍、外洩了哪些欄位
      ├──► ⑦ DetectSender.py   依標頭和連結，把信分成寄件來源關聯群組
      └──► ⑧ DetectSimilar.py  依內容，把信分成相似話術群組，並和寄件來源交叉比對
```

①–⑧ 全部都**實際透過 Mailpit 跑過**，也都有自動測試（47 個，全部通過）。

## 每個檔案在做什麼

### 主要程式

| 檔案 | 做什麼 | 讀入 | 輸出 |
|---|---|---|---|
| `vendors.py` | 定義 5 個**虛構**品牌（藍鯨購物、星河商城、楓葉選物、晨光生活、海豚 3C） | — | 給其他程式匯入 |
| `db.py` | 所有 SQLite 資料表的定義和讀取函式；舊資料庫會自動補上新欄位 | — | 給其他程式匯入 |
| `Faker.py` | 產生誘餌客戶：姓名、註冊日期、email、購買紀錄、所屬品牌 | — | `data/customers.db`、`data/emails.txt` |
| `SendMail.py` | **模擬攻擊者**：挑幾個品牌在某天外洩；3 個攻擊者各自買資料，用自己的寄件設定和 4 種話術寄信。`--dry-run` 只印出計畫 | `customers.db` | 寄到 Mailpit；標準答案寫入 `data/scenarios.jsonl` |
| `CatchMail.py` | 從 Mailpit 抓信並存檔，不會重複存；`--watch` 會持續抓取。標準答案標頭（`X-PPC-*`）會**另外存放**，分析程式讀不到 | Mailpit API | `data/emails.db` |
| `Display.py` | Streamlit 讀信頁面，每 5 秒更新，顯示最新 10 封 | `emails.db` | 網頁 http://localhost:8501 |
| `DetectLeak.py` | **誰洩漏的**：把收件人對應到誘餌 → 品牌；推估外洩時間（強、弱證據分級，並檢查矛盾）；判斷外洩的欄位。`--truth` 會計分 | `customers.db`、`emails.db` | 文字報告 |
| `DetectSender.py` | **寄件來源**：用 Reply-To、Message-ID 網域、連結網域、From、Return-Path（強特徵），以及 X-Mailer、時區（弱特徵）分組。`--truth` 會計分 | `emails.db` | 文字報告 |
| `DetectSimilar.py` | **話術**：把姓名、網址、日期、SKU 等換成佔位符號後，用 3 字片段的 Jaccard 相似度分群；並列出寄件來源和話術的交叉表。`--like <ID>` 可以找出和某封信最像的信。`--truth` 會計分 | `emails.db` | 文字報告 |

### 測試（`tests/`）

| 檔案 | 測什麼 |
|---|---|
| `test_db.py` | 資料庫讀取、最新 10 封的排序 |
| `test_generate_send.py` | 產生誘餌、品牌欄位、外洩模擬（只外洩在外洩日之前註冊的人）、寄信 |
| `test_catch_mail.py` | 抓信、分頁、不重複存、標頭和標準答案分開存放 |
| `test_detect_leak.py` | 外洩判斷、時間區間、矛盾檢查、同一品牌多次外洩 |
| `test_detect_sender.py` | 特徵抽取、分組、冒充多個品牌的攻擊者仍被分在同一組 |
| `test_detect_similar.py` | 正規化、相似度、分群和模板吻合 |

### 文件和其他

| 檔案 | 內容 |
|---|---|
| `PROJECT_STATUS.md` | 這份文件 |
| `DESIGN.md` | **下一版的設計**：品牌和供應商（平台、金流、物流）、四種誘餌、跨品牌聯防、事件層、儀表板 |
| `README.md` | 英文的安裝、執行、資料格式說明 |
| `final.md`、`Setup.md` | 最初的架構筆記 |
| `midterm_proposal.pdf` | 期中提案 |
| `requirements.txt` | Python 套件：Faker、requests、streamlit |
| `data/` | 範例資料。**注意：這是舊格式**（客戶沒有品牌欄位），請依下面的步驟重新產生 |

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

### 3. 跑完整流程

建議用新的資料檔，避免和 `data/` 裡的舊格式混在一起：

```bash
python Faker.py --count 100 --seed 42 --db demo/customers.db --email-list demo/emails.txt
python SendMail.py --db demo/customers.db --seed 1 --leaks 3 --scenario-log demo/scenarios.jsonl
python CatchMail.py --db demo/emails.db
python DetectLeak.py --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
python DetectSender.py --emails-db demo/emails.db --customers-db demo/customers.db --truth
python DetectSimilar.py --emails-db demo/emails.db --truth
python -m streamlit run Display.py --server.address 127.0.0.1 -- --db demo/emails.db
```

每支程式都可以加 `--help` 查看參數。

### 4. 跑測試

```bash
python -m unittest discover -s tests -v
```

## 目前的結果（模擬資料）

| 分析 | 結果 |
|---|---|
| 誰洩漏的 | 200 次模擬：找出品牌 100%、強證據時間區間 100%、弱證據時間區間 89%（寬度中位數 57 天）、欄位判斷 100% |
| 寄件來源 | 透過 Mailpit 跑 64 封、3 個攻擊者：成對 precision 100%、recall 100% |
| 話術 | 同一批 64 封分成 4 群，和真正的模板完全吻合；同一話術的相似度 0.86–1.00，不同話術 0.12–0.35 |

## 一定要知道的限制

- **100% 是在受控模擬中的結果。** 話術固定、攻擊者的基礎設施沒有重疊，所以很容易分。這只能證明程式能正確處理我們設定的情況，**不能代表真實詐騙信的準確率**。
- **只偵測 email。** 台灣最常見的「解除分期」詐騙主要透過電話進行。
- **目前只能判斷「哪個品牌的誘餌被打到」**，分不出是品牌自己外洩，還是它的平台、金流、物流外洩。這是下一版（DESIGN.md）要補的。
- **用語要保守**：「寄件來源關聯群組」不等於同一個人，From 可以偽造；「沒觸發」也不代表沒外洩。
- **標準答案隔離**：`X-PPC-*` 標頭和 `scenarios.jsonl` 只能用來**計分**，分析程式絕對不能讀，否則就是作弊。

## 下一步

照 [DESIGN.md](DESIGN.md) 的階段進行：

1. M1：品牌和供應商的對應、四種誘餌。
2. M2：供應商外洩、話術拆成資料、故事、管道三個部分、分波寄送。
3. M3：可能來源推論、**跨品牌聯防通知**。
4. M4：事件層。
5. M5：Streamlit 儀表板。
6. M6：應變報告、評估實驗。
