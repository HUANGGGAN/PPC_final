# Demo 腳本（約 4 分鐘）

報告第 8 張投影片的現場操作。全部只要**三個指令**，其餘都在瀏覽器上看。

**記法：重來 → 第二波 → 新品牌**

```powershell
python run_demo.py --reset --clear-mailpit
python run_demo.py --wave 2
python run_demo.py --new-brand
```

---

## 事前準備（上台前做好）

1. 開 Docker Desktop，然後啟動 Mailpit：

   ```powershell
   docker start mailpit
   ```

2. 在專案資料夾開**兩個終端機**，都先啟用虛擬環境：

   ```powershell
   .venv\Scripts\Activate.ps1
   ```

3. 終端機 A：先跑一次第一個指令，讓 `demo/` 裡有資料，儀表板才打得開：

   ```powershell
   python run_demo.py --reset --clear-mailpit
   ```

4. 終端機 B：開儀表板，**這個視窗整場都不要關**：

   ```powershell
   python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
   ```

   瀏覽器打開 <http://127.0.0.1:8501>，放大到投影看得清楚。

5. 備用：Demo 影片放在桌面，現場出問題就改播影片。

> 為什麼要 `--clear-mailpit`：每次 Demo 用同一組誘餌（預設 seed 1）。Mailpit 裡如果還留著上一次的詐騙信，第一波就會看到所有品牌都被打到，黃色聯防通知不會出現。`--clear-mailpit` 會刪掉 Mailpit 裡**所有**信件，只是本機測試用的信，沒有關係。

---

## 上台操作

| 步驟 | 在哪裡 | 輸入／操作 | 畫面上看到 | 可以說 |
|---|---|---|---|---|
| 1 | 終端機 A | `python run_demo.py --reset --clear-mailpit` | 終端機跑完：產生 150 個誘餌、寄 20 封正常通知和第一波詐騙信、收信、分析 | 「一個指令：放誘餌、詐騙集團寄信、我們收信分析。」 |
| 1 | 瀏覽器 | 按 **F5** | 營運中心：事件 I1，可能來源**雲帆開店（開店平台）**；藍鯨購物、楓葉選物（品牌）被打到；20 封正常通知不列入分析 | 「品牌自己寄的出貨通知不會被誤判。」 |
| 2 | 瀏覽器 | 側邊欄「觀看身分」→ **品牌：星河商城** | **黃色**聯防通知：同平台的品牌被打到，你還沒有 | 「星河還沒被打到，就先收到提醒。」 |
| 3 | 瀏覽器 | 切回營運中心，「事件詳情」分頁 → 事件 I1 | 證據（27 封寄給只註冊的誘餌，排除金流、物流）、外洩時間區間、建議行動、下載事件報告 | 「每個結論都附證據和時間區間。」 |
| 4 | 終端機 A | `python run_demo.py --wave 2` | 寄出第二波 | 「幾天後，詐騙集團寄第二波。」 |
| 4 | 瀏覽器 | 按 **F5** → 觀看身分切回 **星河商城** | 變成**紅色**：星河的誘餌也被打到，證實了先前的通知 | 「通知是對的。」 |
| 5 | 終端機 A | `python run_demo.py --new-brand` | 加入新品牌**日出市集**、替它做 20 個誘餌（四種各 5 個），接著模擬它的平台**星點商店**外洩 | 「新品牌上線只要一個指令，不用改程式。」 |
| 5 | 瀏覽器 | 按 **F5** → 觀看身分 → **品牌：日出市集** | 紅色：你的誘餌已被打到；事件 I2，可能來源星點商店（開店平台） | 「新品牌一上線就被保護到。」 |

時間不夠時，第 5 步可以跳過。

---

## 注意事項

- **按 F5 就會重新分析**：儀表板發現資料庫有變動會自動重算，不用另外按「重新分析」。按 F5 後「觀看身分」會回到營運中心，要再切一次。
- **`--new-brand` 只能跑一次**：再跑會提示「已經加入了」。要整個重來就從第一個指令開始。
- 第 5 步終端機會出現一行 `Next: plant its canaries with python Faker.py ...`，這是加品牌程式的提示，`run_demo.py` 已經接著做了，可以忽略。
- **Mailpit 沒開**：終端機會顯示 `Mailpit is not reachable`，執行 `docker start mailpit` 再試一次。
- 想看收到的詐騙信原文：<http://127.0.0.1:8025>（Mailpit 的網頁）。

## 名稱對照

| 名稱 | 類別 | 程式裡的 ID |
|---|---|---|
| 藍鯨購物 | 品牌 | `bluewhale` |
| 楓葉選物 | 品牌 | `maplestore` |
| 星河商城 | 品牌 | `galaxymall` |
| 晨光生活 | 品牌 | `dawnlife` |
| 海豚 3C | 品牌 | `dolphin3c` |
| 日出市集 | 品牌（Demo 第 5 步才加入） | `sunrise` |
| 雲帆開店 | 開店平台 | `platform-x` |
| 星點商店 | 開店平台 | `platform-y` |
