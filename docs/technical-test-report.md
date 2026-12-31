# 技術測試報告：SRV01 SSH 登入異常分流

- 選題：1. SSH 登入異常
- 姓名：廖沐風
- 測試日期：2026-12-31
- 版本：Wazuh 規則參考 v4.14.10；Python 3.14.8；門檻見 [config.json](../config.json)
- 重跑方式：[README](../README.md#重跑)

## 1. 摘要

問題：SRV01 出現 SSH 登入失敗時，怎麼分辨偶爾打錯密碼和需要追查的猜密碼行為？

我們把同一來源 IP 的登入紀錄彙整起來判斷，用 15 個合成案例測試：

| 指標 | 原規則 | 本工具 |
|---|---|---|
| 應命中而抓到 | 3/7 | **6/7** |
| 應排除卻告警 | 1/4 | 1/4 |
| 資料不足而標為補查 | 不支援 | 4/4 |

改善來自慢速猜測、混合帳號與多帳號嘗試。仍有一筆漏報（H7）和一筆誤報（E4）。

**限制：** 資料與門檻由同一方設計，案例也很少。這些數字只說明程式在這 15 例的行為，不能當成真實環境的偵測率。

## 2. 情資與假設

| 來源 | 日期或版本 | 用到的內容 |
|---|---|---|
| [ASEC：Linux SSH 伺服器惡意程式統計，2026 Q2](https://asec.ahnlab.com/en/94396/) | 2026-07-03 | 蜜罐觀察到針對 Linux SSH 的暴力與字典攻擊，登入成功後下載 XMRig 與擴散程式 |
| [MITRE ATT&CK T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | v2.8，2026-11-03 更新 | 技術分類 |
| [MITRE ATT&CK T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | v1.8，2026-11-04 更新 | 攻擊者會嘗試多個帳號，也可能刻意放慢以避開門檻 |
| [Wazuh sshd 規則](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0095-sshd_rules.xml)、[攻擊規則](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0280-attack_rules.xml) | v4.14.10 | 比較基準的次數與時間窗 |

**假設：** 若有人對 SRV01 猜密碼，`/var/log/auth.log` 會留下同一來源的多次失敗，而且可能放慢速度或更換帳號，使原規則不觸發。

**預期證據位置：** Wazuh 告警的 `full_log`、`data.srcip`、`data.dstuser`、`data.srcuser`、`timestamp`。

**會留下相同紀錄的正常行為：**

- 使用者忘記密碼，連續輸錯後成功（E1、E4）
- 經核准的弱密碼稽核（E2）
- 自動化工具大量登入（E3）

## 3. 方法

### 比較基準

基準是「案例中有任一告警的 `rule.level` ≥ 10」。相關的 Wazuh 規則如下：

| 規則 | 條件 | 等級 |
|---|---|---|
| 5712 | 不存在的帳號，同 IP 120 秒內 8 次 | 10 |
| 5763 | 存在的帳號，同 IP 120 秒內 8 次 | 10 |
| 40111 | 登入失敗合計，同 IP 160 秒內 12 次 | 10 |
| 40112 | 上述告警後 240 秒內同 IP 登入成功 | 12 |

### 本工具的做法

R1 至 R4 的條件列在 [README](../README.md#判斷規則)。另有六個處理細節：

- **從 `full_log` 判斷成敗，不數 `rule.id`。** 第 8 次失敗的告警會改掛 5763，只數 5760 會少算一次。
- **`Invalid user` 與 `Failed password` 兩行算一次嘗試。** 同一次登入會產生兩筆 5710。
- **展開 `message repeated N times`。** rsyslog 可能把連續相同訊息合併成一行，程式依 N 計數。
- **主機名稱不分大小寫。** 課堂 Lab 的 agent 名稱是小寫 `srv01`。
- **核准單要比對主機、來源、時間。** 過期視為沒有核准；欄位不完整則列為補查。
- **缺來源 IP、缺時區、鄰近收集缺口時標為 `REVIEW`。** 程式不自行猜測。

門檻的取捨：R1 沿用 Wazuh 的 8 次與 120 秒。R2 至 R4 是為本作業設定的初始值，沒有用真實流量校正。

## 4. 測試結果

預期與理由先寫在 [expected.json](../data/expected.json)，再執行 `python src/evaluate.py`。

| 案例 | 情境 | 預期 | 原規則 | 實際 | 相符 |
|---|---|---|---|---|---|
| H1 | 1 分鐘內 10 次失敗 | HIT | 告警 | HIT | 是 |
| H2 | 10 次密集失敗後成功 | HIT | 告警 | HIT | 是 |
| H3 | 每 90 秒一次，12 次後成功 | HIT | 無 | HIT | 是 |
| H4 | 存在與不存在的帳號混合 8 次 | HIT | 無 | HIT | 是 |
| H5 | 每 3 分鐘換帳號，共 6 個 | HIT | 無 | HIT | 是 |
| H6 | 核准到期後仍密集失敗 | HIT | 告警 | HIT | 是 |
| H7 | 6 個 IP 各失敗 2 次，第 7 個成功 | HIT | 無 | EXCLUDE | **否，漏報** |
| E1 | 錯 2 次後成功 | EXCLUDE | 無 | EXCLUDE | 是 |
| E2 | 核准時段內的稽核 | EXCLUDE | 告警 | EXCLUDE | 是 |
| E3 | ansible 金鑰登入 8 次 | EXCLUDE | 無 | EXCLUDE | 是 |
| E4 | 本人錯 6 次後成功 | EXCLUDE | 無 | HIT | **否，誤報** |
| U1 | 缺來源 IP | REVIEW | 無 | REVIEW | 是 |
| U2 | 失敗後 agent 離線，恢復後成功 | REVIEW | 無 | REVIEW | 是 |
| U3 | 時間沒有時區 | REVIEW | 無 | REVIEW | 是 |
| U4 | 核准單缺到期時間 | REVIEW | 告警 | REVIEW | 是 |

**H7 漏報：** 工具以單一來源 IP 分組，看不到多個 IP 猜同一帳號。可再加一條「同帳號、多來源」規則。

**E4 誤報：** 紀錄和猜中密碼的樣子相同，只能靠本人確認。R3 門檻改為 7 可消除這筆，本批案例也沒有因此增加漏報。我們仍維持 5，因為提高後會放過「失敗 5 或 6 次就猜中」的情況，而這批資料沒有測到。

### 用真實 Wazuh 驗證基準

我們把 15 個案例共 129 行日誌，依原始時間間隔送進課堂 Lab 的 `wazuh-logtest`（Wazuh 4.14.10），每個案例使用獨立 session。

**129 行觸發的規則全部與推算相同**，因此原規則抓到 3/7、誤報 1/4，是真實規則引擎的結果。逐行紀錄見 [logtest.csv](evidence/logtest.csv)，重跑指令是 `python tools/replay_logtest.py`（需要課堂 Lab，約 18 分鐘）。

### 課堂匯出腳本的影響

課堂 Lab 的 `export.sh` 只匯出等級 5 以上的告警，登入成功（5715，等級 3）會被濾掉。我們用同樣條件過濾 15 個案例後重跑，有三例的結果或命中規則改變：

| 案例 | 完整資料 | 過濾後 |
|---|---|---|
| H3 | HIT（R2、R3） | HIT（只剩 R2） |
| E4 | HIT（R3） | EXCLUDE |
| E3 | EXCLUDE | REVIEW（沒有可用紀錄） |

H3 會失去最重要的證據，也就是後來登入成功。E4 雖然剛好符合預期，但原因是證據不見了，不是判斷變準。因此要匯出完整紀錄，程式也會在只看到等級 5 以上告警時提醒。

### 真實紀錄的發現（R1）

R1 只有 3 次輸錯密碼，卻顯示出兩個合成資料沒有涵蓋的情況：

- **合併訊息會少掉來源 IP。** 第 2、3 次失敗被 rsyslog 合併成 `message repeated 2 times`。該筆告警沒有 `data.srcip`，Wazuh 無法用它做同來源計數。本工具從 `full_log` 取回 IP，並正確算成 3 次。
- **原規則對打錯密碼也會發出高等級告警。** 規則 2502 對這 3 次失敗發出等級 10 告警。依本報告的基準（等級 10 以上），R1 是原規則的一筆誤報，本工具則判為 EXCLUDE。

R1 不列入前面 15 例的統計。

### 資料來源是否完整

| 資料 | 涵蓋主機 | 是否完整 |
|---|---|---|
| SSH 登入紀錄（auth.log → Wazuh） | SRV01（合成） | 是，U1 至 U3 刻意缺漏 |
| 核准單 | SRV01（合成） | U4 刻意缺到期時間 |
| 登入後的指令紀錄（snoopy） | 未納入 | 否 |
| 真實 Wazuh 告警 | srv01（只有 R1） | 部分，沒有真實的攻擊紀錄 |

### 測試限制

- 15 個案例的日誌是合成的。`rule.id` 先由 [make_cases.py](../tools/make_cases.py) 推算，再用真實 Wazuh 的規則引擎驗證，但沒有經過 agent 傳送。
- 各案例分開測，沒有測大量混合流量。
- 只處理英文 OpenSSH 的 `Failed`、`Invalid user`、`Accepted` 訊息。
- Wazuh 的次數規則以事件**到達時間**計算。把 H3 快速貼進 `wazuh-logtest` 會讓慢速案例變成密集案例，所以重播必須照原始間隔。

## 5. 事件分析與處置

以下以合成案例 H2、H3 示範分流。

### 分流順序

1. **H2 優先。** 規則 40112 等級 12，密集失敗後登入成功，帳號可能已遭冒用。
2. **H3 次之。** 同樣有登入成功，但原規則只留下等級 3 與 5 的告警，容易被忽略。
3. H1、H4、H5、H6 沒有登入成功，排在後面。
4. U1 至 U4 先補資料再判斷。

### 時間軸（UTC，台灣時間加 8 小時）

| 時間 | 案例 | 事件 ID | 規則 | 內容 |
|---|---|---|---|---|
| 01:00:00 | H2 | H2-001 | 5760 | 203.0.113.12 以 deploy 登入失敗 |
| 01:00:35 | H2 | H2-008 | 5763 | 第 8 次失敗，原規則告警 |
| 01:01:10 | H2 | H2-011 | 40112 | deploy 登入成功 |
| 01:00:00 | H3 | H3-001 | 5760 | 203.0.113.13 以 backup 登入失敗 |
| 01:13:30 | H3 | H3-010 | 5760 | 第 10 次失敗，R2 成立 |
| 01:18:00 | H3 | H3-013 | 5715 | backup 登入成功，R3 成立 |

### 證據判讀（H3）

- **Observed：** 203.0.113.13 在 16 分 30 秒內對 backup 失敗 12 次，間隔都是 90 秒，之後以密碼登入成功。
- **Inferred：** 固定間隔像是自動化工具，且可能刻意避開 120 秒門檻。假設在此案例成立。
- **Unknown：** 登入者是不是帳號本人；登入後執行了什麼；這是不是密碼過期的備份排程。排程也會有固定間隔，因此不能只憑這些紀錄認定入侵。

### 本人對 H3 的判斷

> 1.我覺得是程式 因為太固定90秒登入一次 感覺是腳本
> 2.直接把這個IP黑名單

- **與初稿相同：** 固定間隔像是自動化工具。
- **與初稿不同：** 本人的第一個動作是封鎖來源 IP，初稿則是先保存紀錄。封鎖 IP 能立刻擋住同一來源，適合作為緊急圍堵，因此加入下表。
- **還要注意：** H3 已經登入成功。只封鎖 IP 不夠，攻擊者可能換 IP 再用同一組密碼，所以仍要處理帳號與現有連線。若來源其實是備份主機，封鎖也會中斷備份，要盡快向負責人確認。

### 處置與複測

| 順序 | 負責人 | 動作 |
|---|---|---|
| 1 | SOC 值班 | 封鎖來源 IP 203.0.113.13，並記下時間（本人判斷） |
| 2 | SOC 值班 | 保存 H3 相關告警與 auth.log，查同一 IP 是否連過其他主機 |
| 3 | 帳號負責人 | 確認 01:18 是否為本人或備份排程登入 |
| 4 | 系統管理員 | 無法確認時，停用 backup、中斷連線、更換密碼與金鑰 |
| 5 | 系統管理員 | 查登入後的程序、排程與 `authorized_keys` 變更 |
| 6 | 偵測維護者 | 調整規則後重跑全部案例，確認 H1 至 H6 仍為 HIT，E1 至 E3 仍為 EXCLUDE |

長期改善：改用金鑰登入、限制 SSH 來源網段、監控 agent 離線。

## 6. 個人對照測試與核對

> 本節由每位同學親自完成。做法見 [個人對照測試說明](../data/personal/README.md)。

**姓名：** 廖沐風

### 對照測試

| 項目 | A | B |
|---|---|---|
| 案例 ID | S01-A | S01-B |
| 唯一改變的條件：失敗次數 | 7 次 | 8 次 |
| 執行前的預期（本人） | 排除 | 要追查 |
| 實際結果（本人執行） | EXCLUDE（排除） | HIT（要追查） |
| 輸入 | [alerts.json](../data/personal/S01-A/alerts.json) | [alerts.json](../data/personal/S01-B/alerts.json) |

輸出：[personal-results.txt](evidence/personal-results.txt)、[personal-details.json](evidence/personal-details.json)。重跑：`python tools/run_personal.py`

兩筆的帳號、來源 IP 與間隔（每 10 秒一次）都相同，B 只多第 8 次失敗。

**為什麼這樣改（本人原話）：**

> 我想到例如iphone手機遇到輸入密碼錯誤5次會鎖起來 但網站的密碼因為字符可能比較多 5次可能有點嚴苛 所以猜猜看比較大一些的次數 8次

**結果：** 兩筆都與執行前的預期相同。只多一次失敗，判斷就從排除變成要追查。這也表示門檻有極限：攻擊者若在 2 分鐘內停在 7 次，R1 不會命中，要靠 R2 至 R4 補足。

![本人執行 S01-A 與 S01-B 的結果](evidence/personal-run.png)

### 親自核對一筆（案例 R1）

R1 是在課堂 Lab（Wazuh 4.14.10）由本人操作產生的真實紀錄，不是合成資料。

- **操作：** 2026-12-31，從 ws01 以 alice 連線 srv01，故意輸入錯誤密碼 3 次。
- **Wazuh 查詢：** `rule.id:5760`，時間範圍 Last 1 hour，共 2 筆。
- **核對的事件 ID：** `1798704841.2366932`

| 欄位 | 值 |
|---|---|
| `timestamp`（畫面為台灣時間） | 2026-12-31 16:14:01 |
| `agent.name` | srv01 |
| `rule.id` / `rule.level` | 5760 / 5 |
| `data.srcip` | 172.19.0.6 |
| `data.dstuser` | alice |
| `full_log` | `Dec 31 16:14:01 srv01 sshd[1265]: Failed password for alice from 172.19.0.6 port 57888 ssh2` |

- **本工具結果：** EXCLUDE，失敗 3 次，未達任何門檻。
- **重跑：** `python src/ssh_triage.py data/real/R1/alerts.json`
- **輸入與輸出：** [alerts.json](../data/real/R1/alerts.json)、[R1-result.json](evidence/R1-result.json)

**我的判斷與理由（本人原話）：**

> 我覺得應該是打錯密碼 因為三次都打了相同的密碼 可能以為是自己輸入的時候不小心輸入錯 所以又打了一樣的密碼

**這個判斷的依據分類：**

- **Observed：** 同一來源、同一帳號，約 20 秒內失敗 3 次。
- **操作者自述：** 三次輸入相同密碼。日誌不會記錄密碼內容，所以這點無法從 Wazuh 查證。
- **Unknown：** 只看日誌時，無法知道每次輸入的密碼是否相同。實務上要向帳號本人確認。

### 截圖

事件列表：

![Wazuh 事件列表，rule.id 5760 共 2 筆](evidence/wazuh-list.webp)

單筆事件詳情，含事件 ID 與原始日誌：

![事件 1798704841.2366932 詳情](evidence/wazuh-event.png)

## 7. AI 使用說明

使用 Claude Code（Claude Opus 5.6），用於以下步驟：

- 選定題目、查找情資與 Wazuh 官方規則
- 撰寫程式、合成資料、測試案例與預期結果
- 執行第 4 節的測試
- 起草 README 與本報告，包含判讀與處置建議；標示為本人原話的部分除外

本人完成的部分：

- 在自己的電腦安裝 Docker，並登入課堂 Lab 的 Wazuh
- 親自產生 R1 的登入失敗事件，在 Wazuh 核對事件 ID、來源 IP 與原始日誌
- 選擇個人對照測試的條件、先寫下預期，再親自執行；結果與預期相同
- 判斷 R1 與 H3，原話分別收錄在第 6 節與第 5 節

本人的修正：H3 的第一個處置動作改為封鎖來源 IP，與 AI 初稿不同。

AI 也協助啟動課堂 Lab、把 15 個案例送進 Wazuh 驗證，並整理本人提供的截圖與回答。

## 8. 證據索引

| 檔案 | 內容 |
|---|---|
| [results.txt](evidence/results.txt) | 逐案結果、統計、R3 門檻比較 |
| [results.csv](evidence/results.csv) | 同一結果的表格版 |
| [details.json](evidence/details.json) | 每個判斷引用的事件 ID |
| [logtest.csv](evidence/logtest.csv) | 真實 Wazuh 逐行驗證結果 |
| [personal-run.png](evidence/personal-run.png) | 本人執行對照測試的截圖 |
| [personal-results.txt](evidence/personal-results.txt) | 個人對照測試輸出 |
| [unittest.txt](evidence/unittest.txt) | 10 項邊界測試輸出 |
| [data/cases](../data/cases) | 合成測試輸入 |
| [data/real/R1](../data/real/R1) | 課堂 Lab 真實告警 |
| [R1-result.json](evidence/R1-result.json) | R1 分析結果 |
| [wazuh-list.webp](evidence/wazuh-list.webp)、[wazuh-event.png](evidence/wazuh-event.png) | 本人的 Wazuh 截圖 |
