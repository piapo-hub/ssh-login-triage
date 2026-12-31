# SRV01 SSH 登入異常分流

選題 1。讀取 Wazuh 匯出的 `alerts.json`，把同一主機、同一來源 IP 的 SSH 登入紀錄彙整起來，判為三種結果：

| 結果 | 意思 |
|---|---|
| `HIT` | 需要追查 |
| `EXCLUDE` | 未達門檻，或在有效核准範圍內 |
| `REVIEW` | 資料不足，要先補查 |

完整測試與判斷見 [技術測試報告](docs/technical-test-report.md)。

## 環境

- Python 3.11 以上，不需安裝套件。開發時使用 Python 3.14.8、Windows 11。
- 不需要連上 Wazuh。主要測試資料是合成的，另有一筆課堂 Lab 真實案例 R1；格式與規則參考 Wazuh v4.14.10（課堂 Lab 使用的版本）。

## 重跑

在專案根目錄依序執行（若系統指令是 `python3`，請自行替換）：

```
python tools/make_cases.py
python src/evaluate.py
python -m unittest discover -v -s tests
```

1. 重新產生 15 個案例到 `data/cases/`。內容固定，每次相同。
2. 跑完所有案例並和原規則比較，寫入 `docs/evidence/`。
3. 跑 10 項邊界測試。

預期看到：應命中的案例，原規則抓到 3/7，本工具 6/7。`H7` 與 `E4` 會顯示 `NO`，這是保留下來的漏報與誤報，不是執行失敗。

單獨跑一個案例：

```
python src/ssh_triage.py data/cases/U4/alerts.json --approvals data/cases/U4/approvals.csv
```

有收集缺口的案例再加 `--coverage data/cases/U2/coverage.json`。真實匯出檔也用同一指令，每行須為一筆 JSON。

### 匯出課堂 Lab 的告警

不要用 Lab 附的 `export-alerts` 腳本。它只留下等級 5 以上的告警，會濾掉登入成功（5715，等級 3），使 R3 漏報。請在 `aibasxdr-lab` 資料夾匯出完整紀錄：

```
docker compose exec -T wazuh.manager cp /var/ossec/logs/alerts/alerts.json /tmp/alerts.json
docker compose cp wazuh.manager:/tmp/alerts.json ./alerts-full.json
```

若匯出檔沒有等級 5 以下的告警，程式會在輸出的 `notes` 提醒。這兩行指令已在課堂 Lab（Wazuh 4.14.10）實測可用。

## 資料流

```
SRV01 /var/log/auth.log → Wazuh agent → Wazuh 規則 → alerts.json
                                                        ↓
                        核准單 CSV、收集缺口 JSON → ssh_triage.py → HIT / EXCLUDE / REVIEW
```

本專案實際測到的是 `alerts.json` 之後的環節。前半段由 `make_cases.py` 模擬。

另外做了兩項真實環境驗證：

- 15 個案例的日誌送進課堂 Lab 的 Wazuh 規則引擎，129 行觸發的規則全部與模擬相同。重跑：`python tools/replay_logtest.py`，需要啟動課堂 Lab，約 18 分鐘。
- `data/real/R1/` 是課堂 Lab 從 agent 到 Wazuh 的真實告警，共 4 筆。

## 判斷規則

門檻都在 `config.json`。

| 規則 | 條件（同主機、同來源 IP） |
|---|---|
| R1 密集失敗 | 120 秒內 8 次 |
| R2 慢速失敗 | 30 分鐘內 10 次 |
| R3 失敗後成功 | 成功前 30 分鐘內失敗 5 次 |
| R4 多個帳號 | 30 分鐘內 5 個帳號失敗 |

## 檔案

| 路徑 | 內容 |
|---|---|
| `src/ssh_triage.py` | 分流程式 |
| `src/evaluate.py` | 批次測試與基準比較 |
| `tools/make_cases.py` | 合成資料產生器 |
| `data/expected.json` | 各案例的預期結果與理由 |
| `data/cases/` | 測試輸入，`raw.log` 是對應的原始 sshd 日誌 |
| `data/personal/` | 個人對照測試 |
| `data/real/R1/` | 課堂 Lab 的真實告警 |
| `docs/evidence/` | 測試輸出與截圖 |

合成資料的 IP 都取自文件專用網段（203.0.113.0/24、198.51.100.0/24），帳號與單號皆為虛構。R1 的 172.19.0.x 是課堂 Lab 的容器內部 IP，`alice` 是 Lab 預設帳號，不含密碼。
