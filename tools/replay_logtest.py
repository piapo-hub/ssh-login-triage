#!/usr/bin/env python3
"""把各案例的 raw.log 依原始間隔送進真實 wazuh-logtest，記錄每行觸發的規則。

次數規則以到達時間計算，所以要照實際間隔送。各案例使用獨立 session、同時進行，
最久的 H3 約 18 分鐘。只送日誌文字，不會產生任何登入。
"""
import argparse
import csv
import json
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULT = re.compile(r"^\s+id: '(\d+)'\s+level: '(\d+)'", re.M)


def replay(folder, container, out):
    alerts = [json.loads(x) for x in (folder / "alerts.json").read_text(encoding="utf-8").splitlines()]
    times = [datetime.fromisoformat(a["timestamp"]).timestamp() for a in alerts]
    p = subprocess.Popen(["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         encoding="utf-8")
    text = []
    reader = threading.Thread(target=lambda: text.extend(p.stdout))
    reader.start()
    start = time.monotonic()
    for a, t in zip(alerts, times):
        time.sleep(max(0, t - times[0] - (time.monotonic() - start)))
        p.stdin.write(a["full_log"] + "\n")
        p.stdin.flush()
    p.stdin.close()
    p.wait()
    reader.join()
    # 每行日誌的輸出以 Phase 1 開頭；沒有 Phase 3 表示沒有命中規則。
    blocks = "".join(text).split("**Phase 1:")[1:]
    if len(blocks) != len(alerts):
        raise RuntimeError(f"{folder.name}: 送出 {len(alerts)} 行，只收到 {len(blocks)} 筆結果")
    rows = []
    for a, b in zip(alerts, blocks):
        m = RESULT.search(b)
        rows.append({"case": folder.name, "event_id": a["id"], "simulated": a["rule"]["id"],
                     "wazuh": m.group(1) if m else "", "level": m.group(2) if m else ""})
    out[folder.name] = rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--container", default="aibasxdr-wazuh.manager-1")
    p.add_argument("--out", default=str(ROOT / "docs" / "evidence" / "logtest.csv"))
    p.add_argument("cases", nargs="*", help="案例 ID，預設全部")
    a = p.parse_args()
    root, out = ROOT / "data" / "cases", {}
    names = a.cases or sorted(d.name for d in root.iterdir())
    jobs = [threading.Thread(target=replay, args=(root / n, a.container, out)) for n in names]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    missing = [n for n in names if n not in out]
    if missing:
        raise SystemExit(f"未完成：{missing}")
    rows = [r for n in names for r in out[n]]
    with open(a.out, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for n in names:
        high = sorted({r["wazuh"] for r in out[n] if r["level"] and int(r["level"]) >= 10})
        diff = [r["event_id"] for r in out[n] if r["wazuh"] != r["simulated"]]
        print(n, "ALERT" if high else "SILENT", "+".join(high) or "-", "diff:", diff or "none")


if __name__ == "__main__":
    main()
