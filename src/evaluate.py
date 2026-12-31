#!/usr/bin/env python3
"""跑完所有案例，和原規則基準（任一告警 rule.level >= 10）比較，寫入 docs/evidence/。"""
import csv
import json
import sys
from pathlib import Path

from ssh_triage import ROOT, run

OUT = ROOT / "docs" / "evidence"


def baseline(path):
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    ids = sorted({r["rule"]["id"] for r in rows if r["rule"]["level"] >= 10})
    return ("ALERT" if ids else "SILENT"), ids


def triage_case(folder, cfg=None):
    return run(folder / "alerts.json", folder / "approvals.csv", folder / "coverage.json", cfg)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    expected = json.loads((ROOT / "data" / "expected.json").read_text(encoding="utf-8"))
    rows, details = [], {}
    for cid, spec in expected.items():
        folder = ROOT / "data" / "cases" / cid
        base, ids = baseline(folder / "alerts.json")
        result = details[cid] = triage_case(folder)
        rows.append({"case": cid, "expected": spec["expected"], "baseline": base,
                     "baseline_rules": "+".join(ids), "actual": result["verdict"],
                     "match": "yes" if result["verdict"] == spec["expected"] else "NO",
                     "reason": " / ".join(result["findings"][0]["reasons"])})

    def count(want, key, value):
        group = [r for r in rows if r["expected"] == want]
        return f"{sum(r[key] == value for r in group)}/{len(group)}"

    lines = [f"{'Case':<5}{'Expected':<10}{'Baseline':<10}{'Actual':<10}{'Match':<7}Reason"]
    lines += [f"{r['case']:<5}{r['expected']:<10}{r['baseline']:<10}{r['actual']:<10}{r['match']:<7}{r['reason']}"
              for r in rows]
    lines += ["", f"應命中而抓到      基準 {count('HIT', 'baseline', 'ALERT')}  本工具 {count('HIT', 'actual', 'HIT')}",
              f"應排除卻告警      基準 {count('EXCLUDE', 'baseline', 'ALERT')}  本工具 {count('EXCLUDE', 'actual', 'HIT')}",
              f"資料不足標為補查  基準 不支援  本工具 {count('REVIEW', 'actual', 'REVIEW')}",
              "", "R3 門檻敏感度（登入成功前的失敗次數）"]
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    for n in range(3, 9):
        v = {c: triage_case(ROOT / "data" / "cases" / c, {**cfg, "success_after_failures": n})["verdict"]
             for c in expected}
        good = sum(v[c] == "HIT" for c in v if expected[c]["expected"] == "HIT")
        false = sum(v[c] == "HIT" for c in v if expected[c]["expected"] == "EXCLUDE")
        unsure = sum(v[c] == "REVIEW" for c in v if expected[c]["expected"] == "REVIEW")
        lines.append(f"  >= {n}: 命中 {good}/7  誤報 {false}/4  補查 {unsure}/4")
    text = "\n".join(lines) + "\n"
    print(text)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.txt").write_text(text, encoding="utf-8", newline="\n")
    (OUT / "details.json").write_text(json.dumps(details, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8", newline="\n")
    with open(OUT / "results.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
