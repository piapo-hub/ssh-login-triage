#!/usr/bin/env python3
"""SSH 登入異常分流：讀 Wazuh alerts（每行一個 JSON），輸出 HIT / EXCLUDE / REVIEW。

只用 Python 標準函式庫。同一主機、同一來源 IP 為一組：
  R1 密集失敗  R2 慢速失敗  R3 多次失敗後成功  R4 同來源嘗試多個帳號
"""
import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PRIORITY = {"EXCLUDE": 0, "REVIEW": 1, "HIT": 2}

FAILED = re.compile(r"Failed \S+ for (?:invalid user |illegal user )?(\S+) from (\S+) port (\d+)")
INVALID = re.compile(r"(?:Invalid|Illegal) user (\S*) from (\S+)(?: port (\d+))?")
REPEATED = re.compile(r"message repeated (\d+) times:")
ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+) port (\d+)")


def parse_time(text):
    """回傳含時區的時間；格式錯誤或沒有時區都回傳 None，不自行猜測。"""
    try:
        t = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else None


def load_alerts(path):
    """讀取 NDJSON，回傳 (SSH 嘗試清單, 無法解析的行號清單, 提醒清單)。"""
    events, bad, seen, levels = [], [], set(), []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        try:
            a = json.loads(line)
            eid = str(a.get("id") or f"line-{n}")
            data, log = a.get("data") or {}, a.get("full_log") or ""
            rule = a.get("rule") or {}
            agent = (a.get("agent") or {}).get("name") or "(無主機)"
            levels.append(int(rule.get("level", 0)))
        except (ValueError, TypeError, AttributeError):
            bad.append(n)
            continue
        if eid in seen:  # 同一告警重複匯出
            continue
        seen.add(eid)
        # 依原始日誌判斷，不靠 rule.id：第 8 次失敗的告警會改掛 5712/5763，
        # 只數 5710/5760 會少算。
        for kind, pattern in (("fail", FAILED), ("invalid", INVALID), ("success", ACCEPTED)):
            m = pattern.search(log)
            if m:
                break
        else:
            if "sshd" in log and re.search(r"Failed \S+ for|Accepted \S+ for", log):
                kind, m = ("fail" if "Failed" in log else "success"), None
            else:
                continue
        user = m.group(1) if m else data.get("dstuser") or data.get("srcuser") or ""
        ip = m.group(2) if m else data.get("srcip")
        port = m.group(3) if m else data.get("srcport")
        # rsyslog 會把連續相同訊息合併成「message repeated N times」。
        repeat = REPEATED.search(log)
        event = {"id": eid, "kind": kind, "user": user, "ip": ip, "port": port,
                 "agent": agent, "rule": str(rule.get("id", "")),
                 "time": parse_time(a.get("timestamp"))}
        events.extend(dict(event) for _ in range(int(repeat.group(1)) if repeat else 1))
    # sshd 對不存在的帳號會寫 Invalid user 與 Failed password 兩行，其實是一次嘗試。
    failed = {(e["agent"], e["ip"], e["port"]) for e in events if e["kind"] == "fail"}
    result = []
    for e in events:
        if e["kind"] == "invalid":
            if (e["agent"], e["ip"], e["port"]) in failed:
                continue
            e["kind"] = "fail"
        result.append(e)
    notes = []
    if levels and min(levels) >= 5:
        notes.append("匯出檔沒有等級 5 以下的告警；若匯出時過濾過，會缺少登入成功（5715），R3 可能漏報")
    return result, bad, notes


def load_approvals(path):
    if not path or not Path(path).exists():
        return []
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_gaps(path):
    if not path or not Path(path).exists():
        return []
    gaps = json.loads(Path(path).read_text(encoding="utf-8"))["gaps"]
    for g in gaps:
        g["start"], g["end"] = parse_time(g["start"]), parse_time(g["end"])
        if not g["start"] or not g["end"]:
            raise ValueError("coverage.json 的 start/end 必須含時區")
    return gaps


def approval_for(event, approvals):
    """回傳 ('valid'|'incomplete'|None, 核准單號)。過期或不符視為沒有核准。"""
    incomplete = None
    for a in approvals:
        if (a["agent"].lower(), a["srcip"]) != (event["agent"].lower(), event["ip"]):
            continue
        start, end = parse_time(a["valid_from"]), parse_time(a["valid_until"])
        if not start or not end or not a["approver"].strip():
            incomplete = a["approval_id"]
        elif start <= event["time"] <= end:
            return "valid", a["approval_id"]
    return ("incomplete", incomplete) if incomplete else (None, None)


def windows(events, seconds):
    """每個事件為終點，往前取 seconds 秒內的事件（含邊界）。"""
    left = 0
    for right, e in enumerate(events):
        while (e["time"] - events[left]["time"]).total_seconds() > seconds:
            left += 1
        yield events[left:right + 1]


def match_rules(events, cfg):
    """回傳 [(規則, 說明, 證據事件 ID)]，每條規則只留第一次命中。"""
    fails = [e for e in events if e["kind"] == "fail"]
    out = []
    for name, label, need, secs in (
            ("R1", "密集失敗", cfg["dense_failures"], cfg["dense_window_seconds"]),
            ("R2", "慢速失敗", cfg["slow_failures"], cfg["slow_window_seconds"])):
        for w in windows(fails, secs):
            if len(w) >= need:
                out.append((name, f"{label}：{secs} 秒內 {len(w)} 次", [e["id"] for e in w]))
                break
    for w in windows(fails, cfg["spray_window_seconds"]):
        users = {e["user"] for e in w}
        if len(users) >= cfg["spray_users"]:
            out.append(("R4", f"嘗試多個帳號：{cfg['spray_window_seconds']} 秒內 {len(users)} 個",
                        [e["id"] for e in w]))
            break
    for s in (e for e in events if e["kind"] == "success"):
        prior = [f for f in fails
                 if 0 <= (s["time"] - f["time"]).total_seconds() <= cfg["success_window_seconds"]]
        if len(prior) >= cfg["success_after_failures"]:
            out.append(("R3", f"{len(prior)} 次失敗後以 {s['user']} 登入成功",
                        [e["id"] for e in prior] + [s["id"]]))
            break
    return out


def near_gap(events, gaps, seconds):
    for g in gaps:
        for e in events:
            if g["agent"].lower() == e["agent"].lower() and \
               (g["start"] - e["time"]).total_seconds() <= seconds and \
               (e["time"] - g["end"]).total_seconds() <= seconds:
                return g
    return None


def triage(events, bad_lines, approvals, gaps, cfg):
    groups, findings = defaultdict(list), []

    def add(verdict, agent, ip, reasons, ids):
        findings.append({"verdict": verdict, "agent": agent, "srcip": ip,
                         "reasons": reasons, "event_ids": ids})

    if bad_lines:
        add("REVIEW", None, None, [f"JSON 無法解析，行號 {bad_lines}"], [])
    broken = defaultdict(list)
    for e in events:
        missing = [name for name, ok in (("來源 IP", e["ip"]), ("含時區的時間", e["time"])) if not ok]
        if missing:
            broken[(e["agent"], e["ip"], "、".join(missing))].append(e["id"])
        else:
            groups[(e["agent"], e["ip"])].append(e)
    for (agent, ip, missing), ids in broken.items():
        add("REVIEW", agent, ip, [f"缺少{missing}，無法歸戶或排序"], ids)

    for (agent, ip), evs in groups.items():
        evs.sort(key=lambda e: e["time"])
        ids = list(dict.fromkeys(e["id"] for e in evs))
        states = {e["id"]: approval_for(e, approvals) for e in evs if e["kind"] == "fail"}
        covered = {i for i, (state, _) in states.items() if state == "valid"}
        # 核准只涵蓋失敗的測試登入；若後面登入成功，仍用全部失敗判斷 R3。
        rest = [e for e in evs if e["id"] not in covered]
        hits = [h for h in match_rules(rest, cfg) if h[0] != "R3"]
        hits += [h for h in match_rules(evs, cfg) if h[0] == "R3"]
        if hits:
            reasons = [f"{r} {text}" for r, text, _ in hits]
            evidence = sorted({i for *_, x in hits for i in x}, key=ids.index)
            pending = {a for s, a in states.values() if s == "incomplete"}
            if pending and not any(h[0] == "R3" for h in hits):
                add("REVIEW", agent, ip, reasons + [f"核准單 {', '.join(sorted(pending))} 欄位不完整"], evidence)
            else:
                add("HIT", agent, ip, reasons, evidence)
            continue
        gap = near_gap([e for e in rest if e["kind"] == "fail"], gaps, cfg["slow_window_seconds"])
        if gap:
            add("REVIEW", agent, ip, [f"未達門檻，但鄰近收集缺口：{gap['reason']}"], ids)
        elif covered:
            used = sorted({states[i][1] for i in covered})
            add("EXCLUDE", agent, ip, [f"失敗登入在核准範圍：{', '.join(used)}"], ids)
        else:
            n = sum(e["kind"] == "fail" for e in evs)
            add("EXCLUDE", agent, ip, [f"失敗 {n} 次，未達任何門檻"], ids)

    if not findings:
        add("REVIEW", None, None, ["沒有可用的 SSH 登入紀錄"], [])
    findings.sort(key=lambda f: -PRIORITY[f["verdict"]])
    return {"verdict": findings[0]["verdict"], "findings": findings}


def run(alerts, approvals=None, coverage=None, cfg=None):
    cfg = cfg or json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    events, bad, notes = load_alerts(alerts)
    return {**triage(events, bad, load_approvals(approvals), load_gaps(coverage), cfg), "notes": notes}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("alerts", help="Wazuh alerts.json（每行一筆）")
    p.add_argument("--approvals", help="核准單 CSV")
    p.add_argument("--coverage", help="日誌收集缺口 JSON")
    a = p.parse_args()
    print(json.dumps(run(a.alerts, a.approvals, a.coverage), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
