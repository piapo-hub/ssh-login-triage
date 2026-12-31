#!/usr/bin/env python3
"""產生合成測試資料：Wazuh 格式告警、原始 sshd 日誌、核准單、收集缺口。

rule.id 由 simulate_rules() 依 Wazuh v4.14.10 官方規則 5710/5712/5715/5760/5763/
40111/40112 的次數、時間窗與 ignore 推算。這是近似模擬，不是真實 Wazuh 輸出。
"""
import csv
import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

CASES = Path(__file__).resolve().parent.parent / "data" / "cases"
T0 = datetime(2026, 12, 21, 1, 0, 0, tzinfo=timezone.utc)
INFO = {
    "5710": (5, "sshd: Attempt to login using a non-existent user"),
    "5712": (10, "sshd: brute force trying to get access to the system. Non existent user."),
    "5715": (3, "sshd: authentication success."),
    "5760": (5, "sshd: authentication failed."),
    "5763": (10, "sshd: brute force trying to get access to the system. Authentication failed."),
    "40111": (10, "Multiple authentication failures."),
    "40112": (12, "Multiple authentication failures followed by a success."),
}
SCANNER, OFFICE = "198.51.100.20", "198.51.100.35"


def fail(t, user, ip, invalid=False):
    return {"t": t, "user": user, "ip": ip, "kind": "invalid" if invalid else "fail"}


def ok(t, user, ip, method="password"):
    return {"t": t, "user": user, "ip": ip, "kind": "ok", "method": method}


def approval(until="2026-12-21T02:00:00+00:00", approver="soc-lead"):
    return {"approval_id": "CHG-1021", "agent": "SRV01", "srcip": SCANNER,
            "valid_from": "2026-12-21T00:30:00+00:00", "valid_until": until,
            "approver": approver, "purpose": "弱密碼稽核"}


GAP = {"gaps": [{"agent": "SRV01", "start": "2026-12-21T01:03:00+00:00",
                 "end": "2026-12-21T01:12:00+00:00", "reason": "SRV01 agent 離線 9 分鐘"}]}

SPEC = {
    # 應命中
    "H1": {"events": [fail(i * 6, "root", "203.0.113.11") for i in range(10)]},
    "H2": {"events": [fail(i * 5, "deploy", "203.0.113.12") for i in range(10)]
           + [ok(70, "deploy", "203.0.113.12")]},
    "H3": {"events": [fail(i * 90, "backup", "203.0.113.13") for i in range(12)]
           + [ok(1080, "backup", "203.0.113.13")]},
    "H4": {"events": [fail(i * 12, u, "203.0.113.14", inv) for i, (u, inv) in enumerate([
        ("root", False), ("test", True), ("root", False), ("oracle", True),
        ("root", False), ("guest", True), ("root", False), ("root", False)])]},
    "H5": {"events": [fail(i * 180, u, "203.0.113.15") for i, u in enumerate(
        ["alice", "bob", "carol", "dave", "erin", "frank"])]},
    "H6": {"events": [fail(i * 6, "audit", SCANNER) for i in range(10)],
           "approvals": [approval(until="2026-12-21T00:59:00+00:00")]},
    "H7": {"events": [fail(i * 40, "deploy", f"203.0.113.{100 + i // 2}") for i in range(12)]
           + [ok(520, "deploy", "203.0.113.106")]},
    # 應排除
    "E1": {"events": [fail(0, "alice", OFFICE), fail(8, "alice", OFFICE), ok(20, "alice", OFFICE)]},
    "E2": {"events": [fail(i * 6, "audit", SCANNER) for i in range(10)], "approvals": [approval()]},
    "E3": {"events": [ok(i * 15, "ansible", "198.51.100.40", "publickey") for i in range(8)]},
    "E4": {"events": [fail(i * 100, "bob", OFFICE) for i in range(6)] + [ok(660, "bob", OFFICE)]},
    # 資料不足
    "U1": {"events": [fail(i * 10, "root", None) for i in range(6)]},
    "U2": {"events": [fail(i * 40, "deploy", "203.0.113.22") for i in range(4)]
           + [ok(780, "deploy", "203.0.113.22")], "coverage": GAP},
    "U3": {"events": [fail(i * 20, "root", "203.0.113.23") for i in range(6)], "no_tz": True},
    "U4": {"events": [fail(i * 6, "audit", SCANNER) for i in range(10)],
           "approvals": [approval(until="")]},
}


def log_lines(e, port):
    """一次嘗試對應的 sshd 訊息；不存在的帳號會有兩行。"""
    src = f"from {e['ip']} port {port}" if e["ip"] else "from"
    if e["kind"] == "ok":
        return [("ok", f"Accepted {e['method']} for {e['user']} {src} ssh2")]
    if e["kind"] == "invalid":
        return [("invalid", f"Invalid user {e['user']} {src}"),
                ("invalid", f"Failed password for invalid user {e['user']} {src} ssh2")]
    return [("fail", f"Failed password for {e['user']} {src}" + (" ssh2" if e["ip"] else ""))]


def simulate_rules(rows):
    """依序決定每行的 rule.id。第 N 次（含本次）達標才觸發，觸發後重新計數。"""
    hist, last_fired = {}, {}

    def reach(key, t, need, span):
        q = [x for x in hist.get(key, []) if t - x <= span] + [t]
        hist[key] = q
        return len(q) >= need

    for r in rows:
        t, ip = r["t"], r["ip"]
        if r["kind"] == "ok":
            r["rule"] = "40112" if ip and any(t - x <= 240 for x in hist.get(("multi", ip), [])) else "5715"
            continue
        base, multi = ("5710", "5712") if r["kind"] == "invalid" else ("5760", "5763")
        r["rule"] = base
        if not ip:  # same_source_ip 需要來源 IP
            continue
        many, mixed = reach((base, ip), t, 8, 120), reach(("mixed", ip), t, 12, 160)
        if many and t - last_fired.get(multi, -10**9) >= 60:
            r["rule"], last_fired[multi], hist[(base, ip)] = multi, t, []
        elif mixed:
            r["rule"], hist[("mixed", ip)] = "40111", []
        if r["rule"] != base:
            hist.setdefault(("multi", ip), []).append(t)


def write_case(cid, spec, root=CASES):
    rows = []
    for i, e in enumerate(sorted(spec["events"], key=lambda e: e["t"])):
        for kind, msg in log_lines(e, 40000 + i):
            rows.append({"t": e["t"], "ip": e["ip"], "user": e["user"], "kind": kind,
                         "msg": msg, "pid": 2000 + i})
    simulate_rules(rows)
    folder = root / cid
    folder.mkdir(parents=True, exist_ok=True)
    alerts, raw = [], []
    for n, r in enumerate(rows, 1):
        t = T0 + timedelta(seconds=r["t"])
        line = f"{t:%b %d %H:%M:%S} SRV01 sshd[{r['pid']}]: {r['msg']}"
        data = {"srcuser" if r["kind"] == "invalid" else "dstuser": r["user"]}
        if r["ip"]:
            data["srcip"] = r["ip"]
        level, desc = INFO[r["rule"]]
        stamp = t.strftime("%Y-%m-%dT%H:%M:%S.000") + ("" if spec.get("no_tz") else "+0000")
        alerts.append({"timestamp": stamp, "id": f"{cid}-{n:03d}",
                       "rule": {"id": r["rule"], "level": level, "description": desc},
                       "agent": {"id": "002", "name": "SRV01"}, "manager": {"name": "wazuh-synthetic"},
                       "decoder": {"name": "sshd"}, "data": data,
                       "location": "/var/log/auth.log", "full_log": line})
        raw.append(line)
    write = lambda name, text: (folder / name).write_text(text, encoding="utf-8", newline="\n")
    write("alerts.json", "".join(json.dumps(a, ensure_ascii=False) + "\n" for a in alerts))
    write("raw.log", "\n".join(raw) + "\n")
    if "approvals" in spec:
        with open(folder / "approvals.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, list(spec["approvals"][0]), lineterminator="\n")
            w.writeheader()
            w.writerows(spec["approvals"])
    if "coverage" in spec:
        write("coverage.json", json.dumps(spec["coverage"], ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    if CASES.exists():
        shutil.rmtree(CASES)
    for cid, spec in SPEC.items():
        write_case(cid, spec)
    print(f"generated {len(SPEC)} cases")
