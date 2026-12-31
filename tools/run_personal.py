#!/usr/bin/env python3
"""跑個人對照測試，印出精簡結果並存到 docs/evidence/。用法：run_personal.py [資料夾 ...]"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from ssh_triage import run  # noqa: E402

NAMES = {"HIT": "要追查", "EXCLUDE": "排除", "REVIEW": "補查"}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    default = sorted(p for p in (ROOT / "data" / "personal").iterdir() if p.is_dir())
    lines, details = [], {}
    for folder in [Path(a) for a in sys.argv[1:]] or default:
        result = details[folder.name] = run(folder / "alerts.json", folder / "approvals.csv", folder / "coverage.json")
        first = result["findings"][0]
        ids = first["event_ids"]
        lines += [f"案例 {folder.name}", f"  結果：{result['verdict']}（{NAMES[result['verdict']]}）",
                  f"  原因：{' / '.join(first['reasons'])}",
                  f"  事件：{ids[0]} 到 {ids[-1]}" if ids else "  事件：無", ""]
    text = "\n".join(lines)
    print("\n" + text)
    if not sys.argv[1:]:
        out = ROOT / "docs" / "evidence"
        (out / "personal-results.txt").write_text(text, encoding="utf-8", newline="\n")
        (out / "personal-details.json").write_text(
            json.dumps(details, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
