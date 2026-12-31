import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools")]
from make_cases import fail, ok, write_case  # noqa: E402
from ssh_triage import load_alerts, run  # noqa: E402

IP = "203.0.113.50"


class TriageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def alerts(self, events, **extra):
        write_case("T", {"events": events, **extra}, self.root)
        return self.root / "T" / "alerts.json"

    def verdict(self, events, **extra):
        path = self.alerts(events, **extra)
        return run(path, path.with_name("approvals.csv"), path.with_name("coverage.json"))["verdict"]

    def test_dense_count_boundary(self):
        self.assertEqual(self.verdict([fail(i, "root", IP) for i in range(7)]), "EXCLUDE")
        self.assertEqual(self.verdict([fail(i, "root", IP) for i in range(8)]), "HIT")

    def test_dense_window_boundary(self):
        base = [fail(i, "root", IP) for i in range(7)]
        self.assertEqual(self.verdict(base + [fail(120, "root", IP)]), "HIT")
        self.assertEqual(self.verdict(base + [fail(121, "root", IP)]), "EXCLUDE")

    def test_invalid_user_pair_counts_once(self):
        path = self.alerts([fail(i, "ghost", IP, True) for i in range(4)])
        self.assertEqual(len(path.read_text().splitlines()), 8)
        self.assertEqual(len(load_alerts(path)[0]), 4)

    def test_duplicate_export_counts_once(self):
        path = self.alerts([fail(i, "root", IP) for i in range(5)])
        path.write_text(path.read_text() * 2)
        self.assertEqual(run(path)["verdict"], "EXCLUDE")

    def test_success_before_failures_is_not_r3(self):
        self.assertEqual(self.verdict([ok(0, "a", IP)] + [fail(i, "a", IP) for i in range(1, 6)]), "EXCLUDE")

    def test_bad_json_needs_review(self):
        path = self.alerts([fail(0, "root", IP)])
        path.write_text(path.read_text() + "{broken\n")
        self.assertEqual(run(path)["verdict"], "REVIEW")

    def test_repeated_message_is_expanded(self):
        path = self.alerts([fail(0, "root", IP)])
        a = json.loads(path.read_text())
        head, msg = a["full_log"].split("]: ", 1)
        a["full_log"] = f"{head}]: message repeated 8 times: [ {msg}]"
        path.write_text(json.dumps(a))
        self.assertEqual(run(path)["verdict"], "HIT")

    def test_host_name_ignores_case(self):
        row = {"approval_id": "C1", "agent": "srv01", "srcip": IP, "approver": "lead",
               "valid_from": "2026-12-21T00:00:00+00:00", "valid_until": "2026-12-21T02:00:00+00:00"}
        self.assertEqual(self.verdict([fail(i, "root", IP) for i in range(8)], approvals=[row]), "EXCLUDE")

    def test_filtered_export_gives_note(self):
        path = self.alerts([fail(i * 100, "bob", IP) for i in range(6)] + [ok(660, "bob", IP)])
        self.assertEqual((run(path)["verdict"], run(path)["notes"]), ("HIT", []))
        kept = [x for x in path.read_text().splitlines() if json.loads(x)["rule"]["level"] >= 5]
        path.write_text("\n".join(kept))
        self.assertEqual(run(path)["verdict"], "EXCLUDE")
        self.assertTrue(run(path)["notes"])

    def test_composite_alert_is_counted(self):
        path = self.alerts([fail(i, "root", IP) for i in range(8)])
        rules = [json.loads(x)["rule"]["id"] for x in path.read_text().splitlines()]
        self.assertEqual(rules, ["5760"] * 7 + ["5763"])
        self.assertEqual(run(path)["verdict"], "HIT")


if __name__ == "__main__":
    unittest.main()
