import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

import quality_gate as qg

TODAY = dt.date(2026, 12, 23)


def sarif(*results, rules=()):
    return {"runs": [{"tool": {"driver": {"rules": list(rules)}}, "results": list(results)}]}


def rule(rule_id, severity=None, **props):
    if severity is not None:
        props["security-severity"] = severity
    return {"id": rule_id, "properties": props}


def result(rule_id, **extra):
    place = {"artifactLocation": {"uri": "main.go"}, "region": {"startLine": 7}}
    return {"ruleId": rule_id, "locations": [{"physicalLocation": place}], **extra}


class GateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.gate = {"format": "sarif", "reports": ["*.sarif"], "min_reports": 1, "min_score": 7.0, "max_blocking": 0}

    def check(self, report, exceptions=frozenset(), name="r.sarif", **overrides):
        text = report if isinstance(report, str) else json.dumps(report)
        (self.dir / name).write_text(text, encoding="utf-8")
        return qg.check_gate("g", {**self.gate, **overrides}, self.dir, exceptions)

    def test_missing_report_fails(self):
        reason, _, _ = qg.check_gate("g", self.gate, self.dir, set())
        self.assertIn("0 из 1", reason)

    def test_broken_report_fails(self):
        self.assertIn("не разобран", self.check("{")[0])
        self.assertIn("не разобран", self.check("{}")[0])

    def test_threshold_is_inclusive(self):
        rules = [rule("high", "7.0"), rule("medium", "6.9")]
        reason, found, blocking = self.check(sarif(result("high"), result("medium"), rules=rules))
        self.assertEqual(reason, "порог превышен")
        self.assertEqual(len(found), 2)
        self.assertEqual([f.id for f in blocking], ["high"])
        self.assertEqual(blocking[0].where, "main.go:7")

    def test_rules_from_extensions(self):
        report = sarif(result("go/x"))
        report["runs"][0]["tool"]["extensions"] = [{"rules": [rule("go/x", "9.8")]}]
        self.assertEqual(len(self.check(report)[2]), 1)

    def test_unscored(self):
        report = sarif(result("x"), rules=[rule("x")])
        self.assertIsNone(self.check(report)[0])
        self.assertIsNotNone(self.check(report, block_unscored=True)[0])

    def test_only_fixed(self):
        report = sarif(result("x"), rules=[rule("x", "9.0", fixed_version="not fixed")])
        self.assertIsNotNone(self.check(report)[0])
        self.assertIsNone(self.check(report, only_fixed=True)[0])

    def test_exception_removes_blocking(self):
        report = sarif(result("x"), rules=[rule("x", "9.0")])
        reason, found, blocking = self.check(report, exceptions={("g", "x")})
        self.assertIsNone(reason)
        self.assertEqual((len(found), len(blocking)), (1, 0))

    def test_tfsec_skips_ignored(self):
        def item(status):
            return {"long_id": "id", "severity": "HIGH", "status": status,
                    "location": {"filename": "/a/main.tf", "start_line": status + 1}}
        _, found, _ = self.check({"results": [item(0), item(2)]}, format="tfsec")
        self.assertEqual([f.where for f in found], ["main.tf:1"])
        self.assertIsNone(self.check({"results": None}, format="tfsec")[0])

    def test_dependency_check_scores(self):
        vulns = [{"name": "CVE-1", "cvssv3": {"baseScore": 7.5}}, {"name": "GO-1"}]
        report = {"dependencies": [{"fileName": "a"}, {"fileName": "b", "vulnerabilities": vulns}]}
        _, found, blocking = self.check(report, format="dependency-check")
        self.assertEqual((len(found), [f.id for f in blocking]), (2, ["CVE-1"]))


class ExceptionTest(unittest.TestCase):
    def config(self, **exc):
        return {"gates": {"g": {}}, "exceptions": [exc]}

    def test_expired_is_ignored(self):
        exc = {"gate": "g", "id": "x", "reason": "ложная"}
        self.assertEqual(qg.active_exceptions(self.config(**exc, expires=TODAY), TODAY), {("g", "x")})
        self.assertEqual(qg.active_exceptions(self.config(**exc, expires=dt.date(2026, 12, 22)), TODAY), set())

    def test_reason_is_required(self):
        with self.assertRaises(qg.ConfigError):
            qg.active_exceptions(self.config(gate="g", id="x", expires=TODAY), TODAY)

    def test_unknown_gate(self):
        with self.assertRaises(qg.ConfigError):
            qg.active_exceptions(self.config(gate="z", id="x", reason="r", expires=TODAY), TODAY)


if __name__ == "__main__":
    unittest.main()
