
import json
import unittest

from open_security_agent.manual_findings import load, summarize


SCHEMA = "open-security-agent/manual-findings@1"


class TestManualFindings(unittest.TestCase):
    def test_load_valid_json_finding(self):
        raw = {
            "schema": SCHEMA,
            "findings": [{
                "id": "TEST-001",
                "severity": "high",
                "status": "open",
                "path": "app.py",
                "line": 10,
                "title": "Missing security header",
                "evidence": "Header is absent",
                "owner": "reviewer",
            }],
        }

        result = load(json.dumps(raw))
        finding = result["findings"][0]

        self.assertEqual(finding["id"], "TEST-001")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["status"], "open")
        self.assertEqual(finding["path"], "app.py")
        self.assertEqual(finding["line"], 10)
        self.assertEqual(finding["title"], "Missing security header")
        self.assertEqual(finding["evidence"], "Header is absent")
        self.assertEqual(finding["owner"], "reviewer")

    def test_load_accepts_json_bytes(self):
        raw = json.dumps({
            "schema": SCHEMA,
            "findings": [{"id": "TEST-002"}],
        }).encode("utf-8")

        result = load(raw)

        self.assertEqual(result["findings"][0]["id"], "TEST-002")

    def test_load_rejects_wrong_schema(self):
        raw = json.dumps({
            "schema": "wrong-schema",
            "findings": [],
        })

        with self.assertRaises(ValueError):
            load(raw)

    def test_load_rejects_missing_finding_id(self):
        raw = json.dumps({
            "schema": SCHEMA,
            "findings": [{"severity": "high"}],
        })

        with self.assertRaises(ValueError):
            load(raw)

    def test_load_rejects_malformed_json(self):
        with self.assertRaises(json.JSONDecodeError):
            load('{"schema":')

    def test_load_normalizes_markdown_checklist(self):
        raw = (
            "- [x] TEST-003 | HIGH | src/app.py:25 | "
            "Missing header | Verified by reviewer\n"
            "- [ ] TEST-004 | low | src/auth.py | "
            "Weak validation |"
        )

        result = load(raw)
        findings = result["findings"]

        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["status"], "fixed")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["path"], "src/app.py")
        self.assertEqual(findings[0]["line"], 25)
        self.assertEqual(findings[0]["evidence"], "Verified by reviewer")
        self.assertEqual(findings[1]["status"], "open")
        self.assertEqual(findings[1]["severity"], "low")
        self.assertIsNone(findings[1]["line"])

    def test_load_rejects_duplicate_markdown_ids(self):
        raw = (
            "- [ ] TEST-005 | high | app.py | First finding\n"
            "- [x] TEST-005 | low | auth.py | Duplicate finding"
        )

        with self.assertRaises(ValueError):
            load(raw)

    def test_load_rejects_markdown_without_findings(self):
        with self.assertRaises(ValueError):
            load("# No findings here")

    def test_summarize_counts_findings(self):
        raw = {
            "schema": SCHEMA,
            "findings": [
                {
                    "id": "TEST-006",
                    "severity": "high",
                    "status": "open",
                    "title": "Open finding",
                },
                {
                    "id": "TEST-007",
                    "severity": "low",
                    "status": "fixed",
                    "title": "Fixed finding",
                    "evidence": "Test passed",
                },
                {
                    "id": "TEST-008",
                    "severity": "low",
                    "status": "fixed",
                    "title": "Another fixed finding",
                },
            ],
        }

        result = summarize(load(json.dumps(raw)))

        self.assertEqual(result["total"], 3)
        self.assertEqual(result["counts"]["open"], 1)
        self.assertEqual(result["counts"]["fixed"], 2)
        self.assertEqual(result["fixed_with_evidence"], 1)
        self.assertEqual(result["fixed_without_evidence"], 1)
        self.assertEqual(result["by_severity"]["low"]["fixed"], 2)


if __name__ == "__main__":
    unittest.main()
