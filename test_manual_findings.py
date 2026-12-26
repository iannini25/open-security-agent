
import unittest

from open_security_agent.manual_findings import load, summarize


class TestManualFindings(unittest.TestCase):
    def test_load_valid_json_finding(self):
        raw = """
        {
            "schema": "open-security-agent/manual-findings@1",
            "findings": [
                {
                    "id": "TEST-001",
                    "severity": "high",
                    "status": "open",
                    "location": "app.py:10",
                    "title": "Missing security header",
                    "evidence": "Header is absent"
                }
            ]
        }
        """

        result = load(raw)

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["id"], "TEST-001")

    def test_load_rejects_wrong_schema(self):
        raw = """
        {
            "schema": "wrong-schema",
            "findings": []
        }
        """

        with self.assertRaises(ValueError):
            load(raw)

    def test_summarize_counts_findings(self):
        raw = """
        {
            "schema": "open-security-agent/manual-findings@1",
            "findings": [
                {
                    "id": "TEST-001",
                    "severity": "high",
                    "status": "open",
                    "location": "app.py:10",
                    "title": "Missing security header"
                }
            ]
        }
        """

        result = summarize(load(raw))

        self.assertEqual(result["total"], 1)
        self.assertEqual(result["counts"]["open"], 1)


if __name__ == "__main__":
    unittest.main()
