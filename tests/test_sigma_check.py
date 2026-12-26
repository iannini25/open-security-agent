import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from open_security_agent import sigma_check


def _base_rule(**overrides):
    rule = {
        "title": "Synthetic Encoded Command",
        "id": "11111111-2222-3333-4444-555555555555",
        "status": "experimental",
        "level": "high",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {"CommandLine|contains": "-encodedcommand"},
            "condition": "selection",
        },
        "falsepositives": ["Approved automation scripts"],
        "tags": ["attack.stealth", "attack.defense_impairment", "attack.t1059.001"],
    }
    rule.update(overrides)
    return rule


def _failed_rules(report):
    return {c["rule"] for c in report["checks"] if c["state"] == "review"}


class SigmaCheckTest(unittest.TestCase):
    def test_valid_yaml_and_report_shape(self):
        raw = (
            b"title: Synthetic Secret Prose Title\n"
            b"id: 11111111-2222-3333-4444-555555555555\n"
            b"status: test\n"
            b"level: medium\n"
            b"logsource:\n"
            b"  product: linux\n"
            b"  category: process_creation\n"
            b"detection:\n"
            b"  selection:\n"
            b"    Image|endswith: '/curl'\n"
            b"  condition: selection\n"
            b"falsepositives:\n"
            b"  - Synthetic benign updater\n"
            b"tags:\n"
            b"  - attack.defense_evasion\n"
            b"  - attack.t1105\n"
        )
        rep = sigma_check.validate_sigma(raw, "rules/curl.yml")
        self.assertEqual(rep["schema"], sigma_check.SCHEMA)
        self.assertEqual(rep["path"], "rules/curl.yml")
        self.assertEqual(rep["source_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(rep["state"], "pass")
        self.assertEqual(rep["file_state"], "pass")
        self.assertEqual(rep["document_count"], 1)
        self.assertEqual(rep["counts"], {"pass": 6, "review": 0})
        self.assertIn(rep["parser"], ("pyyaml", "stdlib-subset"))
        self.assertNotIn("Synthetic Secret Prose Title", json.dumps(rep))
        self.assertNotIn("Synthetic benign updater", json.dumps(rep))

    def test_multidoc_global_reset_and_other_documents_summary(self):
        raw = (
            b"action: global\n"
            b"status: test\n"
            b"level: low\n"
            b"logsource:\n"
            b"  product: linux\n"
            b"  category: process_creation\n"
            b"falsepositives:\n"
            b"  - Admin maintenance\n"
            b"---\n"
            b"title: First Passing Rule\n"
            b"id: 11111111-2222-3333-4444-555555555551\n"
            b"detection:\n"
            b"  selection:\n"
            b"    Image|endswith: '/whoami'\n"
            b"  condition: selection\n"
            b"---\n"
            b"action: reset\n"
            b"---\n"
            b"title: Second Rule After Reset\n"
            b"id: 11111111-2222-3333-4444-555555555552\n"
            b"detection:\n"
            b"  selection:\n"
            b"    Image|endswith: '/id'\n"
            b"  condition: selection\n"
        )
        rep = sigma_check.validate_sigma(raw, "rules/multi.yml")
        self.assertEqual(rep["document_count"], 2)
        self.assertEqual(rep["state"], "pass")
        self.assertEqual(rep["file_state"], "review")
        self.assertEqual(len(rep["other_documents"]), 1)
        second = rep["other_documents"][0]
        self.assertEqual(second["state"], "review")
        self.assertEqual(set(second["review"]), {"S01", "S02", "S04"})

    def test_correlation_rule_valid_and_invalid(self):
        good = _base_rule(
            logsource=None,
            detection=None,
            correlation={"type": "event_count", "rules": ["rule-a"]},
        )
        rep = sigma_check.validate_sigma(json.dumps(good).encode("utf-8"))
        self.assertEqual(rep["state"], "pass")

        bad = _base_rule(
            logsource=None,
            detection=None,
            correlation={"type": "unknown_type", "rules": ["rule-a"]},
        )
        bad_rep = sigma_check.validate_sigma(json.dumps(bad).encode("utf-8"))
        self.assertEqual(_failed_rules(bad_rep), {"S03"})

    def test_individual_gate_failures_and_v19_tags(self):
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(status="invalid", level="urgent")).encode())), {"S01"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(logsource={"category": "  "})).encode())), {"S02"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(detection={
                "sel_a": {"Image": "cmd.exe"},
                "condition": "sel_* and missing_sel",
            })).encode())), {"S03"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(falsepositives=["  "])).encode())), {"S04"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(tags="attack.execution")).encode())), {"S05"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(tags=["attack.t99999"])).encode())), {"S05"})
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(_base_rule(tags=["custom.internal"])).encode())), set())

    def test_wildcard_hazard_and_negated_filter_exclusions(self):
        bare = _base_rule(detection={
            "selection": {"CommandLine|contains": "*"},
            "condition": "selection",
        })
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(bare).encode())), {"S06"})

        short_contains = _base_rule(detection={
            "selection": {"CommandLine|contains": "ab"},
            "filter_main": {"Image|contains": "x"},
            "condition": "selection and not filter_main",
        })
        self.assertEqual(_failed_rules(sigma_check.validate_sigma(
            json.dumps(short_contains).encode())), {"S06"})

        ok_negated_and_anchored = _base_rule(detection={
            "selection": {"CommandLine|startswith": "pw"},
            "filter_noise": {"CommandLine|contains": "*"},
            "sel_excluded": {"CommandLine|contains": "z"},
            "condition": "selection and not filter_noise and not sel_excluded",
        })
        self.assertEqual(sigma_check.validate_sigma(
            json.dumps(ok_negated_and_anchored).encode())["state"], "pass")

    def test_rejects_invalid_inputs_and_unsafe_paths(self):
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(b"a" * (sigma_check.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(b"title: x\x00y\n")
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(b"\xff\xfe")
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(b"base: &a\n  k: v\nother: *a\n")
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(b"[]")
        with self.assertRaises(ValueError):
            sigma_check.validate_sigma(json.dumps(_base_rule()).encode(), name="../outside.yml")

    def test_validate_sigma_directory_counts_limits_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a_good.json").write_text(json.dumps(_base_rule()), encoding="utf-8")
            bad = _base_rule(id="22222222-3333-4444-5555-666666666666", falsepositives=[])
            (root / "b_review.json").write_text(json.dumps(bad), encoding="utf-8")
            (root / "c_other.yml").write_text("name: not-a-sigma-rule\n", encoding="utf-8")

            rep1 = sigma_check.validate_sigma_directory(root)
            rep2 = sigma_check.validate_sigma_directory(root)
            self.assertEqual(rep1["schema"], sigma_check.DIR_SCHEMA)
            self.assertTrue(rep1["complete"])
            self.assertEqual((rep1["rules_checked"], rep1["passing_rules"], rep1["review_rules"]), (2, 1, 1))
            self.assertEqual(rep1["files_skipped"], {"non-sigma": 1})
            self.assertEqual(rep1["manifest_sha256"], rep2["manifest_sha256"])
            limited = sigma_check.validate_sigma_directory(root, max_files=1)
            self.assertFalse(limited["complete"])
            self.assertEqual(limited["rules_checked"], 1)
            # Stops before parsing remaining files, so both count as limit-reached.
            self.assertEqual(limited["files_skipped"].get("limit-reached"), 2)

            with self.assertRaises(ValueError):
                sigma_check.validate_sigma_directory(root, max_files=0)
            with self.assertRaises(ValueError):
                sigma_check.validate_sigma_directory(root / "missing")
