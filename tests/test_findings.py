import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from open_security_agent import assess, finding
from open_security_agent.inputs import read_scoped
from open_security_agent.replay import demo

EXPORTS = Path(__file__).resolve().parents[1] / "examples/scanner-exports"


class FindingTest(unittest.TestCase):
    def test_supported_exports_and_sarif(self):
        expected = {"cargo-audit": 2, "checkov": 2, "gitleaks": 1, "osv": 1, "pip-audit": 2}
        for tool, count in expected.items():
            with self.subTest(tool=tool):
                raw = (EXPORTS / f"{tool}.json").read_bytes()
                report = finding.scan(tool, raw)
                self.assertEqual(len(report["findings"]), count)
                self.assertTrue(finding.verify(report, raw)["input_verified"])
                self.assertFalse(finding.verify(report, raw + b" ")["input_verified"])
                self.assertEqual(len(finding.sarif(report)["runs"][0]["results"]), count)
                self.assertNotIn("fixture-value-never-export", json.dumps(report))
        checkov = finding.scan("checkov", (EXPORTS / "checkov.json").read_bytes())
        self.assertEqual(len(checkov["findings"][0]["evidence"]), 2)

    def test_missing_candidate_alone_does_not_close_retest(self):
        old = finding.scan("gitleaks", (EXPORTS / "gitleaks.json").read_bytes())
        new = finding.scan("gitleaks", b"[]")
        key = old["findings"][0]["id"]
        self.assertEqual(finding.compare_reports(old, new)["not_reported_after"], [key])
        self.assertEqual(finding.retest(old,new,key,"skipped","pass")["state"], "unresolved")
        self.assertEqual(finding.retest(old,new,key,"fail","pass")["state"], "review-ready")

    def test_incident_replay_distinguishes_alert_and_telemetry_gap(self):
        report = demo()
        self.assertEqual(report["alerts"], [
            {"rule": "repeat-denial", "pointer": "/events/3"},
            {"rule": "grant-after-revocation", "pointer": "/events/7"},
        ])
        self.assertEqual(report["telemetry_gaps"], 1)

    def test_untrusted_fields(self):
        raw = b'[{"RuleID":"dummy","File":"../../private","StartLine":true,"Description":"untrusted prose"}]'
        result = finding.scan("gitleaks", raw)
        row = result["findings"][0]
        self.assertIsNone(row["path"])
        self.assertIsNone(row["line"])
        self.assertNotIn("untrusted prose", json.dumps(result))
        row["evidence"][0]["pointer"] = "https://invalid.example"
        with self.assertRaises(ValueError):
            finding.sarif(result)

    @unittest.skipUnless(os.name == "posix", "POSIX scoped reader")
    def test_reader_blocks_link_and_special_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "normal.json").write_text("[]")
            (root / "linked.json").symlink_to(root / "normal.json")
            (root / "linked-dir").symlink_to(root, target_is_directory=True)
            os.mkfifo(root / "pipe")
            self.assertEqual(read_scoped(root, "normal.json"), b"[]")
            for name in ("../private", "/etc/passwd", "linked.json", "linked-dir/normal.json", "pipe"):
                with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                    read_scoped(root, name)


class PipAuditTest(unittest.TestCase):
    """pip-audit JSON exports: package advisories with no source location."""

    def scan(self, doc):
        return finding.scan("pip-audit", json.dumps(doc).encode())

    def test_fixture_normalization_verify_and_sarif(self):
        raw = (EXPORTS / "pip-audit.json").read_bytes()
        report = finding.scan("pip-audit", raw)
        self.assertEqual(report["schema"], "open-security-agent/findings@1")
        self.assertEqual(report["tool"], "pip-audit")
        self.assertEqual(len(report["findings"]), 2)
        rows = {f["rule"]: f for f in report["findings"]}
        self.assertEqual(set(rows), {"PYSEC-EXAMPLE-001", "PYSEC-EXAMPLE-002"})
        first = rows["PYSEC-EXAMPLE-001"]
        self.assertEqual(first["component"], "PyPI:demo-package")
        self.assertIsNone(first["path"])
        self.assertIsNone(first["line"])
        self.assertEqual(first["state"], "unresolved")
        self.assertEqual([e["pointer"] for e in first["evidence"]], ["/dependencies/0/vulns/0"])
        self.assertEqual(first["evidence"][0]["sha256"], report["input_sha256"])
        self.assertEqual([e["pointer"] for e in rows["PYSEC-EXAMPLE-002"]["evidence"]],
                         ["/dependencies/0/vulns/1"])
        self.assertTrue(finding.verify(report, raw)["input_verified"])
        self.assertFalse(finding.verify(report, raw + b" ")["input_verified"])
        results = finding.sarif(report)["runs"][0]["results"]
        self.assertEqual({r["ruleId"] for r in results}, {"PYSEC-EXAMPLE-001", "PYSEC-EXAMPLE-002"})
        self.assertTrue(all("locations" not in r for r in results))
        exported = json.dumps(report)
        for marker in ("fixture-value-never-export", "CVE-EXAMPLE-0001", "1.0.0", "1.0.1", "2.3.4",
                       "clean-package", "skipped-package"):
            self.assertNotIn(marker, exported)

    def test_identity_survives_reordering_and_groups_per_package(self):
        doc = {"dependencies": [
            {"name": "alpha", "version": "1.0", "vulns": [{"id": "VULN-A"}, {"id": "VULN-B"}]},
            {"name": "beta", "version": "2.0", "vulns": [{"id": "VULN-A"}]},
        ]}
        first = self.scan(doc)
        self.assertEqual(len(first["findings"]), 3)
        ids = {(f["rule"], f["component"]): f["id"] for f in first["findings"]}
        self.assertNotEqual(ids[("VULN-A", "PyPI:alpha")], ids[("VULN-A", "PyPI:beta")])
        reordered = {"dependencies": [
            {"name": "beta", "version": "2.0", "vulns": [{"id": "VULN-A"}]},
            {"name": "alpha", "version": "1.0", "vulns": [{"id": "VULN-B"}, {"id": "VULN-A"}]},
        ]}
        self.assertEqual({f["id"] for f in self.scan(reordered)["findings"]},
                         {f["id"] for f in first["findings"]})
        # the version is not part of the identity: same advisory on the same package
        reversioned = {"dependencies": [
            {"name": "alpha", "version": "9.9.9", "vulns": [{"id": "VULN-A"}, {"id": "VULN-B"}]},
            {"name": "beta", "version": "0.1", "vulns": [{"id": "VULN-A"}]},
        ]}
        self.assertEqual({f["id"] for f in self.scan(reversioned)["findings"]},
                         {f["id"] for f in first["findings"]})
        # repeated observations of one advisory on one package merge, keeping every pointer
        duplicated = {"dependencies": [
            {"name": "alpha", "version": "1.0", "vulns": [{"id": "VULN-A"}, {"id": "VULN-A"}]},
            {"name": "alpha", "version": "1.0", "vulns": [{"id": "VULN-A"}]},
        ]}
        merged = self.scan(duplicated)
        self.assertEqual(len(merged["findings"]), 1)
        self.assertEqual(sorted(e["pointer"] for e in merged["findings"][0]["evidence"]),
                         ["/dependencies/0/vulns/0", "/dependencies/0/vulns/1", "/dependencies/1/vulns/0"])

    def test_empty_clean_and_skipped_dependencies(self):
        self.assertEqual(self.scan({"dependencies": []})["findings"], [])
        quiet = self.scan({"dependencies": [
            {"name": "alpha", "version": "1.0", "vulns": []},
            {"name": "beta", "skip_reason": "fixture-skip-reason-never-export"},
        ]})
        self.assertEqual(quiet["findings"], [])
        self.assertNotIn("fixture-skip-reason-never-export", json.dumps(quiet))
        # a PEP 440 version outside the scanner-identifier charset is accepted and never echoed
        epoch = self.scan({"dependencies": [
            {"name": "alpha", "version": "1!2.0a1+local.7", "vulns": [{"id": "VULN-A"}]},
        ]})
        self.assertEqual(len(epoch["findings"]), 1)
        self.assertNotIn("1!2.0a1+local.7", json.dumps(epoch))

    def test_malformed_input_is_rejected(self):
        bad = [
            b"[]",            # the report must be an object
            b"{}",            # the dependencies list is required
            b'{"dependencies": {}}',
            b'{"dependencies": ["alpha"]}',
            b'{"dependencies": [{"vulns": []}]}',
            b'{"dependencies": [{"name": 7, "vulns": []}]}',
            b'{"dependencies": [{"name": "bad name", "vulns": []}]}',
            b'{"dependencies": [{"name": "' + b"a" * 201 + b'", "vulns": []}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0"}]}',   # missing vulns is not clean
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": null}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": {}}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": ["VULN-A"]}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": [{}]}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": [{"id": 7}]}]}',
            b'{"dependencies": [{"name": "alpha", "version": "1.0", "vulns": [{"id": "bad id"}]}]}',
            b'{"dependencies": [{"name": "alpha", "vulns": []}]}',   # missing version is not clean
            b'{"dependencies": [{"name": "alpha", "version": "", "vulns": []}]}',  # empty version is not clean
            b'{"dependencies": [{"name": "alpha", "version": 1.0, "vulns": []}]}',
            b'{"dependencies": [{"name": "alpha", "version": null, "vulns": []}]}',
            b'{"dependencies": [{"name": "alpha", "skip_reason": 7}]}',
            b'{"dependencies": [{"name": "alpha", "skip_reason": "x", "vulns": []}]}',
            b'{"dependencies": [{"name": "alpha", "skip_reason": "x", "version": "1.0"}]}',
        ]
        for raw in bad:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                finding.scan("pip-audit", raw)

    def test_assess_registers_pip_audit_as_unrated(self):
        self.assertIn("pip-audit", assess.SCANNERS)
        raw = (EXPORTS / "pip-audit.json").read_bytes()
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "ok.py").write_text("x = 1\n", encoding="utf-8")
            report = assess.assess(temp, name="demo", scanner_exports=[("pip-audit", raw)])
            with self.assertRaises(ValueError):
                assess.assess(temp, scanner_exports=[("unknown-scanner", raw)])
        rows = [f for f in report["findings"] if f["analyzer"] == "scan:pip-audit"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["severity"], "unrated")
            self.assertEqual(row["category"], "scanner-pip-audit")
            self.assertEqual(row["detail"]["component"], "PyPI:demo-package")
            self.assertIsNone(row["path"])
        runs = [a for a in report["analyzers"] if a["analyzer"] == "scan:pip-audit"]
        self.assertEqual(len(runs), 1)
        self.assertTrue(runs[0]["complete"])
        self.assertEqual(runs[0]["input_sha256"], hashlib.sha256(raw).hexdigest())


class CargoAuditTest(unittest.TestCase):
    """cargo-audit JSON exports: crate advisories with no source location."""

    @staticmethod
    def vuln(advisory, crate, version="1.0.0"):
        return {"advisory": {"id": advisory}, "package": {"name": crate, "version": version}}

    def scan(self, *listed):
        doc = {"vulnerabilities": {"found": bool(listed), "count": len(listed), "list": list(listed)}}
        return finding.scan("cargo-audit", json.dumps(doc).encode())

    def test_fixture_keeps_only_advisory_and_crate(self):
        raw = (EXPORTS / "cargo-audit.json").read_bytes()
        report = finding.scan("cargo-audit", raw)
        rows = {f["rule"]: f for f in report["findings"]}
        self.assertEqual(set(rows), {"RUSTSEC-EXAMPLE-0001", "RUSTSEC-EXAMPLE-0002"})
        first = rows["RUSTSEC-EXAMPLE-0001"]
        self.assertEqual(first["component"], "Cargo:demo-crate")
        self.assertIsNone(first["path"])
        self.assertIsNone(first["line"])
        self.assertEqual(first["evidence"], [{"pointer": "/vulnerabilities/list/0",
                                              "sha256": hashlib.sha256(raw).hexdigest()}])
        self.assertTrue(all("locations" not in r for r in finding.sarif(report)["runs"][0]["results"]))
        exported = json.dumps(report)
        # Warnings are not vulnerabilities, so the unmaintained crate must not appear either.
        for marker in ("fixture-value-never-export", "CVE-EXAMPLE-0001", "1.0.0", "2.3.4", "warned-crate"):
            self.assertNotIn(marker, exported)

    def test_identity_survives_reordering_and_groups_per_crate(self):
        first = self.scan(self.vuln("VULN-A", "alpha"), self.vuln("VULN-A", "beta"), self.vuln("VULN-B", "alpha"))
        self.assertEqual(len(first["findings"]), 3)
        moved = self.scan(self.vuln("VULN-B", "alpha"), self.vuln("VULN-A", "beta", "9.9.9"), self.vuln("VULN-A", "alpha"))
        self.assertEqual({f["id"] for f in moved["findings"]}, {f["id"] for f in first["findings"]})
        # A lockfile can hold two versions of one crate: one finding, both pointers.
        merged = self.scan(self.vuln("VULN-A", "alpha", "0.1.0"), self.vuln("VULN-A", "alpha", "0.2.0"))
        self.assertEqual(len(merged["findings"]), 1)
        self.assertEqual([e["pointer"] for e in merged["findings"][0]["evidence"]],
                         ["/vulnerabilities/list/0", "/vulnerabilities/list/1"])

    def test_empty_list_has_no_findings(self):
        self.assertEqual(self.scan()["findings"], [])

    def test_malformed_input_is_rejected(self):
        good = self.vuln("VULN-A", "alpha")
        bad = [
            [], {}, {"vulnerabilities": []}, {"vulnerabilities": {}},
            {"vulnerabilities": {"found": False, "count": 0}},  # a missing list is not clean
            {"vulnerabilities": {"found": False, "count": 0, "list": {}}},
            {"vulnerabilities": {"count": 0, "list": []}},
            {"vulnerabilities": {"found": True, "count": 0, "list": []}},
            {"vulnerabilities": {"found": False, "count": 1, "list": [good]}},
            {"vulnerabilities": {"found": False, "list": []}},
            {"vulnerabilities": {"found": False, "count": False, "list": []}},
            {"vulnerabilities": {"found": True, "count": 2, "list": [good]}},
        ]
        entries = ["VULN-A", {}, {"advisory": {"id": "VULN-A"}}, {"package": good["package"]},
                   {**good, "advisory": "VULN-A"}, {**good, "advisory": {}}, self.vuln(7, "alpha"),
                   self.vuln("bad id", "alpha"), {**good, "package": "alpha"}, self.vuln("VULN-A", 7),
                   self.vuln("VULN-A", "bad name"), self.vuln("VULN-A", "a" * 201),
                   self.vuln("VULN-A", "alpha", ""), self.vuln("VULN-A", "alpha", None)]
        bad += [{"vulnerabilities": {"found": True, "count": 1, "list": [entry]}} for entry in entries]
        for doc in bad:
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                finding.scan("cargo-audit", json.dumps(doc).encode())

    def test_assess_registers_cargo_audit_as_unrated(self):
        raw = (EXPORTS / "cargo-audit.json").read_bytes()
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "ok.py").write_text("x = 1\n", encoding="utf-8")
            report = assess.assess(temp, name="demo", scanner_exports=[("cargo-audit", raw)])
        rows = [f for f in report["findings"] if f["analyzer"] == "scan:cargo-audit"]
        self.assertEqual({row["detail"]["component"] for row in rows}, {"Cargo:demo-crate", "Cargo:other-crate"})
        self.assertTrue(all(row["severity"] == "unrated" and row["path"] is None for row in rows))
