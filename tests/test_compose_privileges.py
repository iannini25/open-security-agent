"""Regression tests for the host-pid-ipc and dangerous-cap-add Compose rules."""

import os
import tempfile
import textwrap
import unittest

from open_security_agent import compose

NEW_RULES = ("host-pid-ipc", "dangerous-cap-add")
FINDING_KEYS = ("rule", "severity", "cwe", "path", "line", "service", "observed", "guidance")


def _findings(report):
    """Extract findings from an audit_directory result dict or an analyze_document result list."""
    if isinstance(report, dict):
        return list(report.get("findings") or [])
    return list(report)


def _get(finding, key):
    return finding.get(key) if isinstance(finding, dict) else getattr(finding, key, None)


def _by_rule(report, rule):
    return [f for f in _findings(report) if _get(f, "rule") == rule]


class HostPidIpcCapAddTests(unittest.TestCase):
    def _audit(self, text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "compose.yaml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return compose.audit_directory(tmp.name), path

    def test_audit_directory_flags_host_pid_ipc_and_dangerous_cap_add(self):
        report, _path = self._audit(textwrap.dedent(
            """\
            services:
              web:
                image: example/web:1
                pid: host
                ipc: host
                cap_add:
                  - SYS_ADMIN
                  - net_admin
                  - SYS_ADMIN
                  - CHOWN
            """))
        pid_ipc = _by_rule(report, "host-pid-ipc")
        self.assertEqual(sorted(str(_get(f, "observed")) for f in pid_ipc),
                         ["ipc: host", "pid: host"])
        self.assertEqual(len({_get(f, "line") for f in pid_ipc}), 2)
        for f in pid_ipc:
            self.assertEqual(_get(f, "severity"), "high")
            self.assertEqual(_get(f, "cwe"), "CWE-250")
            self.assertEqual(_get(f, "service"), "web")
            self.assertTrue(str(_get(f, "path")).endswith("compose.yaml"))
            self.assertIsInstance(_get(f, "line"), int)
            self.assertGreater(_get(f, "line"), 0)
            for key in FINDING_KEYS:
                self.assertIsNotNone(_get(f, key), key)
        caps = _by_rule(report, "dangerous-cap-add")
        self.assertEqual(len(caps), 1)
        self.assertEqual(_get(caps[0], "observed"), "cap_add: NET_ADMIN, SYS_ADMIN")
        self.assertEqual(_get(caps[0], "severity"), "high")
        self.assertEqual(_get(caps[0], "cwe"), "CWE-250")
        self.assertEqual(_get(caps[0], "service"), "web")
        self.assertNotIn("CHOWN", _get(caps[0], "observed"))
        for key in FINDING_KEYS:
            self.assertIsNotNone(_get(caps[0], key), key)

    def test_audit_directory_negative_controls(self):
        report, _path = self._audit(textwrap.dedent(
            """\
            services:
              web:
                image: example/web:1
                network_mode: bridge
                pid: private
                ipc: private
                cap_add:
                  - CHOWN
                  - NET_BIND_SERVICE
              worker:
                image: example/worker:1
            """))
        for rule in NEW_RULES:
            self.assertEqual(_by_rule(report, rule), [], rule)

    def test_analyze_document_host_pid_ipc_uses_correct_key_and_literal(self):
        text = textwrap.dedent(
            """\
            services:
              web:
                pid: host
                ipc: host
            """)
        doc = {"services": {"web": {"pid": "host", "ipc": "host"}}}
        report = compose.analyze_document(doc, "compose.yaml", text)
        findings = _by_rule(report, "host-pid-ipc")
        self.assertEqual(len(findings), 2)
        self.assertEqual(sorted(str(_get(f, "observed")) for f in findings),
                         ["ipc: host", "pid: host"])
        lines = {_get(f, "line") for f in findings}
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIsInstance(line, int)
            self.assertGreater(line, 0)

    def test_analyze_document_cap_add_normalized_deduped_sorted(self):
        text = textwrap.dedent(
            """\
            services:
              web:
                cap_add: [sys_admin, SYS_PTRACE, sys_admin, SYS_MODULE, net_admin, 99]
            """)
        doc = {"services": {"web": {"cap_add": ["sys_admin", "SYS_PTRACE", "sys_admin",
                                                "SYS_MODULE", "net_admin", 99]}}}
        report = compose.analyze_document(doc, "compose.yaml", text)
        caps = _by_rule(report, "dangerous-cap-add")
        self.assertEqual(len(caps), 1)
        self.assertEqual(_get(caps[0], "observed"),
                         "cap_add: NET_ADMIN, SYS_ADMIN, SYS_MODULE, SYS_PTRACE")
        self.assertEqual(_get(caps[0], "service"), "web")
        self.assertEqual(_get(caps[0], "severity"), "high")
        self.assertEqual(_get(caps[0], "cwe"), "CWE-250")

    def test_analyze_document_negative_controls(self):
        text = textwrap.dedent(
            """\
            services:
              web:
                pid: private
                ipc: private
                cap_add: [CHOWN, NET_BIND_SERVICE]
            """)
        doc = {"services": {"web": {"pid": "private", "ipc": "private",
                                    "cap_add": ["CHOWN", "NET_BIND_SERVICE"]}}}
        report = compose.analyze_document(doc, "compose.yaml", text)
        for rule in NEW_RULES:
            self.assertEqual(_by_rule(report, rule), [], rule)

    def test_analyze_document_ignores_malformed_types(self):
        cases = [
            ({"pid": ["host"]}, "pid: [host]"),
            ({"pid": 123}, "pid: 123"),
            ({"pid": True}, "pid: true"),
            ({"ipc": {"mode": "host"}}, "ipc: {mode: host}"),
            ({"cap_add": "SYS_ADMIN"}, "cap_add: SYS_ADMIN"),
            ({"cap_add": 42}, "cap_add: 42"),
            ({"cap_add": {"SYS_ADMIN": True}}, "cap_add: {SYS_ADMIN: true}"),
            ({"cap_add": [123, None, ["SYS_ADMIN"]]}, "cap_add: [123, null, [SYS_ADMIN]]"),
            ({"cap_add": ["CHOWN", "NOT_A_CAP"]}, "cap_add: [CHOWN, NOT_A_CAP]"),
        ]
        for svc, snippet in cases:
            with self.subTest(snippet=snippet):
                text = "services:\n  web:\n    " + snippet + "\n"
                doc = {"services": {"web": svc}}
                report = compose.analyze_document(doc, "compose.yaml", text)
                for rule in NEW_RULES:
                    self.assertEqual(_by_rule(report, rule), [], (rule, snippet))


if __name__ == "__main__":
    unittest.main()
