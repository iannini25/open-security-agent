"""Guardrail tests for the offensive surface: the runner, the orchestrator and the oracle toolkit.

Nothing here touches a real target: processes are faked, the only server is a loopback
http.server, and no test needs network egress.
"""

import contextlib
import http.server
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


runner = _load("arsenal_runner_for_oracles", "tools/arsenal/runner.py")
orchestrator = _load("arsenal_orchestrator", "tools/arsenal/orchestrator.py")
oracle = _load("offensive_oracle", "tools/oracles/oracle.py")


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)


class ScopeTest(TempDirTest):
    def test_a_domain_covers_its_subdomains_and_nothing_else(self):
        scope = runner.Scope(entries=["example.com"])
        self.assertTrue(scope.allows("example.com"))
        self.assertTrue(scope.allows("api.example.com"))
        self.assertTrue(scope.allows("https://api.example.com:8443/item?id=1"))
        self.assertFalse(scope.allows("notexample.com"))
        self.assertFalse(scope.allows("example.com.attacker.net"))

    def test_a_cidr_covers_addresses_and_ipv6(self):
        scope = runner.Scope(entries=["10.0.0.0/8", "2001:db8::/32"])
        self.assertTrue(scope.allows("10.1.2.3"))
        self.assertTrue(scope.allows("http://10.1.2.3/x"))
        self.assertTrue(scope.allows("http://[2001:db8::1]:8080/x"))
        self.assertTrue(scope.allows("2001:db8::1"))
        self.assertTrue(scope.allows("[2001:db8::1]"))
        self.assertFalse(scope.allows("2001:db9::1"))
        self.assertFalse(scope.allows("11.1.2.3"))

    def test_an_empty_scope_is_refused(self):
        with self.assertRaises(SystemExit):
            runner.Scope(entries=[])

    def test_comments_and_blank_lines_in_a_scope_file(self):
        path = self.dir / "scope.txt"
        path.write_text("# authorized\n\nexample.com  # web\n", encoding="utf-8")
        scope = runner.Scope(path=path)
        self.assertTrue(scope.allows("www.example.com"))
        self.assertEqual(scope.describe(), "1 domains, 0 networks")

    def test_target_tokens_are_recognized(self):
        for token in ("https://example.com/x", "example.com", "10.0.0.1", "10.0.0.0/24"):
            self.assertTrue(runner.looks_like_target(token), token)
        for token in ("--batch", "1", "high,medium"):
            self.assertFalse(runner.looks_like_target(token), token)


class RunnerPolicyTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.audit = self.dir / "audit.jsonl"
        self.scope = runner.Scope(entries=["example.com"])
        self.calls = []

        def fake_run(command, **kwargs):
            self.calls.append(command)
            return mock.Mock(returncode=0, stdout="found /admin\nAuthorization: Bearer s3cr3t\n",
                             stderr="")

        for patcher in (
            mock.patch.object(runner.subprocess, "run", side_effect=fake_run),
            mock.patch.object(runner.shutil, "which", return_value="/usr/bin/tool"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]

    def test_an_out_of_scope_target_is_refused_before_anything_runs(self):
        run = runner.Runner(self.scope, self.audit).run(
            runner.Step("nmap", ["-sV", "other.example.org"], "service discovery")
        )
        self.assertEqual(run.rc, -1)
        self.assertEqual(self.calls, [])
        self.assertIn("out-of-scope targets: other.example.org", run.refusals)
        self.assertEqual(self.records()[-1]["refusals"], run.refusals)

    def test_a_tool_outside_the_catalog_is_refused(self):
        run = runner.Runner(self.scope, self.audit).run(runner.Step("bash", ["-c", "id"], "shell"))
        self.assertEqual(self.calls, [])
        self.assertIn("tool not in allowlist: bash", run.refusals)

    def test_an_intrusive_tool_needs_its_opt_in(self):
        run = runner.Runner(self.scope, self.audit).run(
            runner.Step("sqlmap", ["-u", "https://example.com/x", "--batch"], "sqli", intrusive=True)
        )
        self.assertEqual(self.calls, [])
        self.assertIn("intrusive tool needs --allow-intrusive: sqlmap", run.refusals)

    def test_the_budget_stops_after_the_configured_number_of_runs(self):
        r = runner.Runner(self.scope, self.audit, max_runs=1)
        first = r.run(runner.Step("nmap", ["example.com"], "discovery"))
        second = r.run(runner.Step("nmap", ["example.com"], "discovery"))
        self.assertEqual(first.refusals, [])
        self.assertIn("budget reached (1 runs)", second.refusals)
        self.assertEqual(len(self.calls), 1)

    def test_the_kill_file_stops_the_next_step(self):
        kill = self.dir / "KILL"
        r = runner.Runner(self.scope, self.audit, kill_file=kill)
        self.assertEqual(r.run(runner.Step("nmap", ["example.com"], "discovery")).refusals, [])
        kill.write_text("stop", encoding="utf-8")
        stopped = r.run(runner.Step("nmap", ["example.com"], "discovery"))
        self.assertIn("kill file present", stopped.refusals)
        self.assertEqual(len(self.calls), 1)

    def test_every_refusal_is_appended_to_the_audit_log(self):
        r = runner.Runner(self.scope, self.audit, max_runs=0)
        run = r.run(runner.Step("nmap", ["example.com"], "discovery"))
        record = self.records()[-1]
        self.assertEqual(record["tool"], "nmap")
        self.assertEqual(record["purpose"], "discovery")
        self.assertEqual(record["rc"], -1)
        self.assertEqual(record["refusals"], run.refusals)

    def test_the_output_is_hashed_and_secrets_are_redacted(self):
        run = runner.Runner(self.scope, self.audit).run(
            runner.Step("curl", ["https://example.com/x"], "baseline")
        )
        record = self.records()[-1]
        self.assertEqual(record["stdout_sha256"],
                         runner.sha256("found /admin\nAuthorization: <redacted>\n"))
        self.assertNotIn("s3cr3t", self.audit.read_text(encoding="utf-8"))
        self.assertNotIn("s3cr3t", run.stdout)

    def test_redact_leaves_ordinary_headers_alone(self):
        self.assertEqual(runner.redact("Server: nginx\nSet-Cookie: a=b"),
                         "Server: nginx\nSet-Cookie: <redacted>")

    def test_a_timeout_is_recorded_as_124(self):
        with mock.patch.object(runner.subprocess, "run",
                               side_effect=runner.subprocess.TimeoutExpired("nmap", 5)):
            run = runner.Runner(self.scope, self.audit).run(runner.Step("nmap", ["example.com"], "discovery"))
        self.assertEqual(run.rc, 124)
        self.assertEqual(run.stderr, "timeout")


class OrchestratorTest(TempDirTest):
    HAVE = {"nmap": True, "httpx": True, "curl": True, "sqlmap": False, "nuclei": False}

    def scope_file(self):
        path = self.dir / "scope.txt"
        path.write_text("example.com\n", encoding="utf-8")
        return path

    def run_main(self, *argv):
        out = io.StringIO()
        with mock.patch.object(orchestrator, "installed", return_value=dict(self.HAVE)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = orchestrator.main(list(argv))
        return code

    def test_a_dry_run_plans_without_running_anything(self):
        out_dir = self.dir / "run"
        with mock.patch.object(runner.subprocess, "run") as process:
            code = self.run_main("--scope", str(self.scope_file()), "--target", "app.example.com",
                                 "--out", str(out_dir), "--dry-run")
        self.assertEqual(code, 0)
        process.assert_not_called()
        ledger = json.loads((out_dir / "ledger.json").read_text(encoding="utf-8"))
        self.assertTrue(ledger["dry_run"])
        self.assertEqual(ledger["rows"], [])
        self.assertTrue(any(step["tool"] == "nmap" for step in ledger["plan"]))
        self.assertNotIn("sqlmap", ledger["kali"])

    def test_an_active_run_needs_the_authorization_attestation(self):
        with self.assertRaises(SystemExit) as caught:
            orchestrator.main(["--scope", str(self.scope_file()), "--target", "app.example.com",
                               "--out", str(self.dir / "run")])
        self.assertIn("--authorized", str(caught.exception))

    def test_a_target_outside_the_scope_aborts(self):
        with self.assertRaises(SystemExit) as caught:
            orchestrator.main(["--scope", str(self.scope_file()), "--target", "other.example.org",
                               "--out", str(self.dir / "run"), "--dry-run"])
        self.assertIn("outside the authorized scope", str(caught.exception))

    def test_the_plan_skips_tools_that_are_not_installed(self):
        steps = orchestrator.plan("app.example.com", "recon", dict(self.HAVE), [], None)
        self.assertEqual([s.tool for s in steps], ["httpx"])
        black = orchestrator.plan("app.example.com", "black", dict(self.HAVE), [], None)
        self.assertEqual([s.tool for s in black], ["nmap"])

    def test_an_authorized_run_writes_ledger_and_audit(self):
        out_dir = self.dir / "run"
        with mock.patch.object(runner.subprocess, "run",
                               return_value=mock.Mock(returncode=0, stdout="ok\n", stderr="")), \
                mock.patch.object(runner.shutil, "which", return_value="/usr/bin/tool"), \
                mock.patch.object(orchestrator.time, "sleep"):
            code = self.run_main("--scope", str(self.scope_file()), "--target", "app.example.com",
                                 "--out", str(out_dir), "--authorized")
        self.assertEqual(code, 0)
        ledger = json.loads((out_dir / "ledger.json").read_text(encoding="utf-8"))
        self.assertEqual([row["observation"] for row in ledger["rows"]],
                         ["httpx: HTTP probe and fingerprint", "nmap: service discovery",
                          "curl: authenticated baseline"])
        self.assertTrue((out_dir / "audit.jsonl").read_text(encoding="utf-8").strip())
        markdown = (out_dir / "ledger.md").read_text(encoding="utf-8")
        self.assertIn("Engagement ledger — app.example.com", markdown)


class LoopbackTest(TempDirTest):
    """A real http.server on 127.0.0.1, so the oracle's own HTTP path is exercised."""

    BODY = {"one": b'{"items": [1]}', "two": b'{"items": [1, 2]}'}

    @classmethod
    def setUpClass(cls):
        body = cls.BODY

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/one")
                    self.end_headers()
                    return
                data = body["two"] if "variant" in self.path else body["one"]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Set-Cookie", "session=abc123")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                self.send_response(405)
                self.end_headers()

            def log_message(self, *args):
                pass

        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def scope_file(self):
        path = self.dir / "scope.txt"
        path.write_text("127.0.0.1\n", encoding="utf-8")
        return str(path)

    def run_command(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = oracle.main(argv)
        return code, json.loads(out.getvalue())

    def test_scope_parsing_takes_hosts_not_urls(self):
        path = self.dir / "scope.txt"
        path.write_text("# loopback\n127.0.0.1\n", encoding="utf-8")
        self.assertEqual(oracle.load_scope(str(path)), ["127.0.0.1"])

    def test_a_non_http_scheme_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            oracle.guard("file:///etc/passwd", ["127.0.0.1"])
        self.assertIn("non-HTTP scheme", str(caught.exception))

    def test_an_out_of_scope_url_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            oracle.guard("http://192.0.2.10/x", ["127.0.0.1"])
        self.assertIn("out-of-scope host", str(caught.exception))

    def test_diff_reports_a_differential_and_redacts_cookies(self):
        code, report = self.run_command([
            "diff", "--authorized", "--scope", self.scope_file(),
            "--url", self.url("/one"), "--variant", self.url("/variant"),
        ])
        self.assertEqual(code, 0)
        self.assertFalse(report["status_changed"])
        self.assertTrue(report["body_changed"])
        self.assertEqual(report["verdict"], "differential")
        self.assertEqual(report["headers"]["set-cookie"], "<redacted>")
        self.assertEqual(report["length_delta"], len(self.BODY["two"]) - len(self.BODY["one"]))

    def test_diff_shows_secrets_only_when_asked(self):
        _, report = self.run_command([
            "diff", "--authorized", "--scope", self.scope_file(), "--show-secrets",
            "--url", self.url("/one"), "--variant", self.url("/variant"),
        ])
        self.assertEqual(report["headers"]["set-cookie"], "session=abc123")

    def test_authz_compares_two_identities(self):
        code, report = self.run_command([
            "authz", "--authorized", "--scope", self.scope_file(), "--url", self.url("/one"),
            "--header-a", "Cookie: a=1", "--header-b", "Cookie: b=2",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(report["verdict"], "same-response")

    def test_redirect_chain_is_followed_and_stays_in_scope(self):
        code, report = self.run_command([
            "redirect", "--authorized", "--scope", self.scope_file(), "--url", self.url("/redirect"),
        ])
        self.assertEqual(code, 0)
        self.assertEqual(report["chain"],
                         [f"{self.url('/redirect')} -> 302", f"{self.url('/one')} -> 200"])

    def test_timing_takes_several_samples(self):
        with mock.patch.object(oracle.time, "sleep"):
            code, report = self.run_command([
                "timing", "--authorized", "--scope", self.scope_file(), "--url", self.url("/one"),
                "--samples", "3",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(len(report["samples"]), 3)
        self.assertIn(report["observation"], ("stable", "unstable"))

    def test_a_method_the_server_refuses_is_reported(self):
        _, report = self.run_command([
            "diff", "--authorized", "--scope", self.scope_file(), "--method", "POST",
            "--url", self.url("/one"), "--variant", self.url("/variant"),
        ])
        self.assertEqual(report["baseline"]["status"], 405)

    def test_dispatch_prints_one_command_per_pending_row(self):
        ledger = self.dir / "ledger.json"
        ledger.write_text(json.dumps({
            "rows": [
                {"surface_id": "S1", "asset": "https://127.0.0.1/x", "hypothesis": "idor",
                 "verdict": "pending"},
                {"surface_id": "S2", "asset": "https://127.0.0.1/y", "hypothesis": "xss",
                 "verdict": "confirmed"},
            ]
        }), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = oracle.main(["dispatch", "--ledger", str(ledger)])
        self.assertEqual(code, 0)
        printed = out.getvalue()
        self.assertIn('"pending": 1', printed)
        self.assertIn('"rows": 2', printed)
        self.assertIn("oracle.py diff --authorized --scope scope.txt --url 'https://127.0.0.1/x'", printed)


if __name__ == "__main__":
    unittest.main()
