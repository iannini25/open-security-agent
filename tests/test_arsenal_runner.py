import importlib.util
import json
import sys
import tempfile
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


runner = _load("arsenal_runner", "tools/arsenal/runner.py")


class IntrusiveArgumentAllowlistTest(unittest.TestCase):
    """The intrusive path runs only allowlisted invocations, not "anything the denylist missed"."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.audit = self.dir / "audit.jsonl"
        self.scope = runner.Scope(entries=["app.example.com"])
        self.calls: list[list[str]] = []

        def fake_run(command, **kwargs):
            self.calls.append(command)
            return mock.Mock(returncode=0, stdout="ok\n", stderr="")

        patcher = mock.patch.object(runner.subprocess, "run", side_effect=fake_run)
        patcher.start()
        self.addCleanup(patcher.stop)
        installed = mock.patch.object(runner.shutil, "which", return_value="/usr/bin/tool")
        installed.start()
        self.addCleanup(installed.stop)

    def run_step(self, step):
        return runner.Runner(self.scope, self.audit, allow_intrusive=True).run(step)

    def audit_records(self):
        return [json.loads(line) for line in self.audit.read_text(encoding="utf-8").splitlines()]

    def test_permitted_sqlmap_invocation_runs_and_is_audited(self):
        run = self.run_step(runner.Step(
            "sqlmap",
            ["-u", "https://app.example.com/item?id=1", "--batch", "--level=1", "--risk=1", "--technique=B"],
            "sqli proof", intrusive=True,
        ))
        self.assertEqual(run.refusals, [])
        self.assertEqual(run.rc, 0)
        self.assertEqual(len(self.calls), 1)
        record = self.audit_records()[-1]
        self.assertEqual(record["tool"], "sqlmap")
        self.assertEqual(record["refusals"], [])
        self.assertEqual(record["rc"], 0)

    def test_flag_outside_the_allowlist_is_refused_even_when_the_denylist_misses_it(self):
        args = ["-u", "https://app.example.com/item?id=1", "--batch", "--eval=__import__('os').system('id')"]
        self.assertIsNone(runner.DENY_FLAGS.search(" ".join(args)))
        run = self.run_step(runner.Step("sqlmap", args, "sqli proof", intrusive=True))
        self.assertEqual(self.calls, [])
        self.assertEqual(len(run.refusals), 1)
        self.assertIn("not in the allowlist of sqlmap", run.refusals[0])
        record = self.audit_records()[-1]
        self.assertIn("not in the allowlist of sqlmap", "; ".join(record["refusals"]))
        self.assertEqual(record["rc"], -1)

    def test_aliased_destructive_flag_is_refused(self):
        for args in (
            ["-u", "https://app.example.com/item?id=1", "--sql-query=SELECT 1"],
            ["-u", "https://app.example.com/item?id=1", "--os-cmd=id"],
        ):
            run = self.run_step(runner.Step("sqlmap", args, "sqli proof", intrusive=True))
            self.assertEqual(self.calls, [])
            self.assertIn("not in the allowlist of sqlmap", run.refusals[0])

    def test_config_and_response_file_indirection_are_refused(self):
        for args in (
            ["-c=/tmp/sqlmap.conf"],
            ["@/tmp/sqlmap-args.txt"],
        ):
            run = self.run_step(runner.Step("sqlmap", args, "sqli proof", intrusive=True))
            self.assertEqual(self.calls, [])
            self.assertEqual(len(run.refusals), 1)
        self.assertIn("response-file", self.run_step(
            runner.Step("sqlmap", ["@/tmp/sqlmap-args.txt"], "sqli proof", intrusive=True)
        ).refusals[0])

    def test_value_outside_the_allowed_set_is_refused(self):
        run = self.run_step(runner.Step(
            "sqlmap", ["-u", "https://app.example.com/item?id=1", "--level=5"], "sqli proof", intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertIn("does not allow -level=5", run.refusals[0])

    def test_hydra_wordlist_flag_is_not_allowlisted(self):
        run = self.run_step(runner.Step(
            "hydra", ["-l", "demo", "-P", "/usr/share/wordlists/rockyou.txt", "ssh://app.example.com"],
            "credential test", intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertIn("not in the allowlist of hydra", run.refusals[0])
        allowed = self.run_step(runner.Step(
            "hydra", ["-l", "demo", "-p", "known-weak-password", "-t", "1", "ssh://app.example.com"],
            "credential test", intrusive=True,
        ))
        self.assertEqual(allowed.refusals, [])
        self.assertEqual(len(self.calls), 1)

    def test_intrusive_tool_without_an_allowlist_is_refused(self):
        run = self.run_step(runner.Step(
            "impacket-psexec", ["app.example.com"], "remote execution proof", intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertIn("no argument allowlist", run.refusals[0])

    def test_too_many_positional_arguments_is_refused(self):
        run = self.run_step(runner.Step(
            "sqlmap", ["https://app.example.com/a", "https://app.example.com/b"], "sqli proof", intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertIn("too many positional arguments", run.refusals[0])

    def test_safe_tools_keep_their_own_arguments(self):
        run = self.run_step(runner.Step(
            "nmap", ["-sV", "-Pn", "--top-ports", "1000", "-T3", "app.example.com"], "service discovery",
        ))
        self.assertEqual(run.refusals, [])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][:4], ["nmap", "-sV", "-Pn", "--top-ports"])

    def test_denylist_still_refuses_a_denied_flag(self):
        run = self.run_step(runner.Step(
            "sqlmap", ["-u", "https://app.example.com/item?id=1", "--batch", "--dump-all"], "sqli proof",
            intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertEqual(len(run.refusals), 1)

    def test_scope_refusal_is_reported_with_the_allowlist_result(self):
        run = self.run_step(runner.Step(
            "sqlmap", ["-u", "https://out.example.org/item?id=1", "--batch"], "sqli proof", intrusive=True,
        ))
        self.assertEqual(self.calls, [])
        self.assertIn("out-of-scope targets", " ".join(run.refusals))


if __name__ == "__main__":
    unittest.main()
