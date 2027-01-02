"""GitHub Actions review: third-party actions that are not pinned to a full commit SHA."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import github_actions

ROOT = Path(__file__).resolve().parents[1]
SHA = "0123456789abcdef" * 2 + "01234567"


def observed(text):
    return [(row["line"], row["observed"]) for row in github_actions.analyze(text.encode(), "ci.yml")]


class GitHubActionsTest(unittest.TestCase):
    def test_tags_branches_and_short_shas_are_reported(self):
        for ref in ("v3", "main", "v3.1.0", SHA[:7]):
            with self.subTest(ref=ref):
                self.assertEqual(observed(f"steps:\n  - uses: some-org/some-action@{ref}\n"),
                                 [(2, f"some-org/some-action@{ref}")])

    def test_pinned_trusted_and_local_actions_are_not_reported(self):
        for value in (f"some-org/some-action@{SHA}", f"some-org/some-action@{SHA} # v3", "./local-action",
                      "actions/checkout@v7", "github/codeql-action/init@v4",
                      "docker://alpine@sha256:" + "a" * 64):
            with self.subTest(value=value):
                self.assertEqual(observed(f"steps:\n  - uses: {value}\n"), [])

    def test_docker_tags_and_reusable_workflows_are_reported(self):
        self.assertEqual(observed("jobs:\n  call:\n    uses: org/repo/.github/workflows/x.yml@main\n"
                                  "  b:\n    steps:\n      - uses: docker://alpine:3.20\n"),
                         [(3, "org/repo/.github/workflows/x.yml@main"), (6, "docker://alpine:3.20")])

    def test_an_owner_that_only_looks_trusted_is_reported(self):
        self.assertEqual(observed("- uses: actions-evil/checkout@v7\n"), [(1, "actions-evil/checkout@v7")])

    def test_quotes_comments_and_flow_style(self):
        self.assertEqual(observed("- uses: 'a/b@v1' # note\n- \"uses\": \"a/c@v1\"\n"
                                  "- { name: x, uses: a/d@v1 }\n# - uses: a/e@v1\n- name: x\n  uses: a/f@v1\n"),
                         [(1, "a/b@v1"), (2, "a/c@v1"), (3, "a/d@v1"), (6, "a/f@v1")])

    def test_script_text_is_not_read_as_a_step(self):
        self.assertEqual(observed("steps:\n  - run: |\n      cat > x.yml <<EOF\n\n      - uses: a/b@v1\n      EOF\n"
                                  "  - name: y\n    run: >-\n      uses: a/c@v1\n    uses: a/d@v1\n"
                                  "  - uses: a/e@v1\n"),
                         [(10, "a/d@v1"), (11, "a/e@v1")])


class CommandTest(unittest.TestCase):
    def test_the_command_reads_workflows_and_composite_actions_only(self):
        step = "- uses: a/b@v1\n"
        with tempfile.TemporaryDirectory() as temp:
            for name in (".github/workflows/ci.yml", "tools/setup/action.yaml", "docs/example.yml",
                         "node_modules/x/action.yml"):
                path = Path(temp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(step, encoding="utf-8")
            result = subprocess.run([sys.executable, "-m", "open_security_agent", "github-actions", "--scope", temp],
                                    cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual([row["path"] for row in report["findings"]],
                         [".github/workflows/ci.yml", "tools/setup/action.yaml"])
        self.assertEqual(report["files_scanned"], 2)
        self.assertTrue(report["complete"])

    def test_a_file_that_was_not_read_makes_the_review_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            for name in ("a", "b"):
                path = Path(temp) / name / "action.yml"
                path.parent.mkdir()
                path.write_text("- uses: a/b@v1\n", encoding="utf-8")
            report = github_actions.audit_directory(temp, max_files=1)
        self.assertFalse(report["complete"])
        self.assertEqual(report["files_skipped"], {"limit-reached": 1})


if __name__ == "__main__":
    unittest.main()
