"""GitHub Actions workflows: a `run:` step that lets a stranger's text reach the shell, and the `env:` form
that is safe. The fixtures are real workflow files, and one case goes through `assess` so the analyzer's
findings reach the ledger like every other analyzer's."""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import github_workflow
from open_security_agent.assess import assess

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "workflows"


def in_workflow(text: str, name: str = "w.yml") -> dict:
    """Run the analyzer over a repository holding one workflow, and return its report."""
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp) / ".github" / "workflows"
        directory.mkdir(parents=True)
        (directory / name).write_text(text, encoding="utf-8")
        return github_workflow.audit_directory(tmp)


def rules(report) -> list[tuple[str, int | None]]:
    return [(row["rule"], row["line"]) for row in report["findings"]]


class GithubWorkflowTest(unittest.TestCase):
    def test_a_stranger_written_title_in_a_run_step_is_reported(self):
        report = in_workflow((
            "on: issues\n"
            "jobs:\n"
            "  greet:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo \"${{ github.event.issue.title }}\"\n"
        ))
        self.assertEqual(rules(report), [("expression-injection", 6)])
        finding = report["findings"][0]
        self.assertEqual(finding["cwe"], "CWE-78")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["pointer"], "/jobs/greet/steps/0/run")
        self.assertEqual(finding["observed"], "github.event.issue.title")

    def test_the_env_form_and_values_nobody_writes_are_not_reported(self):
        """CONTROL: the same title through `env:` read as `$TITLE`, and expressions a stranger cannot write."""
        report = in_workflow((
            "on: issues\n"
            "jobs:\n"
            "  greet:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - env:\n"
            "          TITLE: ${{ github.event.issue.title }}\n"
            "        run: echo \"Thanks $TITLE\"\n"
            "      - run: echo \"${{ github.actor }} on ${{ github.repository }} at ${{ github.sha }}\"\n"
        ))
        self.assertEqual(report["findings"], [])

    def test_each_vulnerable_step_is_reported_once_per_expression(self):
        report = in_workflow((
            "jobs:\n"
            "  build:\n"
            "    steps:\n"
            "      - run: |\n"
            "          echo \"${{ github.event.pull_request.title }}\"\n"
            "          echo \"${{ github.event.pull_request.title }}\"\n"
            "      - run: make ${{ github.event.pull_request.head.ref }}\n"
            "      - run: git log --format=%B | head -1 ${{ github.event.commits[0].message }}\n"
        ))
        self.assertEqual(rules(report), [("expression-injection", 5), ("expression-injection", 7),
                                         ("expression-injection", 8)])
        self.assertEqual([row["pointer"] for row in report["findings"]],
                         ["/jobs/build/steps/0/run", "/jobs/build/steps/1/run", "/jobs/build/steps/2/run"])

    def test_a_workflow_that_does_not_parse_is_counted_not_guessed(self):
        report = in_workflow("jobs: [unclosed\n  steps: ${{ github.event.issue.title }}\n")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["files_skipped"], {"unparseable": 1})

    def test_the_fixtures_come_out_as_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".github" / "workflows").mkdir(parents=True)
            for name in ("vulnerable.yml", "safe.yml"):
                (Path(tmp) / ".github" / "workflows" / name).write_bytes((FIXTURES / name).read_bytes())
            report = github_workflow.audit_directory(tmp)
        self.assertEqual(report["files_scanned"], 2)
        self.assertEqual([(row["path"], row["line"]) for row in report["findings"]],
                         [(".github/workflows/vulnerable.yml", 12), (".github/workflows/vulnerable.yml", 15)])

    def test_assess_reports_the_rule_in_the_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / ".github" / "workflows"
            directory.mkdir(parents=True)
            (directory / "w.yml").write_text(
                "jobs:\n  build:\n    steps:\n      - run: echo \"${{ github.event.comment.body }}\"\n",
                encoding="utf-8")
            assessment = assess(tmp)
        rows = [f for f in assessment["findings"] if f["analyzer"] == "github-workflow"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["category"], "github-workflow-expression-injection")
        self.assertEqual(rows[0]["detail"]["pointer"], "/jobs/build/steps/0/run")
        self.assertEqual(rows[0]["cwe"], "CWE-78")
        self.assertTrue(rows[0]["path"].endswith(".github/workflows/w.yml"))
        self.assertIn("github-workflow", {row["analyzer"] for row in assessment["analyzers"]})


if __name__ == "__main__":
    unittest.main()
