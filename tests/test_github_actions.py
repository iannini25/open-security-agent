"""GitHub Actions analyzer: flag third-party actions not pinned to a full commit SHA."""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import assess, github_actions

SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def run(files):
    with tempfile.TemporaryDirectory() as temp:
        for rel, body in files.items():
            path = Path(temp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return github_actions.audit_workflows(temp)


def observed(report):
    return {(f["observed"], f["line"], f["pointer"]) for f in report["findings"]}


WORKFLOW = (
    "name: ci\n"
    "on: push\n"
    "jobs:\n"
    "  build:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    "      - uses: github/codeql-action/upload-sarif@v3\n"
    "      - uses: some-org/some-action@v3\n"
    "      - uses: some-org/other-action@main\n"
    f"      - uses: some-org/pinned-action@{SHA}\n"
    f"      - uses: some-org/commented-action@{SHA} # v3\n"
    "      - uses: ./local-action\n"
    "      - uses: docker://alpine:3.19\n"
    f"      - uses: docker://alpine@sha256:{DIGEST}\n"
    "      - uses: some-org/bare-action\n"
)


class UnpinnedActionTest(unittest.TestCase):
    def test_acceptance_cases(self):
        report = run({".github/workflows/ci.yml": WORKFLOW})
        self.assertEqual(report["files_scanned"], 1)
        found = {f["observed"] for f in report["findings"]}
        self.assertIn("some-org/some-action@v3", found)
        self.assertIn("some-org/other-action@main", found)
        self.assertIn("docker://alpine:3.19", found)
        self.assertIn("some-org/bare-action", found)
        self.assertNotIn("actions/checkout@v4", found)
        self.assertNotIn("github/codeql-action/upload-sarif@v3", found)
        self.assertNotIn(f"some-org/pinned-action@{SHA}", found)
        self.assertNotIn(f"some-org/commented-action@{SHA}", found)
        self.assertNotIn("./local-action", found)
        self.assertNotIn(f"docker://alpine@sha256:{DIGEST}", found)
        pointers = {f["pointer"] for f in report["findings"]}
        self.assertIn("/jobs/build/steps/2/uses", pointers)
        lines = {f["line"] for f in report["findings"] if f["observed"] == "some-org/some-action@v3"}
        self.assertEqual(lines, {9})

    def test_job_level_reusable_workflow_is_checked(self):
        report = run({".github/workflows/caller.yml": (
            "name: caller\n"
            "on: push\n"
            "jobs:\n"
            "  call:\n"
            f"    uses: some-org/reusable/.github/workflows/test.yml@{SHA}\n"
            "  call-unpinned:\n"
            "    uses: some-org/reusable/.github/workflows/test.yml@v1\n"
            "  call-local:\n"
            "    uses: ./.github/workflows/test.yml\n"
        )})
        found = {f["observed"] for f in report["findings"]}
        self.assertEqual(found, {"some-org/reusable/.github/workflows/test.yml@v1"})
        pointers = {f["pointer"] for f in report["findings"]}
        self.assertIn("/jobs/call-unpinned/uses", pointers)

    def test_non_workflow_yaml_and_unparseable_files_are_skipped(self):
        report = run({
            ".github/workflows/ci.yml": WORKFLOW,
            "other.yml": "jobs:\n  build:\n    steps:\n      - uses: some-org/some-action@v3\n",
            ".github/workflows/broken.yml": "jobs: [unclosed\n",
        })
        found = [f["observed"] for f in report["findings"]]
        # other.yml sits outside .github/workflows/ so its uses: entry is never scanned.
        self.assertEqual(found.count("some-org/some-action@v3"), 1)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["files_skipped"].get("unparseable"), 1)
        self.assertFalse(report["complete"])


class AssessOptInTest(unittest.TestCase):
    def test_action_pins_is_opt_in(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / ".github" / "workflows"
            path.mkdir(parents=True)
            (path / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
            plain = assess.assess(temp)
            self.assertNotIn("github-actions", [a["analyzer"] for a in plain["analyzers"]])
            self.assertFalse(any(f["analyzer"] == "github-actions" for f in plain["findings"]))
            opted = assess.assess(temp, action_pins=True)
            self.assertIn("github-actions", [a["analyzer"] for a in opted["analyzers"]])
            self.assertTrue(any(f["analyzer"] == "github-actions" and f["category"] == "unpinned-action"
                                for f in opted["findings"]))


if __name__ == "__main__":
    unittest.main()
