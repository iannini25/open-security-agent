"""GitHub Actions workflows: a `run:` step that lets a stranger's text reach the shell.

A workflow's `${{ ... }}` expression is filled in before the shell runs the script, so a value a
stranger writes — an issue's title, a pull request's branch name, a comment's body — becomes part of
the command line, where `"; curl ... | sh"` is a command and not text (CWE-78). The safe form hands
the value to the step through `env:` and reads it as `"$VAR"`, so only what is written inside `run:`
is read here; an expression anywhere else is not this analyzer's business.

The workflow is read with PyYAML when it is installed, and with the bounded reader in `yaml_subset`
otherwise; a workflow the reader cannot parse is counted, never guessed at.
"""

import re
from pathlib import Path

from . import finding, yaml_subset

SCHEMA = "open-security-agent/github-workflows@1"
DIRECTORY = Path(".github") / "workflows"
MAX_BYTES = 256 * 1024
MAX_FILES = 200
MAX_FINDINGS = 500
SUFFIXES = (".yml", ".yaml")
RULE = "expression-injection"
GUIDANCE = ("Pass the value through `env:` and use it as \"$VAR\" in the script, or read it in an action "
            "that runs a script file, so the shell never parses it.")

EXPRESSION = re.compile(r"\$\{\{(.+?)\}\}")

# The contexts a stranger can write, from GitHub's security-hardening guide.
UNTRUSTED = (
    (re.compile(r"github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion)\.(?:title|body)\b"),
     "a title or body a stranger writes"),
    (re.compile(r"github\.event\.(?:pull_request|issue)\.head\.(?:ref|label)\b"), "a branch name"),
    (re.compile(r"github\.head_ref\b"), "a branch name"),
    (re.compile(r"github\.event\.(?:commits\b[^\s}]*|head_commit)\.(?:message|author\.(?:email|name))\b"),
     "a commit's message or author"),
    (re.compile(r"github\.event\.pages\b[^\s}]*\.page_name\b"), "a wiki page's name"),
    (re.compile(r"github\.event\.workflow_run\.head_branch\b"), "another workflow run's branch name"),
)


def _load(text: str):
    """The workflow as a mapping, read by PyYAML when it is installed and by the bounded reader otherwise.

    A file neither reader can parse raises ValueError, so the caller counts it and moves on."""
    try:
        import yaml  # optional dependency
    except ImportError:
        documents = yaml_subset.load_all(text)
        return documents[0] if documents else None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(str(exc)) from exc


def _line_of(text: str, expression: str) -> int | None:
    """The line where `${{ expression }}` is written, so a finding points at it."""
    for number, line in enumerate(text.splitlines(), start=1):
        if expression in line and "${{" in line:
            return number
    return None


def _steps(document) -> list[tuple[str, int, dict]]:
    """Every (job, its index, the step) in the workflow's jobs."""
    found = []
    jobs = document.get("jobs") if isinstance(document, dict) else None
    if not isinstance(jobs, dict):
        return found
    for job_name, job in jobs.items():
        steps = job.get("steps") if isinstance(job, dict) else None
        if not isinstance(steps, list):
            continue
        for index, step in enumerate(steps):
            if isinstance(step, dict):
                found.append((str(job_name), index, step))
    return found


def _workflow_findings(rel: str, text: str) -> list[dict]:
    """A finding for each `run:` step that interpolates a value a stranger can write."""
    findings = []
    for job, index, step in _steps(_load(text)):
        script = step.get("run")
        if not isinstance(script, str):
            continue
        seen = set()
        for match in EXPRESSION.finditer(script):
            expression = match.group(1).strip()
            if expression in seen:
                continue
            what = next((label for pattern, label in UNTRUSTED if pattern.search(expression)), None)
            if what is None:
                continue
            seen.add(expression)
            findings.append({
                "rule": RULE, "severity": "high", "cwe": "CWE-78", "path": rel,
                "line": _line_of(text, expression), "observed": expression, "context": what,
                "pointer": f"/jobs/{job}/steps/{index}/run", "guidance": GUIDANCE,
            })
    return findings


def audit_directory(root: Path, max_files: int = MAX_FILES) -> dict:
    """Every workflow under `.github/workflows` in root, rule by rule, never with the script's text."""
    root = Path(root)
    directory = root / DIRECTORY
    findings: list[dict] = []
    skipped: dict[str, int] = {}
    limits: list[str] = []
    scanned = 0
    complete = True

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    paths = sorted(p for p in directory.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES) \
        if directory.is_dir() else []
    for path in paths:
        if scanned >= max_files:
            limits.append("files")
            complete = False
            break
        if len(findings) >= MAX_FINDINGS:
            limits.append("findings")
            complete = False
            break
        rel = finding.relative_location(path.relative_to(root).as_posix())
        if rel is None:
            skip("unsupported-path")
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                skip("too-large")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skip("unreadable")
            continue
        scanned += 1
        try:
            findings.extend(_workflow_findings(rel, text))
        except (ValueError, AttributeError, TypeError):
            skip("unparseable")
    return {"schema": SCHEMA, "files_scanned": scanned, "files_skipped": skipped,
            "findings": findings[:MAX_FINDINGS], "complete": complete, "limits_reached": limits}
