"""Static analyzer for GitHub Actions workflow files in a scoped repository.

Parses each `.github/workflows/*.yml|*.yaml` with the `yaml` extra and reports
`uses:` entries for third-party actions that are not pinned to a full
40-character commit SHA. A tag or branch reference can be moved to new code,
so the workflow is not reproducible; GitHub's hardening guide recommends
pinning to a full SHA.

First-party actions (`actions/*`, `github/*`), local actions (`./path`) and
`docker://` images with a digest are skipped. Nothing is executed and no
workflow is run.
"""
import hashlib
import os
import re
from pathlib import Path

from . import crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/github-actions@1"
MAX_FILES = 2000
MAX_BYTES = 512 * 1024
FIRST_PARTY = ("actions/", "github/")
SHA_PIN = re.compile(r"@[0-9a-fA-F]{40}\Z")
DOCKER_DIGEST = re.compile(r"\Adocker://[^@\s]+@sha256:[0-9a-fA-F]{64}\Z")
GUIDANCE = (
    "Pin the action to a full 40-character commit SHA "
    "(for example, uses: some-org/some-action@<sha>) so the workflow runs the exact reviewed code; "
    "see GitHub's security hardening guide for GitHub Actions."
)


def _yaml():
    try:
        import yaml
    except ImportError:
        return None
    return yaml


def _mapping(node):
    """(key node, value node) pairs of a mapping node, else an empty tuple."""
    if node is None or node.tag != "tag:yaml.org,2002:map":
        return ()
    return [(k, v) for k, v in node.value]


def _field(node, name):
    for key, value in _mapping(node):
        if key.tag == "tag:yaml.org,2002:str" and key.value == name:
            return value
    return None


def _uses_entries(document):
    """(JSON pointer, uses value, line) for step- and job-level `uses:` entries."""
    entries = []
    jobs = _field(document, "jobs")
    if jobs is None:
        return entries
    for job_key, job in _mapping(jobs):
        if job_key.tag != "tag:yaml.org,2002:str":
            continue
        job_name = job_key.value
        uses = _field(job, "uses")
        if uses is not None and uses.tag == "tag:yaml.org,2002:str":
            entries.append((f"/jobs/{job_name}/uses", uses.value, uses.start_mark.line + 1))
        steps = _field(job, "steps")
        if steps is None or steps.tag != "tag:yaml.org,2002:seq":
            continue
        for index, step in enumerate(steps.value):
            uses = _field(step, "uses")
            if uses is not None and uses.tag == "tag:yaml.org,2002:str":
                entries.append((f"/jobs/{job_name}/steps/{index}/uses", uses.value, uses.start_mark.line + 1))
    return entries


def _is_pinned(uses):
    """True when the reference is exempt or pinned to a full commit SHA."""
    ref = uses.strip()
    if not ref or ref.startswith("./"):
        return True
    if DOCKER_DIGEST.match(ref):
        return True
    if ref.startswith("docker://"):
        return False
    target = ref.split("@", 1)[0]
    if target.startswith(FIRST_PARTY):
        return True
    return bool(SHA_PIN.search(ref))


def audit_workflows(scope, *, max_files=MAX_FILES):
    """Report unpinned third-party actions in a scoped repository's workflows."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    yaml = _yaml()
    files_scanned = 0
    findings = []
    skipped = {"symlink": 0, "too-large": 0, "unreadable": 0, "unparseable": 0,
               "yaml-needs-pyyaml": 0, "limit-reached": 0}
    entries = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            rel = path.relative_to(root).as_posix()
            if not rel.startswith(".github/workflows/") or path.suffix.lower() not in (".yml", ".yaml"):
                continue
            if is_link(path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(rel)
            if rel is None:
                continue
            if yaml is None:
                skipped["yaml-needs-pyyaml"] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue
            try:
                text = raw.decode("utf-8")
                documents = list(yaml.compose_all(text))
            except Exception:
                skipped["unparseable"] += 1
                continue
            files_scanned += 1
            entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            for document in documents:
                for pointer, uses, line in _uses_entries(document):
                    if _is_pinned(uses):
                        continue
                    findings.append({
                        "path": rel,
                        "line": line,
                        "pointer": pointer,
                        "signal": "unpinned-action",
                        "severity": "medium",
                        "cwe": "CWE-829",
                        "guidance": GUIDANCE,
                        "observed": uses.strip()[:120],
                    })
    by_signal = {}
    for item in findings:
        by_signal[item["signal"]] = by_signal.get(item["signal"], 0) + 1
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode("utf-8")).hexdigest(),
        "complete": not (skipped["limit-reached"] or skipped["yaml-needs-pyyaml"] or skipped["unparseable"]),
        "yaml_support": yaml is not None,
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "finding_count": len(findings),
        "by_signal": dict(sorted(by_signal.items())),
        "findings": findings,
        "basis": "Static review of `uses:` references in workflow files. A finding names a mutable "
                 "reference to check, not a confirmed compromise. Anchors and aliases are not followed, "
                 "and skipped files need separate review.",
    }
