"""List third-party GitHub Actions that are not pinned to a full commit SHA.

A tag or branch can be moved to new code after a workflow was reviewed. Only a full commit SHA always
names the same code. Workflows and composite actions are read line by line and never run.
"""
import hashlib
import re
from pathlib import Path, PurePosixPath

from . import scope_walk
from .dockerfile import SKIP_DIRS
from .finding import relative_location
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/github-actions@1"
MAX_BYTES = 512 * 1024
MAX_FILES = 1000
MAX_FINDINGS = 2000
TRUSTED_OWNERS = frozenset({"actions", "github"})
RULES = {
    "unpinned-action": ("low", "CWE-829",
                        "Pin the action to a full 40-character commit SHA and keep the version in a comment, "
                        "for example owner/action@<40 hex> # v3."),
}
COMMIT = re.compile(r"[0-9a-fA-F]{40}")
DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
VALUE = r"""\s*:\s+(?:"([^"]*)"|'([^']*)'|([^\s,}#][^\s,}]*))"""
KEY = r"""(?:uses|"uses"|'uses')"""
BLOCK_USES = re.compile(rf"\s*(?:-\s+)*{KEY}{VALUE}")
FLOW_USES = re.compile(rf"[{{,]\s*{KEY}{VALUE}")
FLOW_STEP = re.compile(r"\s*(?:-\s+)+\{")
# `key: |` or `- |`: the indented lines below are text, such as a shell script, not workflow keys.
BLOCK_TEXT = re.compile(r"(\s*(?:-\s+)*)(?:[^\s#].*?:\s+)?[|>][-+0-9]*\s*(?:#.*)?$")


def _references(text):
    """Yield (line number, value) for every `uses:` outside comments and block text."""
    text_indent = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if text_indent is not None:
            if len(line) - len(line.lstrip(" ")) > text_indent:
                continue
            text_indent = None
        block = BLOCK_TEXT.match(line)
        if block:
            prefix = block[1]
            text_indent = prefix.rindex("-") if line[len(prefix):][:1] in "|>" and "-" in prefix else len(prefix)
            continue
        match = BLOCK_USES.match(line)
        if match is None and FLOW_STEP.match(line):
            match = FLOW_USES.search(line)
        if match:
            yield number, next(value for value in match.groups() if value is not None)


def _unpinned(value):
    if value.startswith("./"):
        return False
    if value.startswith("docker://"):
        return DIGEST.search(value) is None
    name, separator, ref = value.partition("@")
    if not separator or "/" not in name:
        return False
    return name.split("/", 1)[0].lower() not in TRUSTED_OWNERS and COMMIT.fullmatch(ref) is None


def analyze(raw, path):
    """Return one finding per third-party action in a workflow that is not pinned to a commit."""
    severity, cwe, guidance = RULES["unpinned-action"]
    return [{"rule": "unpinned-action", "severity": severity, "cwe": cwe, "path": path, "line": line,
             "observed": value[:160], "guidance": guidance}
            for line, value in _references(raw.decode("utf-8-sig", "replace")) if _unpinned(value)]


def _is_workflow(rel):
    path = PurePosixPath(rel.lower())
    return path.suffix in (".yml", ".yaml") and (path.stem == "action" or path.parts[-3:-1] == (".github", "workflows"))


def audit_directory(scope, *, max_files=MAX_FILES):
    """Review every workflow and composite action in a directory without following symbolic links."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    skipped = {"unreadable": 0, "symlink": 0, "unsupported-path": 0, "limit-reached": 0}
    findings, entries = [], []
    for current, dirnames, filenames in scope_walk.walk(root):
        dirnames[:] = [name for name in sorted(dirnames)
                       if name not in SKIP_DIRS and not is_link(Path(current) / name)]
        for filename in sorted(filenames):
            file_path = Path(current) / filename
            if not _is_workflow(file_path.relative_to(root).as_posix()):
                continue
            rel = relative_location(file_path.relative_to(root).as_posix())
            if is_link(file_path) or rel is None:
                skipped["unsupported-path" if rel is None else "symlink"] += 1
                continue
            if len(entries) >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue
            entries.append(f"{rel}:{hashlib.sha256(raw).hexdigest()}")
            findings.extend(analyze(raw, rel))
    if len(findings) > MAX_FINDINGS:
        raise ValueError("Too many findings across the directory; narrow the scope")
    return {
        "schema": SCHEMA, "state": "needs-review",
        "complete": not (skipped["limit-reached"] or skipped["unreadable"]),
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode()).hexdigest(),
        "files_scanned": len(entries),
        "files_skipped": {key: value for key, value in skipped.items() if value},
        "findings": findings,
        "basis": "Static review of `uses:` lines in workflows and composite actions. Actions from `actions/` and "
                 "`github/`, and local ones, are not reported. YAML anchors are not resolved, and nobody checked that "
                 "a pinned commit belongs to the named repository or is safe.",
    }
