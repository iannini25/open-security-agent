"""Review a Dockerfile's final stage without building or running it.

Dockerfiles are inventoried by `discover` because they say how an image is produced, but the
build itself is never read: the review names the declarations a reviewer must confirm, never a
confirmed weakness. Only the final stage is checked, because that is the image the build tags;
an earlier stage that runs as root only prepares files.
"""
import hashlib
from datetime import date
import json
import os
import re
from pathlib import Path

from . import scope_walk
from .finding import relative_location
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/dockerfile@1"
DIR_SCHEMA = "open-security-agent/dockerfiles@1"
MAX_BYTES = 512 * 1024
MAX_FILES = 1000
MAX_FINDINGS = 2000
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "__pycache__",
    "node_modules", "vendor", "venv", ".venv", "site-packages", ".next", "dist", "build", "target",
})
RULES = {
    "root-user": ("medium", "CWE-250",
                  "Create a dedicated user and switch to it with USER before the final CMD."),
    "remote-add": ("medium", "CWE-494",
                   "Use COPY for local files, or download and verify a checksum before extracting."),
    "unpinned-base-image": ("low", "CWE-829",
                            "Pin the base image to a version tag instead of an implicit or floating one."),
    "base-image-digest": ("low", "CWE-829",
                          "Pin the base image by digest (image@sha256:<64 hex>) so a rebuild uses the same bytes."),
    "curl-pipe-shell": ("high", "CWE-494",
                        "Download the script, verify its checksum, and run the reviewed file instead of piping it to a shell."),
    "sudo-in-run": ("medium", "CWE-250",
                    "Run privileged build steps as root before switching to a non-root USER, and leave sudo out of the image."),
    "eol-runtime": ("medium", "CWE-1104",
                    "The runtime in the final image is past its upstream end of life and no longer gets security fixes; "
                    "move to a supported release."),
    "eol-runtime-soon": ("low", "CWE-1104",
                         "The runtime in the final image reaches its upstream end of life within 120 days; plan the upgrade."),
}
# Upstream end-of-life dates (release schedules of each project), as known when this table was written.
# A runtime missing from the table is not judged. Go supports the two newest minor releases.
EOL_TABLE_AS_OF = "2026-06"
EOL = {
    "node": {"14": "2023-04-30", "16": "2023-09-11", "17": "2022-06-01", "18": "2025-04-30", "19": "2023-06-01",
             "20": "2026-04-30", "21": "2024-06-01", "22": "2027-04-30", "23": "2025-06-01", "24": "2028-04-30",
             "25": "2026-06-01"},
    "python": {"3.6": "2021-12-23", "3.7": "2023-06-27", "3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-31",
               "3.11": "2027-10-31", "3.12": "2028-10-31", "3.13": "2029-10-31"},
    "golang": {"1.20": "2024-02-06", "1.21": "2024-08-13", "1.22": "2025-02-11", "1.23": "2025-08-12", "1.24": "2026-02-10"},
    "ruby": {"2.7": "2023-03-31", "3.0": "2024-04-23", "3.1": "2025-03-26", "3.2": "2026-03-31", "3.3": "2027-03-31"},
    "php": {"7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31", "8.2": "2026-12-31", "8.3": "2027-12-31"},
}
RUNTIME_ALIASES = {"node": "node", "nodejs": "node", "python": "python", "golang": "golang", "go": "golang",
                   "ruby": "ruby", "php": "php"}


def _runtime_version(image):
    """('node', '20') for node:20-alpine, docker.io/library/python:3.9-slim, golang:1.22.3; else None."""
    reference = image.rsplit("/", 1)[-1]
    if ":" not in reference:
        return None
    name, tag = reference.split(":", 1)
    runtime = RUNTIME_ALIASES.get(name.lower())
    if runtime is None:
        return None
    match = re.match(r"(\d+)(?:\.(\d+))?", tag)
    if not match:
        return None
    major, minor = match.group(1), match.group(2)
    if runtime == "node":
        return runtime, major
    return (runtime, f"{major}.{minor}") if minor is not None else None


def _check_eol(findings, path, stage, as_of):
    image = stage["image"] or ""
    found = _runtime_version(image)
    if not found:
        return
    runtime, version = found
    end = EOL.get(runtime, {}).get(version)
    if not end:
        return
    today = as_of or date.today().isoformat()
    if end <= today:
        findings.append(_finding("eol-runtime", path, stage["line"], f"{image} (end of life {end})"))
    elif (date.fromisoformat(end) - date.fromisoformat(today)).days <= 120:
        findings.append(_finding("eol-runtime-soon", path, stage["line"], f"{image} (end of life {end})"))
REMOTE_URL = re.compile(r"^(?:https?|git\+https?)://", re.IGNORECASE)
JSON_FIRST = re.compile(r'\[\s*"([^"]{1,512})"')
SHELL_PIPE = re.compile(r"\b(?:curl|wget)\b[^|;&]{0,400}\|\s*(?:sudo\s+(?:-E\s+)?)?(?:\S*/)?(?:ba|z|da|k)?sh\b",
                        re.IGNORECASE)
RUN_FLAGS = re.compile(r"(?:--\S+\s+)*")
SUBSTITUTION = r"\$\((?:[^()]|\([^()]*\))*+\)|`[^`]*`"
DOUBLE_QUOTED = rf'"(?:\\.|{SUBSTITUTION}|[^"\\])*+"'
SHELL_TOKEN = re.compile(rf"""
    (?P<redirect>(?:\d+|&)?[<>]+[&|]?)
  | (?P<operator>[;&|()`])
  | (?P<word>(?:\\. | '[^']*' | {DOUBLE_QUOTED} | [^\s;&|()<>`'"\\])+)
""", re.VERBOSE)
# The escaped and single-quoted alternatives are there to be skipped.
QUOTED_PART = re.compile(rf"\\.|'[^']*'|({DOUBLE_QUOTED})")
QUOTED_SUBSTITUTION = re.compile(rf"\\.|({SUBSTITUTION})")
SHELL_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*\+?=")
# Words after which the shell still expects a command name.
COMMAND_PREFIXES = frozenset({"!", "{", "if", "then", "elif", "else", "while", "until", "do",
                              "command", "env", "exec", "nohup", "time", "xargs"})
ROOT_USERS = frozenset({"0", "root"})


def _instructions(text):
    """Yield (instruction, argument, line, joined) with continuations joined and comment lines dropped.

    Only whole-line comments are removed: `RUN echo #` is Docker's own text, not a comment. A
    backslash inside a quoted string still continues the line, which Docker also does.
    """
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = index + 1
        line = lines[index]
        index += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = [line.rstrip()]
        while parts[-1].endswith("\\") and index < len(lines):
            parts[-1] = parts[-1][:-1]
            parts.append(lines[index].rstrip())
            index += 1
        joined = " ".join(part.strip() for part in parts).strip()
        head, _, argument = joined.partition(" ")
        yield head.upper(), argument.strip(), start, joined


def _from_target(argument):
    """The image a FROM names and, when present, the stage alias it declares."""
    words = [word for word in argument.split() if not word.startswith("--")]
    if not words:
        return "", None
    alias = None
    for position, word in enumerate(words):
        if word.upper() == "AS" and position + 1 < len(words):
            alias = words[position + 1]
    return words[0], alias


def _is_stage_reference(image, aliases):
    return image.lower() in aliases and "@" not in image and "/" not in image


def _add_source(argument):
    """The first ADD source, in shell or JSON form."""
    argument = argument.strip()
    match = JSON_FIRST.match(argument)
    if match:
        return match.group(1)
    if argument.startswith("["):
        try:
            values = json.loads(argument)
        except json.JSONDecodeError:
            return None
        return values[0] if values and isinstance(values[0], str) else None
    return argument.split()[0] if argument else None


def _unquoted(text):
    """The text with quoted segments blanked, so `RUN echo 'curl x | sh'` is not a pipeline.

    Indices are preserved, so a match still points at the same characters of the original line.
    """
    out = list(text)
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            out[index] = " "
            if char == "\\" and index + 1 < len(text):
                out[index + 1] = " "
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
            out[index] = " "
        index += 1
    return "".join(out)


def _quoted_substitutions(word):
    """The commands a shell still runs inside the double quotes of a word."""
    for quoted in QUOTED_PART.findall(word):
        for found in QUOTED_SUBSTITUTION.findall(quoted):
            if found:
                yield found.removeprefix("$")[1:-1]


def _runs_sudo(argument):
    """Whether a RUN argument calls sudo, in shell or JSON form."""
    text = argument[RUN_FLAGS.match(argument).end():]
    if text.startswith("["):
        try:
            values = json.loads(text)
        except (ValueError, RecursionError):
            values = None  # Not JSON, so Docker runs it in a shell: `[ -f x ] && sudo y`.
        if values and all(isinstance(value, str) for value in values):
            return values[0].rsplit("/", 1)[-1] == "sudo"
    return _shell_runs_sudo(text)


def _shell_runs_sudo(text):
    """Whether a shell command line calls sudo.

    Only a word in command position counts: `apt-get install sudo` is not a call.
    """
    expects_command = True
    redirect_target = False
    # After a substitution closes, `install $(cat list) sudo` is still listing arguments.
    outer = []
    for token in SHELL_TOKEN.finditer(text):
        value = token.group()
        if token.lastgroup == "redirect":
            redirect_target = True
        elif token.lastgroup == "operator":
            redirect_target = False
            if value == ")" or (value == "`" and outer and outer[-1][0] == "`"):
                expects_command = outer.pop()[1] if outer else True
            else:
                if value in "(`":
                    outer.append((value, expects_command))
                expects_command = True
        elif value.startswith("#"):
            return False
        elif any(_shell_runs_sudo(command) for command in _quoted_substitutions(value)):
            return True
        elif redirect_target:
            redirect_target = False
        elif expects_command and value not in COMMAND_PREFIXES and not SHELL_ASSIGNMENT.match(value):
            if value.strip("'\"").rsplit("/", 1)[-1] == "sudo":
                return True
            expects_command = False
    return False


def _finding(rule, path, line, observed):
    severity, cwe, guidance = RULES[rule]
    return {"rule": rule, "severity": severity, "cwe": cwe, "path": path, "line": line,
            "observed": observed[:160], "guidance": guidance}


def _check_from(findings, path, stage, aliases, image_digests):
    image = stage["image"]
    if not image or "$" in image or _is_stage_reference(image, aliases):
        return
    if "@sha256:" in image:
        return
    reference = image.rsplit("/", 1)[-1]
    tag = reference.rsplit(":", 1)[1] if ":" in reference else None
    if tag is None or tag.lower() == "latest":
        findings.append(_finding("unpinned-base-image", path, stage["line"], image))
    elif image_digests:
        findings.append(_finding("base-image-digest", path, stage["line"], image))


def _check_user(findings, path, stage):
    user = None
    for instruction, argument, line in stage["instructions"]:
        if instruction == "USER":
            user = argument.strip()
            user_line = line
    if user is None:
        findings.append(_finding("root-user", path, stage["line"], "unset"))
        return
    name = user.split(":", 1)[0].strip().lower()
    if name in ROOT_USERS or (name.isdigit() and int(name) == 0):
        findings.append(_finding("root-user", path, user_line, user))


def analyze(raw, path=None, *, image_digests=False, as_of=None):
    """Check one Dockerfile's final stage."""
    if len(raw) > MAX_BYTES:
        raise ValueError(f"Input exceeds {MAX_BYTES} bytes")
    text = raw.decode("utf-8", "replace")
    stages = []
    aliases = set()
    final = None
    for instruction, argument, line, _ in _instructions(text):
        if instruction == "FROM":
            image, alias = _from_target(argument)
            final = {"image": image, "line": line, "instructions": []}
            stages.append(final)
            if alias:
                aliases.add(alias.lower())
        elif final is not None:
            final["instructions"].append((instruction, argument, line))
    findings = []
    if final is not None:
        _check_from(findings, path, final, aliases, image_digests)
        _check_eol(findings, path, final, as_of)
        _check_user(findings, path, final)
        for instruction, argument, line in final["instructions"]:
            if instruction == "ADD":
                source = _add_source(argument)
                if source and REMOTE_URL.match(source):
                    findings.append(_finding("remote-add", path, line, source))
            elif instruction == "RUN":
                match = SHELL_PIPE.search(_unquoted(argument))
                if match:
                    findings.append(_finding("curl-pipe-shell", path, line, argument[match.start():match.end()]))
                if _runs_sudo(argument):
                    # The arguments can hold a password, so they stay out of the report.
                    findings.append(_finding("sudo-in-run", path, line, "sudo"))
    if len(findings) > MAX_FINDINGS:
        raise ValueError("Too many findings for one Dockerfile")
    findings.sort(key=lambda row: (row["line"], row["rule"]))
    by_rule = {}
    for row in findings:
        by_rule[row["rule"]] = by_rule.get(row["rule"], 0) + 1
    return {"schema": SCHEMA, "state": "needs-review", "path": path,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "stages": len(stages), "final_stage": final["image"] if final else None,
            "image_digests": image_digests, "by_rule": dict(sorted(by_rule.items())),
            "findings": findings,
            "basis": "Static review of the final build stage. Earlier stages are not checked, build "
                     "arguments are not expanded, quoted text, include files and heredocs are not followed, "
                     "and no image is built or run: each row names a declaration a reviewer must confirm."}


def _dockerfile_name(name):
    lowered = name.lower()
    return lowered == "dockerfile" or lowered.startswith("dockerfile.") or lowered.endswith(".dockerfile")


def audit_directory(scope, *, max_files=MAX_FILES, image_digests=False, as_of=None):
    """Review every Dockerfile under a scoped directory without following symbolic links."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    skipped = {"too-large": 0, "unreadable": 0, "symlink": 0, "binary": 0,
               "unsupported-path": 0, "limit-reached": 0}
    files_scanned = 0
    findings = []
    entries = []
    files = []
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        kept = []
        for dirname in sorted(dirnames):
            candidate = current_path / dirname
            if dirname in SKIP_DIRS:
                continue
            if is_link(candidate):
                skipped["symlink"] += 1
                continue
            kept.append(dirname)
        dirnames[:] = kept
        for filename in sorted(filenames):
            if not _dockerfile_name(filename):
                continue
            file_path = current_path / filename
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            rel = relative_location(file_path.relative_to(root).as_posix())
            if rel is None:
                skipped["unsupported-path"] += 1
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if file_path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue
            if b"\x00" in raw:
                skipped["binary"] += 1
                continue
            files_scanned += 1
            report = analyze(raw, rel, image_digests=image_digests, as_of=as_of)
            entries.append(f"{rel}:{report['source_sha256']}")
            findings.extend(report["findings"])
            if report["findings"]:
                files.append({"path": rel, "final_stage": report["final_stage"],
                              "stages": report["stages"], "findings": report["findings"]})
    if len(findings) > MAX_FINDINGS:
        raise ValueError("Too many findings across the directory; narrow the scope")
    by_rule = {}
    for row in findings:
        by_rule[row["rule"]] = by_rule.get(row["rule"], 0) + 1
    limit_reached = skipped["limit-reached"]
    return {
        "schema": DIR_SCHEMA, "state": "needs-review",
        "complete": not limit_reached,
        "limits_reached": ["files"] if limit_reached else [],
        "image_digests": image_digests,
        "manifest_sha256": hashlib.sha256("\n".join(entries).encode()).hexdigest(),
        "files_scanned": files_scanned,
        "files_with_findings": len(files),
        "files_skipped": {key: value for key, value in skipped.items() if value},
        "by_rule": dict(sorted(by_rule.items())),
        "findings": findings,
        "files": files,
        "basis": "Static review of the final stage of every Dockerfile in the scope. Earlier stages, "
                 "build arguments, include files and heredocs are not resolved, and no image is built "
                 "or run: each row names a declaration a reviewer must confirm.",
    }
