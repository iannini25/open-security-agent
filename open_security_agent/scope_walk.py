"""Directory walking shared by the analyzers: `.gitignore` aware, symlink safe.

A repository often holds local-only material next to its source: backup copies, personal agent
settings, `.env` files. Scanning them as if they were the codebase inflated one pilot's findings with
15 duplicates from a `local/backup-docs/` folder and a `settings.local.json` that git never sees.
`walk()` prunes what the repository's own `.gitignore` files (and `.git/info/exclude`) exclude. The
assessment reports those paths in a separate "local, not in git" block instead of counting them.

The matcher implements the gitignore pattern rules the tool needs (negation, directory-only patterns,
anchoring, `*`, `?`, `**`, character classes) without calling git, so it also works on an exported
tree. `respect_gitignore(False)` turns pruning off for a run, as `--include-ignored` does.
"""
import contextlib
import contextvars
import os
import re
from pathlib import Path

from .inputs import is_link

_RESPECT = contextvars.ContextVar("osa_respect_gitignore", default=True)
MAX_RULES = 5000
MAX_IGNORE_BYTES = 256 * 1024


@contextlib.contextmanager
def respect_gitignore(enabled=True):
    token = _RESPECT.set(bool(enabled))
    try:
        yield
    finally:
        _RESPECT.reset(token)


def respecting():
    return _RESPECT.get()


def _translate(pattern):
    out, i, n = [], 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(r"\[")
            else:
                body = pattern[i + 1:j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = j + 1
                continue
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _rules_from(text, base):
    """Compiled (regex, negate, dir_only) rules of one ignore file whose directory is `base` (repo-relative)."""
    rules = []
    prefix = re.escape(base + "/") if base else ""
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        if not line.endswith("\\ "):
            line = line.rstrip(" ")
        negate = line.startswith("!")
        if negate:
            line = line[1:]
        elif line.startswith("\\!") or line.startswith("\\#"):
            line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/")
        if not line:
            continue
        anchored = "/" in line
        line = line.lstrip("/")
        body = _translate(line)
        regex = "^" + prefix + ("" if anchored else "(?:.*/)?") + body + "$"
        try:
            rules.append((re.compile(regex), negate, dir_only))
        except re.error:
            continue
        if len(rules) >= MAX_RULES:
            break
    return rules


def _read(path):
    try:
        if is_link(path) or not path.is_file() or path.stat().st_size > MAX_IGNORE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


class GitIgnore:
    """Answers "does git ignore this path?" for paths under `root`, honouring parent ignore files."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.repo = self._find_repo(self.root)
        self._cache = {}
        base_rules = []
        if self.repo is not None:
            base_rules.extend(_rules_from(_read(self.repo / ".git" / "info" / "exclude"), ""))
        self._base = base_rules

    @staticmethod
    def _find_repo(start):
        for candidate in (start, *start.parents):
            if (candidate / ".git").exists():
                return candidate
        return None

    def _top(self):
        return self.repo if self.repo is not None else self.root

    def _rules_for_dir(self, rel_dir):
        if rel_dir not in self._cache:
            directory = self._top() / rel_dir if rel_dir else self._top()
            self._cache[rel_dir] = _rules_from(_read(directory / ".gitignore"), rel_dir)
        return self._cache[rel_dir]

    def ignored(self, path, is_dir):
        """True when git would ignore `path` (absolute, or relative to the scope root)."""
        target = Path(path)
        if not target.is_absolute():
            target = self.root / target
        try:
            rel = target.resolve().relative_to(self._top()).as_posix()
        except (ValueError, OSError):
            return False
        if rel in ("", "."):
            return False
        parts = rel.split("/")
        rules = list(self._base)
        for depth in range(len(parts)):
            rules.extend(self._rules_for_dir("/".join(parts[:depth])))
        verdict = False
        for regex, negate, dir_only in rules:
            if dir_only and not is_dir:
                continue
            if regex.match(rel):
                verdict = not negate
        return verdict


def walk(root, *, ignore=None):
    """`os.walk(root, followlinks=False)` that prunes git-ignored directories and files.

    Callers keep pruning `dirnames` in place as with `os.walk`. Pass `ignore` to reuse a matcher.
    """
    root = Path(root)
    matcher = ignore if ignore is not None else (GitIgnore(root) if respecting() else None)
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        if matcher is None:
            yield current, dirnames, filenames
            continue
        current_path = Path(current)
        dirnames[:] = [d for d in dirnames if d == ".git" or not matcher.ignored(current_path / d, True)]
        files = [f for f in filenames if not matcher.ignored(current_path / f, False)]
        yield current, dirnames, files


def local_only(root, skip_dirs=frozenset(), limit=200):
    """Paths under `root` that git ignores: the top-most ignored directory or file of each branch."""
    root = Path(root)
    matcher = GitIgnore(root)
    found, count = [], 0
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        keep = []
        for d in sorted(dirnames):
            if d == ".git" or d in skip_dirs or is_link(current_path / d):
                continue
            if matcher.ignored(current_path / d, True):
                count += 1
                if len(found) < limit:
                    found.append((current_path / d).relative_to(root).as_posix() + "/")
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            if matcher.ignored(current_path / f, False):
                count += 1
                if len(found) < limit:
                    found.append((current_path / f).relative_to(root).as_posix())
    return {"count": count, "paths": found, "truncated": count > len(found)}
