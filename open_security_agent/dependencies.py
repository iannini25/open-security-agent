"""Match the exact versions in a repository's lockfiles against an OSV export, without a network call.

The operator downloads the export OSV publishes for each ecosystem (`<ecosystem>/all.zip`) and names it
with `assess --osv-db`. Each match is a candidate: the version is recorded in a lockfile and an advisory
covers it, which does not show that the vulnerable code is reached. Only the advisory ID, its rating, the
affected range and the fixed version are kept, never the advisory's text.
"""
import json
import re
import tomllib
import zipfile
import zlib
from pathlib import Path

from . import finding, scope_walk
from .crypto_inventory import SKIP_DIRS
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/dependencies@1"
MAX_BYTES = 8 * 1024 * 1024
MAX_FILES = 2000
MAX_PACKAGES = 200_000
MAX_FINDINGS = 5000
MAX_ADVISORIES = 2_000_000
MAX_ADVISORY_BYTES = 16 * 1024 * 1024
GUIDANCE = {
    "upgrade": "Upgrade {name} to {fixed} or later and regenerate the lockfile.",
    "no-fix": "The advisory names no fixed version of {name}. Check whether the affected code is used, or replace the package.",
    "malicious": "This release of {name} is reported as malicious. Remove it and treat machines that installed it as compromised.",
}
SEVERITY = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
REQUIREMENTS = re.compile(r"(?i)^requirements[\w.-]*\.txt$")
# These read lines whose whitespace runs are already one space, so a long run cannot make them backtrack.
PIN = re.compile(r"([A-Za-z0-9][\w.-]*) ?(?:\[[^\]]*\])? ?={2,3} ?([^\s;,#*\\]+) ?(?:$|[;#\\]|--)")
GO_MODULE = re.compile(r"(?:require )?([^\s()]+) (v[^\s()]+)$")
GO_REPLACE = re.compile(r"(?:replace )?([^\s()]+)(?: (v\S+))? => (\S+)(?: (v\S+))?$")
PNPM_KEY = re.compile(r"""  ['"]?/?((?:@[^/@\s]+/)?[^/@\s:]+)[@/]([^('":\s]+)""")
NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._~/+-]{0,255}")
SEMVER = re.compile(r"v?(\d{1,20})(?:\.(\d{1,20}))?(?:\.(\d{1,20}))?(?:-([0-9A-Za-z.-]{1,256}))?(?:\+[0-9A-Za-z.-]{1,256})?")
PEP440 = re.compile(
    r"v?(?:(\d{1,9})!)?(\d{1,20}(?:\.\d{1,20}){0,20})"
    r"(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d{0,20}))?"
    r"(?:-(\d{1,20})|[-_.]?(post|rev|r)[-_.]?(\d{0,20}))?"
    r"(?:[-_.]?(dev)[-_.]?(\d{0,20}))?(?:\+[a-z0-9._-]{1,256})?")


def semver_key(version):
    """Sort key in SemVer precedence, or None. Build metadata such as Go's `+incompatible` is ignored."""
    match = SEMVER.fullmatch(version)
    if not match:
        return None
    pre = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in (match[4] or "").split("."))
    return tuple(int(match[i] or 0) for i in (1, 2, 3)), match[4] is None, pre


def pep440_key(version):
    """Sort key in PEP 440 order, or None. A local label (`2.0+cu118`) compares as its public version."""
    match = PEP440.fullmatch(version.lower())
    if not match:
        return None
    epoch, release, pre, pre_n, post_n, post, post_m, dev, dev_n = match.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    is_post = post is not None or post_n is not None
    stage = {"a": 0, "alpha": 0, "b": 1, "beta": 1}.get(pre, 2) if pre else (-1 if dev and not is_post else 3)
    return (int(epoch or 0), tuple(numbers), stage, int(pre_n or 0),
            int(post_n or post_m or 0) if is_post else -1, not dev, int(dev_n or 0))


def _python_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


# Ecosystem -> (version key, name normalization).
ECOSYSTEMS = {"PyPI": (pep440_key, _python_name), "npm": (semver_key, str), "Go": (semver_key, str),
              "crates.io": (semver_key, str)}


def _requirements(text):
    for number, line in enumerate(text.splitlines(), 1):
        line = " ".join(line.split())
        if not line or line.startswith(("#", "-")):  # comments, options and the --hash lines of a pin
            continue
        match = PIN.match(line)
        yield (match[1], match[2], number) if match else (None, None, number)


def _toml_packages(text):
    for package in tomllib.loads(text).get("package") or []:
        yield package["name"], package.get("version"), package.get("source") or {}


def _python_lock(text):
    """poetry.lock and uv.lock. The project itself and git, URL or path packages have no registry version."""
    for name, version, source in _toml_packages(text):
        if not source or "registry" in source or source.get("type") == "legacy":  # legacy: a private index
            yield name, version, None


def _cargo_lock(text):
    for name, version, source in _toml_packages(text):
        if source and source.startswith(("registry+", "sparse+")):  # no source: a workspace member
            yield name, version, None


def _package_lock(text):
    data = finding.object_at(finding.parse(text.encode("utf-8")))
    if "packages" in data:
        rows = [(entry.get("name") or path.rpartition("node_modules/")[2], entry)
                for path, entry in data["packages"].items() if "node_modules/" in path and not entry.get("link")]
    else:
        rows, stack = [], [data]
        while stack:
            for name, entry in (stack.pop().get("dependencies") or {}).items():
                rows.append((name, entry))
                stack.append(entry)
    for name, entry in rows:
        version = entry.get("version") or ""
        if version.startswith("npm:"):  # lockfile v1 alias: npm:real-name@1.2.3
            name, _, version = version[4:].rpartition("@")
        if not str(entry.get("resolved") or version).startswith(("git", "file:")):
            yield name, version, None


def _pnpm_lock(text):
    inside = False
    for number, line in enumerate(text.splitlines(), 1):
        if line[:1].strip():
            inside = line.startswith("packages:")
        elif inside and line[2:3].strip():
            match = PNPM_KEY.match(line)
            # Lockfile v5 appends the peers: /name/1.0.0_react@18
            yield (match[1], match[2].split("_")[0], number) if match else (None, None, number)


def _go_mod(text):
    """Required modules after `replace`. A module replaced by a local path has no published version."""
    required, replaced, block = [], {}, ""
    for number, line in enumerate(text.splitlines(), 1):
        line = " ".join(line.split("//")[0].split())
        if line.endswith("("):
            block = line[:-1].strip()
        elif line == ")":
            block = ""
        elif (block or line.split(" ")[0]) == "require" and (match := GO_MODULE.match(line)):
            required.append((match[1], match[2], number))
        elif (block or line.split(" ")[0]) == "replace" and (match := GO_REPLACE.match(line)):
            replaced[match[1], match[2]] = (match[3], match[4])
    for name, version, number in required:
        target = replaced.get((name, version)) or replaced.get((name, None)) or (name, version)
        if target[1]:
            yield target[0], target[1].removeprefix("v"), number


READERS = {"poetry.lock": ("PyPI", _python_lock), "uv.lock": ("PyPI", _python_lock),
           "package-lock.json": ("npm", _package_lock), "npm-shrinkwrap.json": ("npm", _package_lock),
           "pnpm-lock.yaml": ("npm", _pnpm_lock), "go.mod": ("Go", _go_mod), "Cargo.lock": ("crates.io", _cargo_lock)}
# Known lockfiles this module cannot read yet. A run that meets one says so instead of looking clean.
UNSUPPORTED = frozenset({"yarn.lock", "bun.lock", "bun.lockb", "Pipfile.lock", "pdm.lock", "composer.lock",
                         "Gemfile.lock", "gradle.lockfile", "packages.lock.json"})


def reader(filename):
    """(ecosystem, parser) for a lockfile this module reads, or None."""
    return READERS.get(filename) or (("PyPI", _requirements) if REQUIREMENTS.match(filename) else None)


def _advisories(databases, wanted, ecosystems, limits):
    """{(ecosystem, name): [(advisory, affected entry)]} for the wanted packages. Adds the ecosystems seen."""
    found, unreadable = {}, 0
    for database in databases:
        try:
            with zipfile.ZipFile(database) as archive:
                members = [m for m in archive.infolist() if m.filename.endswith(".json")]
                if len(members) > MAX_ADVISORIES:
                    raise ValueError(f"The OSV export holds more than {MAX_ADVISORIES} advisories")
                for member in members:
                    if member.file_size > MAX_ADVISORY_BYTES:
                        unreadable += 1
                        continue
                    try:
                        with archive.open(member) as source:
                            advisory = json.loads(source.read(MAX_ADVISORY_BYTES))
                        finding.token(advisory["id"])
                        for affected in advisory.get("affected") or []:
                            package = affected.get("package") or {}
                            ecosystem = package.get("ecosystem")
                            if ecosystem not in ECOSYSTEMS:
                                continue
                            ecosystems.add(ecosystem)
                            key = ecosystem, ECOSYSTEMS[ecosystem][1](package["name"])
                            if key in wanted and not advisory.get("withdrawn"):
                                found.setdefault(key, []).append((advisory, affected))
                    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                        unreadable += 1
        except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError) as e:
            raise ValueError(f"--osv-db expects the all.zip OSV publishes for an ecosystem: {e}") from None
    if unreadable:
        limits.add(f"unreadable-advisories:{unreadable}")
    return found


def _match(version, affected, key):
    """(affected range, fixed version) when the OSV entry covers `version`, else None.

    Follows the OSV evaluation rules: a version is affected when it is listed or falls inside a range.
    """
    at = key(version)
    listed = any(key(str(v)) == at for v in affected.get("versions") or [])
    fixes = []
    for block in affected.get("ranges") or []:
        if block.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = [(key(value), kind, value) for event in block.get("events") or [] for kind, value in event.items()]
        # "0" sorts before every version, also before a pre-release of 0.0.0 such as a Go pseudo-version.
        events = sorted((e for e in events if e[0] is not None), key=lambda e: (e[2] != "0", e[0]))
        start = None
        for where, kind, value in events:
            if kind == "introduced" and (value == "0" or at >= where):
                start = value
            elif kind == "fixed" and at >= where or kind == "last_affected" and at > where:
                start = None
        later = [(where, kind, value) for where, kind, value in events if where >= at and kind in ("fixed", "last_affected")]
        fixed = next((value for _, kind, value in later if kind == "fixed"), None)
        if start is not None:
            end = {"fixed": ", <", "last_affected": ", <="}[later[0][1]] + later[0][2] if later else ""
            return f">={start}{end}", fixed
        if fixed:
            fixes.append((key(fixed), fixed))
    return (f"={version}", min(fixes)[1] if fixes else None) if listed else None


def _candidates(name, version, advisories, key):
    """One row per vulnerability: records that name each other as aliases (GHSA, PYSEC, GO) are merged."""
    rows = []
    for advisory, affected in sorted(advisories, key=lambda a: (
            not a[0]["id"].startswith("MAL-"), not a[0]["id"].startswith("GHSA-"), a[0]["id"])):
        matched = _match(version, affected, key)
        if matched is None:
            continue
        ids = {advisory["id"], *(advisory.get("aliases") or [])}
        rating = (advisory.get("database_specific") or {}).get("severity")
        severity = SEVERITY.get(str(rating).lower(), "unrated")
        malicious = advisory["id"].startswith("MAL-")
        same = next((row for row in rows if row["ids"] & ids), None)
        if same:
            same["ids"] |= ids
            same["fixed"] = same["fixed"] or matched[1]
            same["severity"] = severity if same["severity"] == "unrated" else same["severity"]
            continue
        rows.append({"ids": ids, "advisory": advisory["id"], "severity": "critical" if malicious else severity,
                     "cwe": "CWE-506" if malicious else "CWE-1395", "malicious": malicious,
                     "range": matched[0], "fixed": matched[1]})
    for row in rows:
        kind = "malicious" if row["malicious"] else "upgrade" if row["fixed"] else "no-fix"
        yield {"package": name, "version": version, "advisory": row["advisory"], "severity": row["severity"],
               "rule": "malicious-package" if row["malicious"] else "vulnerable-dependency", "cwe": row["cwe"],
               "affected": row["range"], "fixed": row["fixed"],
               "guidance": GUIDANCE[kind].format(name=name, fixed=row["fixed"])}


def audit_directory(scope, databases):
    """Report the locked packages under `scope` that an advisory in the OSV exports covers."""
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    packages, skipped, limits = {}, {}, set()
    files_scanned = unresolved = 0

    def skip(reason, limit=None):
        skipped[reason] = skipped.get(reason, 0) + 1
        if limit:
            limits.add(limit)

    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            if filename in UNSUPPORTED:
                skip("unsupported-lockfile", f"unsupported-lockfile:{filename}")
                continue
            found = reader(filename)
            if not found:
                continue
            path = current_path / filename
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if is_link(path) or rel is None:
                skip("symlink" if rel else "unsupported-path", "unread-lockfiles")
                continue
            if files_scanned >= MAX_FILES or len(packages) >= MAX_PACKAGES:
                skip("limit-reached", f"lockfiles>{MAX_FILES}" if files_scanned >= MAX_FILES else f"packages>{MAX_PACKAGES}")
                continue
            ecosystem, parse = found
            key, normalize = ECOSYSTEMS[ecosystem]
            try:
                if path.stat().st_size > MAX_BYTES:
                    skip("too-large", f"lockfile-bytes>{MAX_BYTES}")
                    continue
                rows = list(parse(read_scoped(root, rel, limit=MAX_BYTES).decode("utf-8-sig")))
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                skip("unparseable", f"unparseable-lockfile:{rel}")
                continue
            files_scanned += 1
            for name, version, line in rows:
                if not (isinstance(name, str) and NAME.fullmatch(name) and isinstance(version, str) and key(version)):
                    unresolved += 1
                    continue
                packages.setdefault((rel, ecosystem, normalize(name), version), line)
    wanted, covered = {(ecosystem, name) for _, ecosystem, name, _ in packages}, set()
    advisories = _advisories(databases, wanted, covered, limits)
    # An export for the wrong ecosystem would otherwise read as a clean result.
    limits.update(f"no-advisories-for:{e}" for e in {e for e, _ in wanted} - covered)
    findings = []
    for (rel, ecosystem, name, version), line in packages.items():
        for row in _candidates(name, version, advisories.get((ecosystem, name), ()), ECOSYSTEMS[ecosystem][0]):
            if len(findings) >= MAX_FINDINGS:
                limits.add(f"findings>{MAX_FINDINGS}")
                break
            findings.append({**row, "ecosystem": ecosystem, "path": rel, "line": line})
    return {"schema": SCHEMA, "files_scanned": files_scanned, "packages_checked": len(packages),
            "unresolved": unresolved, "complete": not limits, "limits_reached": sorted(limits),
            "files_skipped": skipped, "findings": findings,
            "basis": "Exact versions in lockfiles compared with the supplied OSV export. An advisory newer than the "
                     "export is not seen, and a match does not show that the vulnerable code is reached."}
