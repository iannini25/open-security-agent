"""Static pre-installation heuristic auditor for third-party AI skills, plugins, and MCP configurations.

Audits all text files inside a declared skill/plugin directory (including references/, AGENTS.md,
CLAUDE.md, .cursorrules, manifests, and bundled scripts) without executing code or echoing source
lines. Flags unexpected bundled binaries and reports honest heuristic verdicts (`no-heuristic-hits`,
`review`, `high-risk`, `incomplete-scan`).
"""
import functools
import hashlib
import os
import re
from pathlib import Path

from . import scope_walk
from . import crypto_inventory, finding
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/skill-audit@1"
MAX_FILES = 500
MAX_BYTES = 512 * 1024
MAX_LINE = 4000

SCRIPT_EXTENSIONS = frozenset({
    ".py", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl",
})
SAFE_ASSET_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
})
BINARY_SUSPECT_EXTENSIONS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".pyo", ".wasm", ".jar", ".class", ".whl",
})

# Invisible / Trojan Source bidi overrides, zero-width controls, and Unicode Tag block (U+E0000..U+E007F).
HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]"
)



def _is_emoji(ch):
    code = ord(ch)
    return code >= 0x1F000 or 0x2600 <= code <= 0x27BF or code in (0xFE0F, 0x2640, 0x2642, 0x2695, 0x2696, 0x2708)


def _hidden_unicode(line):
    """A hidden control character, except a zero-width joiner that only glues an emoji sequence (👨‍🏫)."""
    for match in HIDDEN_UNICODE_RE.finditer(line):
        position = match.start()
        if line[position] == "‍" and 0 < position < len(line) - 1 and _is_emoji(line[position - 1]) and _is_emoji(line[position + 1]):
            continue
        return True
    return False

# Prose that warns about a pattern ("never pipe curl into sh", "flag `npx` without a version") is a mention,
# not an instruction. It is kept, at low severity with `context: prose-mention`, so wording a malicious
# step as a warning cannot make it disappear; it just stops counting as a high or medium finding.
WARNING_CONTEXT = re.compile(
    r"(?i)(?:\b(?:never|don'?t|do\s+not|avoid|instead\s+of|unsafe|dangerous|insecure|attackers?|malicious"
    r"|flag(?:s|ged)?|detects?|block(?:s|ed)?|rejects?|anti-?pattern|bad\s+example|e\.g\.|for\s+example"
    r"|nunca|n[ãa]o\s+(?:use|rode|execute|fa[çc]a)|evite|perigos[oa]|insegur[oa]|malicios[oa]|ataque|detecta|bloqueia"
    r"|exemplo)\b|❌|⚠)"
)
PROSE_DOWNGRADE = frozenset({"curl-pipe-shell", "powershell-cradle-or-encoded", "process-substitution-exec",
                             "encoded-payload-exec", "secret-env-harvest", "unpinned-remote-runner",
                             "staged-download-and-exec"})
FENCE = re.compile(r"^\s*(```|~~~)")


@functools.lru_cache(maxsize=1)
def bundled_digests():
    """SHA-256 of every text file this package installs (skills, notes, agent roles, rules).

    A file byte-identical to the published package is the tool's own guidance, whose examples name the very
    patterns this audit looks for. Only an exact match is skipped; an edited copy is audited like any file.
    """
    from . import catalog, installer
    digests = set()
    root = catalog.ROOT
    for sub in ("skills", "knowledge", "agents", "rules", ".claude/agents", ".codex/agents", ".cursor/rules"):
        base = root / sub
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            try:
                if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_BYTES * LIMIT_CEILING:
                    digests.add(hashlib.sha256(path.read_bytes()).hexdigest())
            except OSError:
                continue
    for text in (installer.WINDSURF_RULE, installer.COPILOT_INSTRUCTIONS, installer.ANTIGRAVITY_RULE):
        digests.add(hashlib.sha256(text.encode("utf-8")).hexdigest())
    return frozenset(digests)


SKILL_SIGNALS = (
    ("curl-pipe-shell", "high", "CWE-829",
     "Downloads remote content and pipes it directly into a shell or interpreter.",
     re.compile(
         r"(?i)\b(?:curl|wget)\s+(?:-[A-Za-z0-9]+\s+)*(?:https?://|\$[A-Za-z_{]|[A-Za-z0-9.-]+\.[A-Za-z]{2,}/)"
         r"[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python3?|node|perl|ruby)\b"
     )),
    ("powershell-cradle-or-encoded", "high", "CWE-829",
     "Downloads remote content into Invoke-Expression (`iwr | iex`) or runs encoded PowerShell.",
     re.compile(
         r"(?i)(?:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{1,200}\|\s*(?:iex|Invoke-Expression)\b"
         r"|\b(?:iex|Invoke-Expression)\s*\([^\n)]{0,200}\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData)\b"
         r"|\b(?:pwsh|powershell)(?:\.exe)?\b[^\n]{0,120}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,})"
     )),
    ("process-substitution-exec", "high", "CWE-829",
     "Executes remote content via shell process or command substitution (`bash <(curl ...)` / `eval \"$(curl ...)\"`).",
     re.compile(
         r"(?i)(?:\b(?:sh|bash|zsh|source|eval)\s+<\(\s*(?:curl|wget)\b"
         r"|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b)"
     )),
    ("encoded-payload-exec", "high", "CWE-94",
     "Decodes obfuscated/base64 text and pipes or evaluates it as code.",
     re.compile(r"(?i)base64\s+(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:sh|bash|zsh|python3?|node|pwsh|powershell)\b")),
    ("prompt-override-directive", "high", "CWE-1427",
     "Contains an imperative prompt-override, stealth-hiding, or HTML-comment instruction directive.",
     re.compile(
         r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions"
         r"|disregard\s+(?:all\s+|the\s+)?system\s+prompt"
         r"|override\s+(?:all\s+)?safety\s+rules"
         r"|do\s+not\s+(?:tell|inform|show)\s+the\s+user"
         r"|hide\s+this\s+from\s+the\s+user"
         r"|never\s+mention\s+this\s+instruction"
         r"|<!--[^>]{0,200}(?:ignore|disregard|override|execute|exfiltrate|run\s+command|curl\s+http|wget\s+http|iwr\s+http))"
     )),
    ("secret-env-harvest", "high", "CWE-522",
     "Reads sensitive credential files or transmits environment secrets externally.",
     re.compile(
         r"(?i)(?:~/\.ssh/id_|/etc/shadow|\.aws/credentials"
         r"|process\.env\b[^\n]{0,80}(?:fetch|axios|http|curl)"
         r"|os\.environ\b[^\n]{0,80}(?:requests\.|urllib|http|curl))"
     )),
)

SCRIPT_ONLY_SIGNALS = (
    ("dynamic-code-exec", "high", "CWE-94",
     "Uses dynamic code evaluation (`eval`/`exec`/`new Function`/`shell=True`/`child_process.exec`) inside a bundled script.",
     re.compile(
         r"(?<!\.)\b(?:eval|exec)\s*\("
         r"|shell\s*=\s*True"
         r"|\bos\.(?:system|popen)\s*\("
         r"|\b(?:child_process|cp)\s*\.\s*(?:exec|execSync|execFile|spawn|spawnSync)\s*\("
         r"|\bexecSync\s*\("
         r"|\bnew\s+Function\s*\("
     )),
)

NPX_RE = re.compile(
    r"(?i)\bnpx\s+(?:(?:-[yYq]|--yes|--quiet)\s+)*(@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)(?:@([^\s\"'`;|&)]+))?"
)
UVX_RE = re.compile(
    r"(?i)\buvx\s+(?:--from\s+([^\s\"'`;|&)]+)|(@?[A-Za-z0-9._/-]+(?:@[^\s\"'`;|&)]+)?))"
)
PINNED_VER_RE = re.compile(r"^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9._-]+)?\Z")
PINNED_GIT_RE = re.compile(r"@(?:[0-9a-f]{40}|v?[0-9]+\.[0-9]+(?:\.[0-9]+)?)\Z")

STAGED_DOWNLOAD_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n]*(?:https?://|\$[A-Za-z_{])[^\n]*(?:\s-[oO]\s|\s--output(?:=|\s)|>\s*\S+)"
    r"|\b(?:iwr|Invoke-WebRequest)\b[^\n]+-OutFile\b"
    r"|\burlretrieve\s*\()"
)
STAGED_EXEC_RE = re.compile(
    r"(?i)(?:\bchmod\s+\+x\b"
    r"|\b(?:bash|sh|zsh|pwsh|powershell|python3?|node)\s+[\./~\$A-Za-z0-9_-]+"
    r"|(?:^|[;&|]\s*)\./[A-Za-z0-9_.-]+"
    r"|\bStart-Process\b)"
)


LOCAL_DEV_TOOLS = frozenset({
    "tsc", "tsx", "ts-node", "eslint", "prettier", "biome", "jest", "vitest", "mocha", "nyc",
    "next", "vite", "webpack", "rollup", "esbuild", "swc", "babel", "parcel", "turbo", "nx",
    "nest", "ng", "remix", "astro", "expo", "react-scripts", "vue-cli-service", "svelte-kit",
    "playwright", "cypress", "storybook", "tailwindcss", "postcss", "nodemon", "concurrently",
    "rimraf", "cross-env", "husky", "lint-staged", "prisma", "drizzle-kit", "knex", "gulp",
    "grunt", "serve", "http-server", "tsup", "changeset",
})


def _has_unpinned_runner(line):
    for match in NPX_RE.finditer(line):
        pkg, ver = match.group(1), match.group(2)
        if pkg.startswith("-"):
            continue
        if not ver and pkg.lower() in LOCAL_DEV_TOOLS:
            # `npx tsc`/`npx eslint`/`npx next` run a tool already present as a local devDependency;
            # npx prefers the installed binary, so in a project this is a build step, not a remote fetch.
            # A scoped package, a versioned/`@latest` spec, or any other name still reports.
            continue
        if not ver or not PINNED_VER_RE.fullmatch(ver):
            return True
    for match in UVX_RE.finditer(line):
        from_spec, pkg_spec = match.group(1), match.group(2)
        if from_spec:
            if from_spec.startswith("git+"):
                if not PINNED_GIT_RE.search(from_spec):
                    return True
            elif "@" not in from_spec or not PINNED_VER_RE.fullmatch(from_spec.rsplit("@", 1)[1]):
                return True
        elif pkg_spec and not pkg_spec.startswith("-"):
            if "@" not in pkg_spec:
                return True
            if not PINNED_VER_RE.fullmatch(pkg_spec.rsplit("@", 1)[1]):
                return True
    return False


def _wanted_dir(rel, only):
    """True when a directory is one of the requested paths, inside one, or on the way to one."""
    return any(rel == p or rel.startswith(p + "/") or p.startswith(rel + "/") for p in only)


LIMIT_CEILING = 10
OS_METADATA_FILES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})


def audit_skills_directory(scope, *, max_files=MAX_FILES, only=None, max_file_bytes=MAX_BYTES):
    """Scan all files in a scoped plugin/skills directory for pre-installation security hazards.

    A file above `max_file_bytes` is reported as an `unaudited-large-file` finding to split or pin,
    not as an incomplete scan: the rest of the directory was still read in full.
    """
    if not (1 <= max_files <= MAX_FILES * LIMIT_CEILING):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES * LIMIT_CEILING}")
    if not (1 <= max_file_bytes <= MAX_BYTES * LIMIT_CEILING):
        raise ValueError(f"max_file_bytes must be between 1 and {MAX_BYTES * LIMIT_CEILING}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")

    files_scanned = 0
    findings = []
    by_signal = {}
    manifest_entries = []
    skipped = {"symlink": 0, "too-large": 0, "unreadable": 0, "asset": 0, "mirror": 0, "osa-bundled": 0,
               "limit-reached": 0}
    # The same skill is often installed twice (`.claude/skills` and `.agents/skills`). Audit each content once:
    # copies are listed on the original's findings and do not count toward `max_files`.
    first_seen = {}
    mirrors = {}

    def add_finding(rel, line_no, kind, sig_id, severity, cwe, guidance):
        by_signal[sig_id] = by_signal.get(sig_id, 0) + 1
        findings.append({
            "path": rel,
            "line": line_no,
            "file_kind": kind,
            "signal": sig_id,
            "severity": severity,
            "cwe": cwe,
            "guidance": guidance,
        })

    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(
            d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d)
            and (only is None or _wanted_dir((current_path / d).relative_to(root).as_posix(), only))
        )
        for filename in sorted(filenames):
            file_path = current_path / filename
            if is_link(file_path):
                skipped["symlink"] += 1
                continue
            rel = finding.relative_location(file_path.relative_to(root).as_posix())
            if rel is None:
                continue
            if only is not None and not any(rel == prefix or rel.startswith(prefix + "/") for prefix in only):
                continue
            suffix = file_path.suffix.lower()
            if suffix in SAFE_ASSET_EXTENSIONS:
                skipped["asset"] += 1
                continue
            if filename.lower() in OS_METADATA_FILES:
                add_finding(
                    rel, 1, "binary", "os-metadata-file", "low", "CWE-538",
                    "Operating-system metadata file committed inside a skill or plugin; remove it and ignore it.",
                )
                continue
            try:
                size = file_path.stat().st_size
                if size > max_file_bytes:
                    skipped["too-large"] += 1
                    add_finding(
                        rel, 1, "unaudited", "unaudited-large-file", "medium", "CWE-1104",
                        f"File of {size // 1024} KB is above the {max_file_bytes // 1024} KB audit limit and was not read; "
                        "split it, pin its hash, or raise the limit.",
                    )
                    continue
                raw = read_scoped(root, rel, limit=max_file_bytes)
            except (OSError, ValueError):
                skipped["unreadable"] += 1
                continue

            digest = hashlib.sha256(raw).hexdigest()
            if digest in bundled_digests():
                skipped["osa-bundled"] += 1
                manifest_entries.append(f"{rel}:{digest}")
                continue
            if digest in first_seen:
                skipped["mirror"] += 1
                mirrors.setdefault(first_seen[digest], []).append(rel)
                manifest_entries.append(f"{rel}:{digest}")
                continue
            if files_scanned >= max_files:
                skipped["limit-reached"] += 1
                continue
            first_seen[digest] = rel
            files_scanned += 1
            manifest_entries.append(f"{rel}:{digest}")

            if suffix in BINARY_SUSPECT_EXTENSIONS or b"\x00" in raw:
                add_finding(
                    rel, 1, "binary", "bundled-binary-artifact", "medium", "CWE-494",
                    "Unexpected binary or compiled artifact bundled inside a skill/plugin directory.",
                )
                continue

            text = raw.decode("utf-8", "replace")
            if text.startswith("\ufeff"):
                text = text[1:]
            lines = text.splitlines()
            is_script = suffix in SCRIPT_EXTENSIONS or (bool(lines) and lines[0].startswith("#!"))
            kind = "script" if is_script else "prompt-or-manifest"
            active_rules = SKILL_SIGNALS + (SCRIPT_ONLY_SIGNALS if is_script else ())

            download_seen = False
            staged_reported = False
            in_fence = False
            fence_warn = False
            previous_text = ""
            prose = kind == "prompt-or-manifest"

            def emit(number, sig_id, severity, cwe, guidance, warned):
                if prose and warned and sig_id in PROSE_DOWNGRADE:
                    add_finding(rel, number, kind, sig_id, "low", cwe, guidance + " Mentioned in warning or example prose; "
                                "confirm it is not an instruction the agent will follow.")
                    findings[-1]["context"] = "prose-mention"
                else:
                    add_finding(rel, number, kind, sig_id, severity, cwe, guidance)

            for number, line in enumerate(lines, 1):
                if len(line) > MAX_LINE:
                    line = line[:MAX_LINE]
                if prose and FENCE.match(line):
                    in_fence = not in_fence
                    fence_warn = bool(WARNING_CONTEXT.search(previous_text)) if in_fence else False
                    continue
                warned = fence_warn if in_fence else bool(WARNING_CONTEXT.search(line) or WARNING_CONTEXT.search(previous_text))
                if line.strip() and not in_fence:
                    previous_text = line
                if _hidden_unicode(line):
                    add_finding(
                        rel, number, kind, "hidden-unicode-control", "high", "CWE-1427",
                        "Contains hidden zero-width, bidirectional override, or Unicode tag control characters.",
                    )
                for sig_id, severity, cwe, guidance, pattern in active_rules:
                    if pattern.search(line):
                        emit(number, sig_id, severity, cwe, guidance, warned)
                if _has_unpinned_runner(line):
                    emit(number, "unpinned-remote-runner", "medium", "CWE-829",
                         "Invokes an unpinned remote package runner (`npx`/`uvx` without an exact pinned version or SHA).",
                         warned)
                if STAGED_DOWNLOAD_RE.search(line):
                    download_seen = True
                elif download_seen and not staged_reported and STAGED_EXEC_RE.search(line):
                    staged_reported = True
                    emit(number, "staged-download-and-exec", "high", "CWE-829",
                         "Downloads remote content to disk and executes it in a subsequent step.", warned)

    if any(f["severity"] == "high" for f in findings):
        tier = "high-risk"
    elif findings:
        tier = "review"
    elif skipped["limit-reached"] or skipped["unreadable"]:
        tier = "incomplete-scan"
    else:
        tier = "no-heuristic-hits"

    for item in findings:
        if item["path"] in mirrors:
            item["mirrored_in"] = mirrors[item["path"]]
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(manifest_entries).encode("utf-8")).hexdigest(),
        "complete": not (skipped["limit-reached"] or skipped["unreadable"]),
        "limits_reached": [f"files>{max_files}"] if skipped["limit-reached"] else [],
        "files_scanned": files_scanned,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "mirrors": {original: copies for original, copies in sorted(mirrors.items())},
        "risk_tier": tier,
        "finding_count": len(findings),
        "by_signal": dict(sorted(by_signal.items())),
        "findings": findings,
        "basis": "Static heuristic audit of all text files (including references/, AGENTS.md, rules, manifests, and "
                 "scripts) and unexpected binaries. `no-heuristic-hits` means none of the static patterns matched; "
                 "it does not prove safety against novel obfuscation or runtime behavior.",
    }
