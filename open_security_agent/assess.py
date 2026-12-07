"""Build a static assessment and compare it with a later revision.

Finding IDs survive line-number changes. File hashes let the comparison
distinguish a changed file from a finding that disappeared on a second scan.
"""
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path

from . import (__version__, crypto_inventory, discover, finding, github_actions, manifests, route_audit,
               sigma_check, skill_audit, taint_slice)
from .inputs import is_link, read_bounded, read_scoped

SCHEMA = "open-security-agent/assessment@1"
COMPARE_SCHEMA = "open-security-agent/assessment-comparison@1"
SEVERITIES = ("critical", "high", "medium", "low", "unrated", "info")
MAX_MANIFEST_FILES = 20000
SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs",
    ".c", ".cc", ".cpp", ".h", ".swift", ".scala", ".yml", ".yaml", ".json", ".toml", ".tf", ".hcl", ".xml",
    ".properties", ".conf", ".ini", ".env", ".pem", ".crt", ".key", ".pub", ".sh", ".ps1", ".sql", ".html",
    ".md", ".mdc", ".dockerfile", "",
})
MISUSE_SEVERITY = {
    "private-key-material": "high", "tls-verification-disabled": "high", "jwt-none-algorithm": "high",
    "jwt-mixed-algorithms": "high", "weak-key-size": "medium", "weak-public-key": "medium",
}
SCANNERS = ("checkov", "gitleaks", "kubescape", "nuclei", "osv", "trivy")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _file_manifest(root):
    """Relative path -> SHA-256 for the source and configuration files under the scope."""
    files = {}
    truncated = False
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for name in sorted(filenames):
            path = current_path / name
            if is_link(path) or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            if len(files) >= MAX_MANIFEST_FILES:
                truncated = True
                break
            try:
                content = read_scoped(root, path.relative_to(root).as_posix(), limit=8 * 1024 * 1024)
                files[rel] = hashlib.sha256(content).hexdigest()
            except (OSError, ValueError):
                continue
        if truncated:
            break
    return files, truncated


class _Collector:
    def __init__(self):
        self.findings = []
        self.seen = {}

    def add(self, analyzer, category, severity, key, *, cwe=None, path=None, line=None, title_detail=None, detail=None, extra=None):
        base = "|".join(str(part) for part in (analyzer, category, *key))
        ordinal = self.seen.get(base, 0)
        self.seen[base] = ordinal + 1
        item = {
            "id": hashlib.sha256(f"{base}|{ordinal}".encode("utf-8")).hexdigest()[:20],
            "analyzer": analyzer,
            "category": category,
            "severity": severity if severity in SEVERITIES else "unrated",
            "cwe": cwe,
            "path": path,
            "line": line,
            "subject": title_detail,
            "detail": detail,
        }
        if extra:
            item.update(extra)
        self.findings.append(item)


def _taint(collector, report):
    for f in report["findings"]:
        severity = {"high": "high", "medium": "medium"}.get(f["severity"], "low")
        chain = " → ".join(f["chain"]) if f["chain"] else None
        collector.add(
            "taint-slice", f["category"], severity,
            (f["sink"]["path"], f["source"]["path"], f["source"]["kind"], tuple(f["chain"])),
            cwe=f["cwe"], path=f["sink"]["path"], line=f["sink"]["line"],
            title_detail=None,
            detail={"source": f"{f['source']['path']}:{f['source']['line']}", "chain": chain,
                    "sanitizers": f["sanitizers"], "sanitized": f["sanitized"]})


def _routes(collector, report):
    for f in report["findings"]:
        category = "missing-auth-guard" if f["signal"] == "missing-neighbor-guard" else "guard-from-global-middleware"
        sibling = f.get("guarded_sibling") or {}
        collector.add(
            "route-audit", category, f["severity"], (f["method"], f["path"], f["file"]),
            cwe=f["cwe"], path=f["file"], line=f["line"], title_detail=f"{f['method']} {f['path']}",
            detail={"guarded_sibling": f"{sibling.get('method', '')} {sibling.get('path', '')}".strip() or None,
                    "object_scoped": f["object_scoped"]})


def _crypto(collector, report):
    for entry in report["files"]:
        path = entry["path"]
        for signal in entry.get("misuse_signals", []):
            if "signal" not in signal:
                continue
            collector.add(
                "crypto-inventory", signal["signal"], MISUSE_SEVERITY.get(signal["signal"], "medium"),
                (path, signal.get("key") or signal.get("bits") or ""), cwe=signal.get("cwe"), path=path,
                line=signal.get("line"), title_detail=signal["signal"],
                detail={"bits": signal.get("bits")} if signal.get("bits") else None)
        grouped = {}
        for cand in entry.get("candidates", []):
            if cand.get("in_comment") or cand["class"] not in ("classically-weak", "quantum-vulnerable", "pre-standard-post-quantum"):
                continue
            grouped.setdefault((cand["class"], cand["algorithm"]), []).append(cand["line"])
        for (klass, algorithm), lines in sorted(grouped.items()):
            category = {"classically-weak": "weak-algorithm", "quantum-vulnerable": "post-quantum-migration",
                        "pre-standard-post-quantum": "pre-standard-pqc"}[klass]
            severity = {"weak-algorithm": "low", "post-quantum-migration": "info", "pre-standard-pqc": "low"}[category]
            collector.add(
                "crypto-inventory", category, severity, (path, algorithm),
                cwe="CWE-327", path=path, line=lines[0], title_detail=algorithm,
                detail={"occurrences": len(lines)})


def _manifests(collector, report):
    for obj in report["objects"]:
        for row in obj["review"]:
            collector.add(
                "review-manifests", "kubernetes-misconfiguration", "medium",
                (obj["path"], obj["resource"], row["rule"], row["at"]),
                path=obj["path"], line=None, title_detail=f"{row['rule']} {obj['resource']}",
                detail={"rule": row["rule"], "field": row["at"], "observed": row.get("observed"),
                        "guidance": row.get("guidance")})


def _workflows(collector, report):
    for f in report["findings"]:
        collector.add(
            "github-actions", "unpinned-action", f["severity"], (f["path"], f["pointer"]),
            cwe=f["cwe"], path=f["path"], line=f["line"], title_detail=f["observed"],
            detail={"pointer": f["pointer"], "guidance": f["guidance"]})


def _skills(collector, report):
    for f in report["findings"]:
        collector.add(
            "skill-audit", "agent-skill-supply-chain", f["severity"], (f["path"], f["signal"]),
            cwe=f["cwe"], path=f["path"], line=f["line"], title_detail=None,
            detail={"signal": f["signal"], "guidance": f["guidance"]})


def _sigma(collector, report):
    for rule in report.get("rules", []):
        for check in rule["checks"]:
            if check["state"] == "pass":
                continue
            collector.add(
                "sigma-check", "detection-rule-quality", "low", (rule["path"], rule.get("rule_id"), check["rule"]),
                path=rule["path"], line=None, title_detail=f"{check['rule']} {rule.get('rule_id') or ''}".strip(),
                detail={"check": check["rule"], "guidance": check["guidance"]})


def _scanner(collector, tool, report):
    for f in report["findings"]:
        collector.add(
            f"scan:{tool}", f"scanner-{tool}", "unrated", (f.get("rule"), f.get("path"), f.get("component")),
            path=f.get("path"), line=f.get("line"), title_detail=f.get("rule"),
            detail={"rule": f.get("rule"), "component": f.get("component") or None})


def assess(scope, *, name=None, revision=None, scanner_exports=(), action_pins=False):
    """Run the static analyzers on `scope` and return one normalized assessment."""
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    collector = _Collector()
    analyzers = []

    def record(analyzer, report, files_key="files_scanned"):
        analyzers.append({"analyzer": analyzer, "files_scanned": report.get(files_key),
                          "complete": bool(report.get("complete", True))})

    profile = discover.discover_repository(root)
    record("discover", profile)
    routes = route_audit.audit_routes(root)
    record("route-audit", routes)
    _routes(collector, routes)
    taint = taint_slice.slice_repository(root)
    record("taint-slice", taint)
    _taint(collector, taint)
    crypto = crypto_inventory.inventory_directory(root, production_only=True)
    record("crypto-inventory", crypto)
    _crypto(collector, crypto)
    k8s = manifests.review_directory(root)
    record("review-manifests", k8s, "files_read")
    _manifests(collector, k8s)
    if action_pins:
        workflows = github_actions.audit_workflows(root)
        record("github-actions", workflows)
        _workflows(collector, workflows)
    agent_paths = _agent_config_paths(root)
    skills = skill_audit.audit_skills_directory(root, only=agent_paths) if agent_paths else None
    if skills is not None:
        record("skill-audit", skills)
        _skills(collector, skills)
    sigma = sigma_check.validate_sigma_directory(root)
    if sigma["rules_checked"]:
        # Other YAML in an application (CI files, templates) is not a Sigma rule; only the file limit makes it incomplete.
        sigma = dict(sigma, complete="limit-reached" not in sigma.get("files_skipped", {}))
        record("sigma-check", sigma, "rules_checked")
        _sigma(collector, sigma)
    for tool, raw in scanner_exports:
        if tool not in SCANNERS:
            raise ValueError(f"Unsupported scanner export: {tool}")
        report = finding.scan(tool, raw)
        analyzers.append({"analyzer": f"scan:{tool}", "files_scanned": None, "complete": True,
                          "input_sha256": report["input_sha256"]})
        _scanner(collector, tool, report)

    files, manifest_truncated = _file_manifest(root)
    severity_order = {s: i for i, s in enumerate(SEVERITIES)}
    collector.findings.sort(key=lambda f: (severity_order[f["severity"]], f["category"], f["path"] or "", f["line"] or 0))
    return {
        "schema": SCHEMA,
        "tool_version": __version__,
        "target": {"name": name or root.resolve().name, "revision": revision, "stacks": profile["stacks"]},
        "generated_at": _now(),
        "analyzers": analyzers,
        "complete": all(a["complete"] for a in analyzers) and not manifest_truncated,
        "files": files,
        "summary": summarize(collector.findings),
        "findings": collector.findings,
        "basis": "Static analysis of the declared directory. Findings are review candidates with a location; "
                 "they do not prove that an attack succeeds against a running system.",
    }


AGENT_DIRS = (".agents", ".ai", ".claude", ".claude-plugin", ".codeium", ".codex", ".continue", ".cursor", ".cursor-plugin",
              ".gemini", ".junie", ".windsurf", ".github/instructions", ".github/prompts", "skills")
AGENT_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "mcp.json", ".mcp.json",
               "plugin.json", "gemini-extension.json", ".github/copilot-instructions.md")


def _agent_config_paths(root):
    """Agent skills, rules and MCP configuration in the repository: the only places skill-audit reads."""
    return tuple(p for p in AGENT_DIRS if (root / p).is_dir()) + tuple(p for p in AGENT_FILES if (root / p).is_file())


def summarize(findings):
    by_severity = {s: 0 for s in SEVERITIES}
    by_category, by_analyzer, by_file = {}, {}, {}
    for f in findings:
        by_severity[f["severity"]] += 1
        by_category[f["category"]] = by_category.get(f["category"], 0) + 1
        by_analyzer[f["analyzer"]] = by_analyzer.get(f["analyzer"], 0) + 1
        if f["path"] and f["severity"] != "info":
            by_file[f["path"]] = by_file.get(f["path"], 0) + 1
    actionable = sum(v for k, v in by_severity.items() if k != "info")
    return {
        "total": len(findings),
        "actionable": actionable,
        "by_severity": by_severity,
        "by_category": dict(sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_analyzer": dict(sorted(by_analyzer.items())),
        "files_with_findings": len(by_file),
        "top_files": [{"path": p, "count": c} for p, c in sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
    }


def load(path):
    data = finding.object_at(finding.parse(read_bounded(path, limit=64 * 1024 * 1024)))
    if data.get("schema") != SCHEMA:
        raise ValueError(f"Expected {SCHEMA}")
    return data


def compare(before, after):
    """Match finding IDs across runs and check the file evidence for each closure."""
    for label, data in (("before", before), ("after", after)):
        if data.get("schema") != SCHEMA:
            raise ValueError(f"{label}: expected {SCHEMA}")
    after_ids = {f["id"] for f in after["findings"]}
    before_ids = {f["id"] for f in before["findings"]}
    before_files, after_files = before.get("files", {}), after.get("files", {})
    warnings = []
    if before["target"]["name"] != after["target"]["name"]:
        warnings.append("target-name-differs")
    if {a["analyzer"] for a in before["analyzers"]} != {a["analyzer"] for a in after["analyzers"]}:
        warnings.append("analyzer-set-differs")
    if not before.get("complete") or not after.get("complete"):
        warnings.append("incomplete-scan")
    if before.get("tool_version") != after.get("tool_version"):
        warnings.append("tool-version-differs")
    confirmed, unverified, still_open = [], [], []
    for f in before["findings"]:
        if f["id"] in after_ids:
            still_open.append(f)
            continue
        path = f.get("path")
        if warnings:
            evidence = "comparison-limited"
        elif not path or not before_files.get(path) or not after_files.get(path):
            evidence = "missing-file-evidence"
        elif before_files[path] == after_files[path]:
            evidence = "file-unchanged"
        else:
            confirmed.append(dict(f, fix_evidence="code-changed"))
            continue
        unverified.append(dict(f, fix_evidence=evidence))
    new = [f for f in after["findings"] if f["id"] not in before_ids]

    def by_severity(items):
        counts = {s: 0 for s in SEVERITIES}
        for item in items:
            counts[item["severity"]] += 1
        return counts

    def by_category(*groups):
        table = {}
        for name, items in groups:
            for item in items:
                row = table.setdefault(item["category"], {"before": 0, "fixed": 0, "open": 0, "new": 0, "severity": item["severity"]})
                row[name] += 1
        return dict(sorted(table.items(), key=lambda kv: (-kv[1]["before"], kv[0])))

    actionable_before = sum(1 for f in before["findings"] if f["severity"] != "info")
    actionable_fixed = sum(1 for f in confirmed if f["severity"] != "info")
    changed_files = sorted(p for p in set(before_files) | set(after_files) if before_files.get(p) != after_files.get(p))
    return {
        "schema": COMPARE_SCHEMA,
        "generated_at": _now(),
        "target": after["target"],
        "before": {"generated_at": before["generated_at"], "revision": before["target"].get("revision"),
                   "total": len(before["findings"]), "actionable": actionable_before},
        "after": {"generated_at": after["generated_at"], "revision": after["target"].get("revision"),
                  "total": len(after["findings"]), "actionable": sum(1 for f in after["findings"] if f["severity"] != "info")},
        "counts": {"fixed": len(confirmed), "fixed_unverified": len(unverified),
                   "still_open": len(still_open), "new": len(new)},
        "fix_rate": round(100 * actionable_fixed / actionable_before, 1) if actionable_before and not warnings else None,
        "by_severity": {"before": by_severity(before["findings"]), "fixed": by_severity(confirmed),
                        "open": by_severity(still_open), "new": by_severity(new)},
        "by_category": by_category(("before", before["findings"]), ("fixed", confirmed), ("open", still_open), ("new", new)),
        "files_changed": len(changed_files),
        "warnings": warnings,
        "fixed": confirmed,
        "fixed_unverified": unverified,
        "still_open": still_open,
        "new": new,
        "basis": "Static closure requires comparable assessments, disappearance of the finding and different "
                 "recorded hashes for its file. The rate uses actionable baseline findings as its denominator. "
                 "Confirm behavior separately with a regression test.",
    }
