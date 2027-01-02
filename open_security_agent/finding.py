"""Normalize scanner exports without executing scanners or reading their referenced files."""
import hashlib
import json
import re
from urllib.parse import quote

MAX_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 20_000
TOKEN = re.compile(r"[A-Za-z0-9_.:@/+~-]{1,200}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
TOOLS = {"checkov", "gitleaks", "kubescape", "npm-audit", "nuclei", "osv", "pip-audit", "semgrep", "trivy"}
# Route groups, scoped packages and generated names are common in real repositories.
PATH_PART = re.compile(r"[A-Za-z0-9_. ()\[\]@+,=~-]+")
CHECKOV_SUMMARY = {"passed", "failed", "skipped", "parsing_errors", "resource_count", "checkov_version"}


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate JSON field")
        fields[key] = value
    return fields


def parse(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Input exceeds 8 MiB")
    # A repeated key lets two readers disagree about one document, so reject it.
    return json.loads(raw, object_pairs_hook=unique_fields)


def object_at(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def array_at(value):
    if not isinstance(value, list):
        raise ValueError("Expected a JSON array")
    return value


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError("Invalid scanner identifier")
    return value


def relative_location(value, checkov=False):
    # Checkov's file_path convention uses a leading slash for scan-relative paths.
    if not isinstance(value, str) or len(value) > 512 or not value.isascii():
        return None
    if checkov and value.startswith("/") and not value.startswith("//"):
        value = value[1:]
    value = value.removeprefix("./")
    parts = value.split("/")
    if any(part in {"", ".", ".."} or not PATH_PART.fullmatch(part) for part in parts):
        return None
    return value


def located(value, checkov=False):
    """Return (relative path, surrogate) for a scanner-reported location.

    Absolute, non-ASCII or otherwise unsupported locations are not echoed back.
    They still need a stable identity, so the surrogate is a digest of the
    reported string. It never depends on the position of the entry in the export.
    """
    if not isinstance(value, str):
        return None, None
    path = relative_location(value.replace("\\", "/"), checkov)
    if path is not None:
        return path, None
    return None, "location-sha256:" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def line_number(value):
    return value if type(value) is int and 1 <= value <= 2_147_483_647 else None


def observations(tool, data):
    if tool == "gitleaks":
        for i, raw in enumerate(array_at(data)):
            item = object_at(raw)
            yield token(item.get("RuleID")), *located(item.get("File")), line_number(item.get("StartLine")), "", f"/{i}"
    elif tool == "checkov":
        reports = data if isinstance(data, list) else [data]
        for i, report in enumerate(reports):
            report = object_at(report)
            if "results" not in report and report.get("failed") == 0 and set(report) <= CHECKOV_SUMMARY:
                continue  # Checkov writes only a summary when it evaluated no resources.
            rows = object_at(report.get("results")).get("failed_checks")
            prefix = f"/{i}" if isinstance(data, list) else ""
            for j, raw in enumerate(array_at(rows)):
                item = object_at(raw)
                lines = array_at(item.get("file_line_range") or [])
                resource = item.get("resource")
                component = resource if isinstance(resource, str) and TOKEN.fullmatch(resource) else ""
                yield token(item.get("check_id")), *located(item.get("file_path"), True), line_number(lines[0]) if lines else None, component, f"{prefix}/results/failed_checks/{j}"
    elif tool == "trivy":
        results = array_at(object_at(data).get("Results", []))
        for i, raw_res in enumerate(results):
            res = object_at(raw_res)
            target = res.get("Target")
            for j, raw_v in enumerate(array_at(res.get("Vulnerabilities") or [])):
                v = object_at(raw_v)
                pkg = v.get("PkgName")
                comp = pkg if isinstance(pkg, str) and TOKEN.fullmatch(pkg) else ""
                yield token(v.get("VulnerabilityID")), *located(target), None, comp, f"/Results/{i}/Vulnerabilities/{j}"
            for j, raw_m in enumerate(array_at(res.get("Misconfigurations") or [])):
                m = object_at(raw_m)
                if str(m.get("Status", "FAIL")).upper() == "PASS":
                    continue
                cause = m.get("CauseMetadata")
                start_line = line_number(cause.get("StartLine")) if isinstance(cause, dict) else None
                res_name = cause.get("Resource") if isinstance(cause, dict) else None
                comp = res_name if isinstance(res_name, str) and TOKEN.fullmatch(res_name) else ""
                yield token(m.get("ID")), *located(target), start_line, comp, f"/Results/{i}/Misconfigurations/{j}"
    elif tool == "nuclei":
        for i, raw_item in enumerate(array_at(data)):
            item = object_at(raw_item)
            tid = item.get("template-id") or item.get("templateID")
            loc = item.get("matched-at") or item.get("host")
            kind = item.get("type")
            comp = kind if isinstance(kind, str) and TOKEN.fullmatch(kind) else ""
            yield token(tid), *located(loc), None, comp, f"/{i}"
    elif tool == "semgrep":
        # `semgrep --json`: `extra.lines` holds the matched source and is never read.
        for i, raw in enumerate(array_at(object_at(data).get("results"))):
            item = object_at(raw)
            start = object_at(item.get("start"))
            yield token(item.get("check_id")), *located(item.get("path")), line_number(start.get("line")), "", f"/results/{i}"
    elif tool == "kubescape":
        for i, raw_res in enumerate(array_at(object_at(data).get("results") or [])):
            res = object_at(raw_res)
            rid = res.get("resourceID")
            for j, raw_ctrl in enumerate(array_at(res.get("controls") or [])):
                ctrl = object_at(raw_ctrl)
                st = ctrl.get("status")
                status_val = st.get("status") if isinstance(st, dict) else st
                if str(status_val or "").lower() != "failed":
                    continue
                cid = ctrl.get("controlID") or ctrl.get("id")
                comp = rid if isinstance(rid, str) and TOKEN.fullmatch(rid) else ""
                yield token(cid), *located(rid), None, comp, f"/results/{i}/controls/{j}"
    elif tool == "npm-audit":
        # `npm audit --json` (v2): only the advisory source id and package name are kept.
        # Transitive string refs, titles, URLs, severity, CWEs, ranges, nodes, effects, and
        # fixAvailable metadata are never imported or echoed.
        report = object_at(data)
        version = report.get("auditReportVersion", 2)
        if type(version) is not int or version != 2:
            raise ValueError("Unsupported npm audit report version")
        vulns = object_at(report.get("vulnerabilities"))
        for pkg_name, raw_entry in vulns.items():
            name = token(pkg_name)
            entry = object_at(raw_entry)
            if "name" in entry and entry["name"] != name:
                raise ValueError("Mismatched npm vulnerability package name")
            ptr_name = name.replace("~", "~0").replace("/", "~1")
            for j, raw_via in enumerate(array_at(entry.get("via"))):
                if isinstance(raw_via, str):
                    if not raw_via:
                        raise ValueError("Invalid transitive npm dependency reference")
                    continue
                adv = object_at(raw_via)
                raw_source = adv.get("source")
                advisory = (
                    token(str(raw_source))
                    if type(raw_source) is int and raw_source >= 0
                    else token(raw_source)
                )
                yield advisory, None, None, None, f"npm:{name}", f"/vulnerabilities/{ptr_name}/via/{j}"
    elif tool == "pip-audit":
        # `pip-audit -f json`: only the advisory id and package name are kept. The version and
        # skip_reason types are checked but their text is never echoed; fix versions, aliases,
        # descriptions, the fixes list and all other fields are ignored.
        for i, raw_dep in enumerate(array_at(object_at(data).get("dependencies"))):
            dep = object_at(raw_dep)
            name = token(dep.get("name"))
            if "skip_reason" in dep:
                # A skipped dependency is left out on purpose; the reason type is checked but
                # its text is never echoed.
                if not isinstance(dep["skip_reason"], str) or "version" in dep or "vulns" in dep:
                    raise ValueError("Malformed skipped dependency")
                continue
            # The public formatter always emits a version for a resolved dependency, so a
            # missing, empty, or non-string version is malformed, never a valid clean entry.
            # Any nonempty string is accepted without a regex (PEP 440 versions include
            # epochs); the text is never echoed and is not part of the finding identity.
            version = dep.get("version")
            if not isinstance(version, str) or not version:
                raise ValueError("Invalid dependency version")
            for j, raw_vuln in enumerate(array_at(dep.get("vulns"))):
                vuln = object_at(raw_vuln)
                # The component matches the OSV-Scanner PyPI convention; there is no source location.
                yield token(vuln.get("id")), None, None, None, f"PyPI:{name}", f"/dependencies/{i}/vulns/{j}"
    else:
        for i, raw in enumerate(array_at(object_at(data).get("results"))):
            result = object_at(raw)
            path, surrogate = located(object_at(result.get("source", {})).get("path"))
            for j, raw_package in enumerate(array_at(result.get("packages", []))):
                package = object_at(raw_package)
                identity = object_at(package.get("package"))
                name = token(identity.get("name"))
                ecosystem = token(identity.get("ecosystem"))
                for k, vuln in enumerate(array_at(package.get("vulnerabilities", []))):
                    advisory = token(object_at(vuln).get("id"))
                    yield advisory, path, surrogate, None, f"{ecosystem}:{name}", f"/results/{i}/packages/{j}/vulnerabilities/{k}"


def scan(tool, raw):
    if not isinstance(tool, str) or tool not in TOOLS:
        raise ValueError("Unsupported report tool")
    if tool == "nuclei" and raw.lstrip().startswith(b"{"):
        if len(raw) > MAX_BYTES:
            raise ValueError("Input exceeds 8 MiB")
        data = [json.loads(line, object_pairs_hook=unique_fields)
                for line in raw.decode("utf-8").splitlines() if line.strip()]
    else:
        data = parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    findings = {}
    for count, (rule, path, surrogate, line, component, pointer) in enumerate(observations(tool, data), 1):
        if count > MAX_FINDINGS:
            raise ValueError("Too many observations")
        # The identity must survive reordering: a pointer is evidence, never identity.
        identity = (tool, rule, path, line, component, surrogate)
        finding_id = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
        row = findings.setdefault(finding_id, {"id": finding_id, "tool": tool, "rule": rule,
                                               "path": path, "line": line, "component": component,
                                               "state": "unresolved", "evidence": []})
        row["evidence"].append({"pointer": pointer, "sha256": digest})
    return {"schema": "open-security-agent/findings@1", "tool": tool,
            "input_sha256": digest, "findings": list(findings.values())}


def entries(report):
    report = object_at(report)
    if report.get("schema") != "open-security-agent/findings@1" or report.get("tool") not in tuple(TOOLS):
        raise ValueError("Expected a normalized finding report")
    digest = report.get("input_sha256")
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise ValueError("Invalid input digest")
    records = array_at(report.get("findings"))
    if len(records) > MAX_FINDINGS:
        raise ValueError("Too many findings")
    index = {}
    for row in records:
        row = object_at(row)
        key = row.get("id")
        if not isinstance(key, str) or not DIGEST.fullmatch(key) or key in index:
            raise ValueError("Invalid or duplicate finding ID")
        if row.get("state") != "unresolved" or row.get("tool") != report["tool"]:
            raise ValueError("Expected normalized scanner evidence")
        token(row.get("rule"))
        path = row.get("path")
        if path is not None and relative_location(path) != path:
            raise ValueError("Invalid finding location")
        if row.get("line") is not None and line_number(row["line"]) is None:
            raise ValueError("Invalid source line")
        if not isinstance(row.get("component"), str) or len(row["component"]) > 401:
            raise ValueError("Invalid component")
        evidence = array_at(row.get("evidence"))
        if not evidence:
            raise ValueError("Finding is missing evidence")
        for item in evidence:
            item = object_at(item)
            pointer = item.get("pointer")
            if item.get("sha256") != digest or not isinstance(pointer, str) or not re.fullmatch(r"/[A-Za-z0-9_@.~+/-]{1,220}", pointer):
                raise ValueError("Invalid evidence reference")
        index[key] = row
    return index


def verify(report, original):
    """Recompute evidence against the original report bytes, out of band from review."""
    entries(report)
    match = scan(report["tool"], original) == report
    return {"input_verified": match, "state": "unresolved",
            "basis": "exact scanner export verification; application behavior not checked"}


def compare_reports(before, after):
    old, new = entries(before), entries(after)
    if before["tool"] != after["tool"]:
        raise ValueError("Compare reports from the same scanner")
    return {"before_sha256": before["input_sha256"], "after_sha256": after["input_sha256"],
            "still_reported": sorted(old.keys() & new.keys()),
            "not_reported_after": sorted(old.keys() - new.keys()),
            "newly_reported": sorted(new.keys() - old.keys())}


def retest(before, after, finding_id, before_result, after_result):
    """Evaluate a reviewer-supplied fixture outcome; never execute an input."""
    old, new = entries(before), entries(after)
    if finding_id not in old or before["tool"] != after["tool"]:
        raise ValueError("Expected a before finding and reports from the same scanner")
    if before_result not in ("pass", "fail", "skipped") or after_result not in ("pass", "fail", "skipped"):
        raise ValueError("Unknown recorded test outcome")
    required = (before_result == "fail" and after_result == "pass"
                and before["input_sha256"] != after["input_sha256"])
    return {"finding_id": finding_id, "state": "review-ready" if required and finding_id not in new else "unresolved",
            "before_test": before_result, "after_test": after_result, "still_reported": finding_id in new,
            "before_sha256": before["input_sha256"], "after_sha256": after["input_sha256"],
            "basis": "reviewer-supplied outcomes; no test executed"}


def sarif(report):
    index = entries(report)
    results = []
    for row in index.values():
        result = {"ruleId": row["rule"], "level": "warning",
                  "message": {"text": "Scanner candidate requires security review."},
                  "partialFingerprints": {"openSecurityAgentId/v1": row["id"]},
                  "properties": {"state": row["state"], "sourceSha256": report["input_sha256"]}}
        if row.get("path"):
            location = {"artifactLocation": {"uri": quote(row["path"])}}
            if row.get("line") is not None:
                location["region"] = {"startLine": row["line"]}
            result["locations"] = [{"physicalLocation": location}]
        results.append(result)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": f"Open Security Agent / {report['tool']}"}}, "results": results}]}
