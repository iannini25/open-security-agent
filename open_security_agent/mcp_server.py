"""Expose the packaged catalog over MCP stdio. Start with the environment that has mcp installed."""
from contextlib import closing
from importlib.metadata import version
from pathlib import Path
import tempfile
from typing import Any, Literal

if version("mcp").split(".")[0] == "1":
    from mcp.server.fastmcp import FastMCP as MCPServer
else:
    from mcp.server import MCPServer

from open_security_agent import (
    agent_config as agent_configuration, assess as static_assess, assessment, authz_replay, coverage as review_coverage,
    host_evidence as host_evidence_parser, remediation,
    crypto_evidence, crypto_inventory as crypto, finding, findings_ledger, public_response,
    review, route_audit as route_auditor, sigma_check as sigma_validator, soc_fusion,
    taint_slice as taint_slicer, telemetry,
)
from open_security_agent.__main__ import database
from open_security_agent.catalog import catalog, read_article, retrieve, search
from open_security_agent.legacy_names import ARTICLES

from open_security_agent import final_report as reports

app = MCPServer("open-security-agent-knowledge")


@app.tool()
def find_notes(query: str, domain: str | None = None, limit: int = 3) -> list[dict]:
    """Return up to ten distinct notes with a bounded excerpt and source. Empty means no section matched."""
    if not (1 <= limit <= 10) or len(query) > 512:
        raise ValueError("Limit must be 1–10 and query at most 512 characters")
    with closing(database()) as db:
        return search(db, query, limit, domain)


@app.tool(structured_output=True)
def retrieve_context(query: str, domain: str | None = None, limit: int = 3) -> dict[str, Any]:
    """Return cited catalog context and distinguish exact matches, partial matches, and misses."""
    with closing(database()) as db:
        return retrieve(db, query, limit, domain)


@app.tool()
def list_domains() -> list[dict]:
    """List topic identifiers and article counts."""
    with closing(database()) as db:
        return [dict(r) for r in db.execute("SELECT domain,COUNT(*) AS notes FROM cards GROUP BY domain ORDER BY domain")]


@app.tool(structured_output=True)
def scan(tool: Literal["cargo-audit", "checkov", "gitleaks", "kubescape", "nuclei", "osv", "pip-audit", "trivy"], report_json: str,
         output: Literal["json", "sarif"] = "json") -> dict[str, Any]:
    """Normalize a supplied local scanner export as data. Does not run a scanner."""
    report = finding.scan(tool, report_json.encode("utf-8"))
    return finding.sarif(report) if output == "sarif" else report


@app.tool(structured_output=True)
def verify(report_json: str, original_json: str) -> dict[str, Any]:
    """Check normalized evidence against the original export, without executing tests."""
    return finding.verify(finding.parse(report_json.encode("utf-8")), original_json.encode("utf-8"))


@app.tool(structured_output=True)
def compare(before_json: str, after_json: str) -> dict[str, Any]:
    """Compare two normalized exports from the same scanner. Missing findings are not proof of a fix."""
    before, after = (finding.parse(value.encode("utf-8")) for value in (before_json, after_json))
    return finding.compare_reports(before, after)


@app.tool(structured_output=True)
def retest(before_json: str, after_json: str, finding_id: str,
           before_result: Literal["pass", "fail", "skipped"],
           after_result: Literal["pass", "fail", "skipped"]) -> dict[str, Any]:
    """Record reviewer-owned regression outcomes. Accepts JSON, not commands or paths."""
    before, after = (finding.parse(value.encode("utf-8")) for value in (before_json, after_json))
    return finding.retest(before, after, finding_id, before_result, after_result)


@app.tool(structured_output=True)
def retest_manifests(before_json: str, after_json: str) -> dict[str, Any]:
    """Execute built-in static policy checks over two Linux workload JSON declarations."""
    return review.retest_manifests(before_json.encode("utf-8"), after_json.encode("utf-8"))


@app.tool(structured_output=True)
def review_cluster(manifest_json: str) -> dict[str, Any]:
    """Execute built-in static checks over a Kubernetes RBAC, Service, Secret, NetworkPolicy, or List JSON manifest."""
    if len(manifest_json) > 8 * 1024 * 1024:
        raise ValueError("Manifest exceeds 8 MiB")
    return review.audit_cluster(manifest_json.encode("utf-8"))


@app.tool(structured_output=True)
def retest_cluster(before_json: str, after_json: str) -> dict[str, Any]:
    """Execute built-in static cluster policy checks over two revisions of a Kubernetes cluster manifest."""
    return review.retest_cluster_manifests(before_json.encode("utf-8"), after_json.encode("utf-8"))


@app.tool(structured_output=True)
def coverage(ledger_json: str | None = None) -> dict[str, Any]:
    """Describe supported review methods or summarize a supplied coverage ledger."""
    if ledger_json is None:
        return review_coverage.capabilities()
    return review_coverage.assess(finding.parse(ledger_json.encode("utf-8")))


@app.tool(structured_output=True)
def assessment_plan(inventory_json: str) -> dict[str, Any]:
    """Plan a read-only control review from a declared inventory. Return reference-only context."""
    with closing(database()) as db:
        return assessment.plan(db, inventory_json.encode("utf-8"))


@app.tool(structured_output=True)
def verify_assessment(inventory_json: str, artifacts_json: list[str]) -> dict[str, Any]:
    """Check supplied evidence hashes and JSON pointers without returning evidence content."""
    if len(artifacts_json) > assessment.MAX_ARTIFACTS or any(
        len(artifact) > assessment.MAX_ARTIFACT_BYTES for artifact in artifacts_json
    ):
        raise ValueError("Supply at most eight evidence documents of at most 512 KiB each")
    return assessment.verify_evidence(inventory_json.encode("utf-8"), [item.encode("utf-8") for item in artifacts_json])


@app.tool(structured_output=True)
def telemetry_summary(source: Literal["wazuh", "suricata"], export_jsonl: str) -> dict[str, Any]:
    """Summarize supplied SOC alert rows without reflecting private event content."""
    if len(export_jsonl) > telemetry.MAX_BYTES:
        raise ValueError("Telemetry input exceeds 2 MiB")
    return telemetry.summarize(source, export_jsonl.encode("utf-8"))


@app.tool(structured_output=True)
def crypto_inventory(source_text: str, output: Literal["json", "cbom"] = "json",
                     ignore_comments: bool = False) -> dict[str, Any]:
    """List cryptographic algorithm names in supplied text as review candidates, or export CycloneDX 1.7 CBOM."""
    if len(source_text) > crypto.MAX_BYTES:
        raise ValueError("Cryptographic inventory accepts at most 512 KiB of text")
    report = crypto.inventory(source_text.encode("utf-8"), ignore_comments=ignore_comments)
    return crypto.to_cbom(report) if output == "cbom" else report


@app.tool(structured_output=True)
def compare_crypto_inventory(before_json: str, after_json: str) -> dict[str, Any]:
    """Compare two crypto-inventory reports to detect PQC adoption or cryptographic regressions."""
    before, after = (finding.parse(value.encode("utf-8")) for value in (before_json, after_json))
    return crypto.compare_inventories(before, after)


@app.tool(structured_output=True)
def cbom_triage(cbom_json: str) -> dict[str, Any]:
    """Normalize and classify cryptographic-asset components from a CycloneDX CBOM JSON export."""
    if len(cbom_json) > crypto_evidence.MAX_BYTES:
        raise ValueError("CBOM input exceeds 2 MiB")
    return crypto_evidence.import_cbom(cbom_json.encode("utf-8"))


@app.tool(structured_output=True)
def handshake_evidence(source: Literal["openssl-sclient", "ssh-verbose", "testssl-json"],
                       transcript_text: str) -> dict[str, Any]:
    """Normalize an owner-captured TLS or SSH handshake transcript into PQC readiness evidence."""
    if len(transcript_text) > crypto_evidence.MAX_BYTES:
        raise ValueError("Handshake evidence exceeds 2 MiB")
    return crypto_evidence.inspect_handshake(source, transcript_text.encode("utf-8"))


@app.tool(structured_output=True)
def x509_evidence(pem_text: str) -> dict[str, Any]:
    """Inspect X.509 PEM certificates for quantum-vulnerable OIDs, weak RSA keys, and 2030/2035 horizons."""
    if len(pem_text) > crypto_evidence.MAX_PEM_BYTES:
        raise ValueError("X.509 PEM input exceeds 512 KiB")
    return crypto_evidence.inspect_x509_pem(pem_text.encode("utf-8"))


@app.tool(structured_output=True)
def final_report(ledger_json: str, artifacts_json: list[str], manifest_pair: list[str] | None = None) -> dict[str, Any]:
    """Return verified reference states, outstanding review areas and next actions."""
    if len(ledger_json) > finding.MAX_BYTES or len(artifacts_json) > assessment.MAX_ARTIFACTS or any(
        len(item) > assessment.MAX_ARTIFACT_BYTES for item in artifacts_json
    ):
        raise ValueError("Ledger or evidence documents exceed input limits")
    if manifest_pair is not None and (len(manifest_pair) != 2 or any(len(item) > finding.MAX_BYTES for item in manifest_pair)):
        raise ValueError("Supply a pair of manifests of at most 8 MiB each")
    pair = [item.encode("utf-8") for item in manifest_pair] if manifest_pair is not None else None
    return reports.assemble(ledger_json.encode("utf-8"), [item.encode("utf-8") for item in artifacts_json], pair)


@app.tool(structured_output=True)
def validate_findings(
    findings_json: str,
    artifacts_json: list[str] | None = None,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Validate review-findings@1 against declared authorization windows, source-to-sink, and disproof rules."""
    if len(findings_json) > finding.MAX_BYTES:
        raise ValueError("Findings ledger exceeds 8 MiB")
    arts = [item.encode("utf-8") for item in (artifacts_json or [])[:assessment.MAX_ARTIFACTS]]
    return findings_ledger.validate_findings(findings_json.encode("utf-8"), arts, as_of=as_of)


@app.tool(structured_output=True)
def sigma_check(rule_text: str) -> dict[str, Any]:
    """Validate a Sigma detection rule (YAML or JSON) against S01-S06 quality and performance gates."""
    if len(rule_text) > sigma_validator.MAX_BYTES:
        raise ValueError("Sigma rule exceeds 256 KiB")
    return sigma_validator.validate_sigma(rule_text.encode("utf-8"))


@app.tool(structured_output=True)
def soc_correlate(source: Literal["wazuh", "suricata", "ocsf"], export_jsonl: str) -> dict[str, Any]:
    """Fuse Wazuh, Suricata, or OCSF JSONL alerts into bounded investigation cases without echoing private fields."""
    if len(export_jsonl) > soc_fusion.MAX_BYTES:
        raise ValueError("SOC alert export exceeds 2 MiB")
    return soc_fusion.fuse_alerts(source, export_jsonl.encode("utf-8"))


@app.tool(structured_output=True)
def verify_workflow(
    ledger_json: str,
    artifacts_json: list[str] | None = None,
    expected_head_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify hash-chain consistency, optional external head anchor, approval refs, and input freshness."""
    if len(ledger_json) > finding.MAX_BYTES:
        raise ValueError("Workflow ledger exceeds 8 MiB")
    arts = [item.encode("utf-8") for item in (artifacts_json or [])[:assessment.MAX_ARTIFACTS]]
    return soc_fusion.verify_workflow_ledger(
        ledger_json.encode("utf-8"), arts, expected_head_sha256=expected_head_sha256)


def _with_temp_files(files_map: dict[str, str]):
    if not isinstance(files_map, dict) or not (1 <= len(files_map) <= 32):
        raise ValueError("Supply between 1 and 32 relative files")
    total = 0
    cleaned = {}
    for raw_rel, body in files_map.items():
        if not isinstance(raw_rel, str) or not isinstance(body, str):
            raise ValueError("File map requires relative path strings and UTF-8 source strings")
        rel = finding.relative_location(raw_rel)
        if rel is None:
            raise ValueError(f"Invalid relative path: {raw_rel}")
        total += len(body)
        if total > 512 * 1024:
            raise ValueError("Total source size exceeds 512 KiB")
        cleaned[rel] = body
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    for rel, body in cleaned.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body, encoding="utf-8")
    return temp, root


@app.tool(structured_output=True)
def route_audit(files: dict[str, str]) -> dict[str, Any]:
    """Extract a route table and report neighbour-difference authorization gaps across supplied source files."""
    temp, root = _with_temp_files(files)
    try:
        return route_auditor.audit_routes(root)
    finally:
        temp.cleanup()


@app.tool(structured_output=True)
def agent_config_review(files: dict[str, str], baseline_json: str | None = None) -> dict[str, Any]:
    """Parse supplied agent hooks, permissions and MCP server configs (e.g. `.claude/settings.json`, `.mcp.json`)
    and review them without running anything. A baseline report lists hooks and servers changed since."""
    if baseline_json is not None and len(baseline_json) > 1024 * 1024:
        raise ValueError("Baseline exceeds 1 MiB")
    baseline = finding.parse(baseline_json.encode("utf-8")) if baseline_json else None
    temp, root = _with_temp_files(files)
    try:
        return agent_configuration.audit_agent_config(root, baseline=baseline)
    finally:
        temp.cleanup()


@app.tool(structured_output=True)
def taint_slice(files: dict[str, str]) -> dict[str, Any]:
    """Trace untrusted inputs to sensitive sinks across supplied Python and JS/TS source files."""
    temp, root = _with_temp_files(files)
    try:
        return taint_slicer.slice_repository(root)
    finally:
        temp.cleanup()


@app.tool(structured_output=True)
def assess_files(files: dict[str, str], name: str = "mcp-bundle", revision: str = "HEAD") -> dict[str, Any]:
    """Run the combined static assessment across supplied source and configuration files."""
    temp, root = _with_temp_files(files)
    try:
        return static_assess.assess(root, name=name, revision=revision)
    finally:
        temp.cleanup()


@app.tool(structured_output=True)
def remediation_plan(assessment_json: str, lang: Literal["en", "pt"] = "en") -> dict[str, Any]:
    """Markdown plan to approve before fixing: every finding, scan limits, delivery targets and an approval request."""
    if len(assessment_json) > 16 * 1024 * 1024:
        raise ValueError("Assessment exceeds 16 MiB")
    data = finding.object_at(finding.parse(assessment_json.encode("utf-8")))
    if data.get("schema") != static_assess.SCHEMA:
        raise ValueError(f"Expected {static_assess.SCHEMA}")
    return {"plan_markdown": remediation.plan_markdown(data, lang),
            "delivery_targets": remediation.delivery_targets(data.get("files", {}))}


@app.tool(structured_output=True)
def host_evidence(sshd_t: str | None = None, ufw_status_verbose: str | None = None, ss_tln: str | None = None,
                  host: str | None = None) -> dict[str, Any]:
    """Parse read-only host command output (`sshd -T`, `ufw status verbose`, `ss -tlnH`) into host findings."""
    inputs = {name: text.encode("utf-8") for name, text in (("sshd", sshd_t), ("ufw", ufw_status_verbose),
                                                             ("listening", ss_tln)) if text}
    return host_evidence_parser.collect(inputs, host=host)


@app.tool(structured_output=True)
def public_response_review(response_json: str) -> dict[str, Any]:
    """Review an offline {status, headers} HTTP capture for framing, HSTS, CORS, and cookie flags."""
    if len(response_json) > 65536:
        raise ValueError("Response capture exceeds 64 KiB")
    return public_response.offline(response_json.encode("utf-8"))


@app.tool(structured_output=True)
def phase_summary(inventories_json: list[str], artifacts_json: list[str] | None = None) -> dict[str, Any]:
    """Consolidate phased assessment inventories and evidence references at one revision."""
    if not (1 <= len(inventories_json) <= 3) or any(len(i) > 256 * 1024 for i in inventories_json):
        raise ValueError("Supply one to three inventories of at most 256 KiB each")
    arts = [item.encode("utf-8") for item in (artifacts_json or [])[:assessment.MAX_ARTIFACTS]]
    if any(len(a) > assessment.MAX_ARTIFACT_BYTES for a in arts):
        raise ValueError("Artifact exceeds 512 KiB")
    return assessment.phase_summary([i.encode("utf-8") for i in inventories_json], arts)


@app.tool(structured_output=True)
def authz_replay_review(capture_json: str) -> dict[str, Any]:
    """Evaluate an offline authz-capture@1 differential replay artifact across principals."""
    if len(capture_json) > 256 * 1024:
        raise ValueError("Capture exceeds 256 KiB")
    return authz_replay.evaluate_capture(capture_json.encode("utf-8"))


@app.resource("open-security-agent://notes/{article_id}", name="legacy-article", mime_type="text/markdown")
def read_legacy_article(article_id: str) -> str:
    """Resolve a historical article URI to the current document."""
    canonical = ARTICLES.get(article_id)
    if canonical is None:
        raise ValueError("Unknown article")
    with closing(database()) as db:
        row = db.execute("SELECT * FROM cards WHERE id = ?", (canonical,)).fetchone()
    if row is None:
        raise ValueError("Unknown article")
    return read_article(row)


def resource_reader(text: str):
    def read_note() -> str:
        return text

    return read_note


def register_resources():
    with closing(database()) as db:
        notes = catalog(db)
    for note in notes:
        app.resource("open-security-agent://notes/" + note["id"], name=note["id"],
                     title=note["title"], description=note["path"], mime_type="text/markdown")(
                         resource_reader(read_article(note))
                     )


def main():
    register_resources()
    app.run(transport="stdio")
