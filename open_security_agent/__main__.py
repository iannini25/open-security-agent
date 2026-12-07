"""Open Security Agent — local evidence tools."""
import argparse
import json
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from . import (
    assess, assessment, authz_replay, catalog, coverage, crypto_evidence, crypto_inventory, discover,
    final_report, finding, findings_ledger, html_reports, installer, manifests, pqc_readiness,
    public_response, route_audit, secret_scan, sigma_check, skill_audit, soc_fusion, taint_slice, telemetry,
)
from .inputs import read_bounded, read_scoped
from .aws import triage_aws
from .bandit import triage_bandit
from .review import PROFILES, audit, audit_cluster, compare, retest_cluster_manifests, retest_manifests
from .replay import demo as replay_demo
from .sarif import triage


def database():
    # Open the published catalog read-only; query commands never modify the checkout.
    uri = (catalog.ROOT / "assets/catalog.sqlite").as_uri()
    db = sqlite3.connect(uri + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def rebuild():
    if catalog.ROOT == catalog.PACKAGE / "_data":
        raise ValueError("Rebuild the catalog from a source checkout")
    directory = catalog.ROOT / "assets"
    fd, tmp = tempfile.mkstemp(dir=directory)
    os.close(fd)
    try:
        db = sqlite3.connect(tmp)
        try:
            catalog.build(db)
        finally:
            db.close()
        os.chmod(tmp, 0o644)
        os.replace(tmp, directory / "catalog.sqlite")
    finally:
        Path(tmp).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("index", help="rebuild the local FTS5 index")
    ls = commands.add_parser("list", help="list available articles")
    ls.add_argument("--domain")
    find = commands.add_parser("search", help="match keywords in one section")
    find.add_argument("query")
    find.add_argument("--domain")
    find.add_argument("--limit", type=int, choices=range(1,11), default=3, metavar="1..10")
    context = commands.add_parser("retrieve", help="retrieve cited context for a security question")
    context.add_argument("query")
    context.add_argument("--domain")
    context.add_argument("--limit", type=int, choices=range(1, 11), default=3, metavar="1..10")
    check = commands.add_parser("review", help="review a Kubernetes JSON manifest")
    check.add_argument("manifest", type=Path)
    check.add_argument("--image-digests", action="store_true",
                       help="also flag container images pinned by tag instead of sha256 digest")
    check.add_argument("--profile", choices=PROFILES, default="legacy")
    policy = commands.add_parser("retest-manifests", help="evaluate two Linux workload declarations")
    policy.add_argument("before")
    policy.add_argument("after")
    policy.add_argument("--scope", type=Path, required=True)
    bulk = commands.add_parser("review-manifests", help="review every Kubernetes JSON or YAML object in a scoped directory")
    bulk.add_argument("--image-digests", action="store_true",
                      help="also flag container images pinned by tag instead of sha256 digest")
    bulk.add_argument("--scope", type=Path, required=True)
    bulk.add_argument("--profile", choices=PROFILES, default="linux-policy")
    cluster = commands.add_parser("review-cluster", help="review Kubernetes RBAC, Service, Secret, NetworkPolicy, or List JSON")
    cluster.add_argument("manifest", type=Path)
    cluster_retest = commands.add_parser("retest-cluster", help="evaluate two Kubernetes cluster object declarations")
    cluster_retest.add_argument("before")
    cluster_retest.add_argument("after")
    cluster_retest.add_argument("--scope", type=Path, required=True)
    sarif = commands.add_parser("sarif", help="triage an existing SARIF 2.1.0 report")
    sarif.add_argument("report", type=Path)
    aws = commands.add_parser("aws-findings", help="triage an existing IAM Access Analyzer JSON report")
    aws.add_argument("report", type=Path)
    bandit = commands.add_parser("bandit-findings", help="triage an existing `bandit -f json` report")
    bandit.add_argument("report", type=Path)
    diff = commands.add_parser("compare", help="compare checkpoints for the same resource")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    scan = commands.add_parser("scan", help="normalize a previously exported scanner report")
    scan.add_argument("tool", choices=sorted(finding.TOOLS))
    scan.add_argument("report")
    scan.add_argument("--scope", type=Path, required=True)
    scan.add_argument("--format", choices=("json", "sarif"), default="json")
    secrets = commands.add_parser("scan-secrets", help="run local Gitleaks on a scoped text file")
    secrets.add_argument("source")
    secrets.add_argument("--scope", type=Path, required=True)
    secrets.add_argument("--gitleaks", type=Path, required=True)
    secrets.add_argument("--format", choices=("json", "sarif"), default="json")
    verify = commands.add_parser("verify", help="verify normalized evidence against its source export")
    verify.add_argument("report")
    verify.add_argument("original")
    verify.add_argument("--scope", type=Path, required=True)
    evidence_diff = commands.add_parser("compare-findings", help="compare normalized scanner evidence")
    evidence_diff.add_argument("before")
    evidence_diff.add_argument("after")
    evidence_diff.add_argument("--scope", type=Path, required=True)
    retest = commands.add_parser("retest", help="record reviewer-supplied regression results")
    retest.add_argument("before")
    retest.add_argument("after")
    retest.add_argument("finding_id")
    retest.add_argument("--scope", type=Path, required=True)
    for stage in ("before", "after"):
        retest.add_argument(f"--{stage}-result", required=True, choices=("pass", "fail", "skipped"))
    ledger = commands.add_parser("coverage", help="describe capabilities or summarize a declared review ledger")
    ledger.add_argument("ledger", nargs="?")
    ledger.add_argument("--scope", type=Path)
    plan = commands.add_parser("assessment-plan", help="plan a security review from an owner-supplied inventory")
    plan.add_argument("inventory")
    plan.add_argument("--scope", type=Path, required=True)
    proof = commands.add_parser("verify-assessment", help="check assessment evidence document hashes and JSON pointers")
    proof.add_argument("inventory")
    proof.add_argument("--artifact", action="append", default=[], help="relative JSON file, repeat for up to eight")
    proof.add_argument("--scope", type=Path, required=True)
    handoff = commands.add_parser("final-report", help="verify ledger references and generate a final review handoff")
    handoff.add_argument("ledger")
    handoff.add_argument("--artifact", action="append", default=[], help="original JSON evidence, up to eight files")
    handoff.add_argument("--scope", type=Path, required=True)
    handoff.add_argument("--retest-manifests", nargs=2, metavar=("BEFORE", "AFTER"), help="run local Kubernetes policy on a pair")
    handoff.add_argument("--format", choices=("json", "markdown"), default="json")
    alerts = commands.add_parser("telemetry-summary", help="summarize a scoped Wazuh or Suricata alert export")
    alerts.add_argument("source", choices=telemetry.SOURCES)
    alerts.add_argument("report")
    alerts.add_argument("--scope", type=Path, required=True)
    crypto = commands.add_parser("crypto-inventory", help="inventory cryptographic algorithms in a file or scoped directory")
    crypto.add_argument("source", nargs="?", help="relative file path inside --scope; omit to scan the whole scoped directory")
    crypto.add_argument("--scope", type=Path, required=True)
    crypto.add_argument("--format", choices=("json", "cbom"), default="json")
    crypto.add_argument("--max-files", type=int, default=crypto_inventory.MAX_SCAN_FILES,
                        help="stop a directory scan after this many text files")
    crypto.add_argument("--production-only", action="store_true",
                        help="skip test/fixture/doc paths and comment-only matches during directory scan")
    crypto.add_argument("--ignore-comments", action="store_true",
                        help="skip matches that appear only inside code/config comments")
    crypto_diff = commands.add_parser("compare-crypto-inventory", help="compare two crypto-inventory reports for PQC progress or regressions")
    crypto_diff.add_argument("before")
    crypto_diff.add_argument("after")
    crypto_diff.add_argument("--scope", type=Path, required=True)
    cbom = commands.add_parser("cbom-triage", help="normalize and classify an external CycloneDX CBOM JSON export")
    cbom.add_argument("report")
    cbom.add_argument("--scope", type=Path, required=True)
    hs = commands.add_parser("handshake-evidence", help="normalize a TLS or SSH handshake transcript for PQC verification")
    hs.add_argument("source", choices=crypto_evidence.HANDSHAKE_SOURCES)
    hs.add_argument("report")
    hs.add_argument("--scope", type=Path, required=True)
    x509 = commands.add_parser("x509-evidence", help="inspect X.509 PEM certificates for quantum vulnerability and 2030/2035 horizons")
    x509.add_argument("pem")
    x509.add_argument("--scope", type=Path, required=True)
    disc = commands.add_parser("discover", help="fingerprint stacks, entry points, sinks, and generate a hypothesis task tree")
    disc.add_argument("--scope", type=Path, required=True)
    disc.add_argument("--max-files", type=int, default=discover.MAX_FILES)
    disc.add_argument("--emit-inventory", action="store_true", help="output an assessment-input@1 JSON inventory")
    disc.add_argument("--revision", default="HEAD")
    disc.add_argument("--mode", choices=tuple(assessment.MODES), default="white-box")
    vfind = commands.add_parser("validate-findings", help="validate review-findings@1 ledger against proof, scope, and disproof gates")
    vfind.add_argument("findings")
    vfind.add_argument("--artifact", action="append", default=[], help="relative JSON evidence file, up to eight")
    vfind.add_argument("--as-of", default=None, help="optional ISO-8601 UTC timestamp for window check")
    vfind.add_argument("--scope", type=Path, required=True)
    sk = commands.add_parser("skill-audit", help="audit AI skills, plugins, and MCP configs in a scoped directory")
    sk.add_argument("--scope", type=Path, required=True)
    ra = commands.add_parser("route-audit", help="extract a route table and report neighbour-difference auth gaps")
    ra.add_argument("--scope", type=Path, required=True)
    ra.add_argument("--max-files", type=int, default=route_audit.MAX_FILES)
    ts = commands.add_parser("taint-slice", help="trace untrusted input to sensitive sinks across functions, statically")
    ts.add_argument("--scope", type=Path, required=True)
    ts.add_argument("--max-files", type=int, default=taint_slice.MAX_FILES)
    asm = commands.add_parser("assess", help="run every static analyzer on a repository and write assessment.json plus an HTML findings report")
    asm.add_argument("--scope", type=Path, required=True, help="repository to analyse (read only)")
    asm.add_argument("--out", type=Path, required=True, help="output folder, outside --scope")
    asm.add_argument("--name", help="software name shown in the reports")
    asm.add_argument("--revision", help="commit or release being assessed")
    asm.add_argument("--scanner", action="append", default=[], metavar="TOOL=FILE",
                     help=f"also import a scanner export ({', '.join(assess.SCANNERS)}); repeatable")
    asm.add_argument("--action-pins", action="store_true",
                     help="also flag third-party workflow actions not pinned to a full commit SHA")
    asm.add_argument("--lang", choices=("en", "pt"), default="en")
    frep = commands.add_parser("findings-report", help="render the HTML findings report from an assessment.json")
    frep.add_argument("assessment", type=Path)
    frep.add_argument("--out", type=Path, required=True)
    frep.add_argument("--lang", choices=("en", "pt"), default="en")
    xrep = commands.add_parser("fixes-report", help="compare two assessments and render the HTML fixes report")
    xrep.add_argument("--before", type=Path, required=True)
    xrep.add_argument("--after", type=Path, required=True)
    xrep.add_argument("--out", type=Path, required=True)
    xrep.add_argument("--json", type=Path, help="also write the comparison as JSON")
    xrep.add_argument("--lang", choices=("en", "pt"), default="en")
    sig = commands.add_parser("sigma-check", help="validate one Sigma rule or a scoped directory of Sigma rules")
    sig.add_argument("rule", nargs="?")
    sig.add_argument("--scope", type=Path, required=True)
    soc = commands.add_parser("soc-correlate", help="fuse Wazuh, Suricata, or OCSF JSONL alerts into investigation cases")
    soc.add_argument("source", choices=soc_fusion.SOURCES)
    soc.add_argument("report")
    soc.add_argument("--scope", type=Path, required=True)
    wf = commands.add_parser("verify-workflow", help="verify hash-chain consistency, optional external head anchor, approval refs, and input freshness")
    wf.add_argument("ledger")
    wf.add_argument("--artifact", action="append", default=[], help="relative input artifact file to verify freshness")
    wf.add_argument("--expected-head", default=None, help="externally anchored 64-hex SHA-256 of the final step")
    wf.add_argument("--scope", type=Path, required=True)
    pqc = commands.add_parser("pqc-plan", help="build a 5-wave NIST IR 8547 / UK NCSC post-quantum migration plan")
    pqc.add_argument("--scope", type=Path, required=True)
    pqc.add_argument("--handshake", action="append", default=[], help="relative normalized handshake-evidence@1 JSON file")
    pqc.add_argument("--x509", action="append", default=[], help="relative normalized x509-evidence@1 JSON file")
    pqc.add_argument("--max-files", type=int, default=2000)
    inst = commands.add_parser("install", help="install Open Security Agent plugin files into a project")
    inst.add_argument("--client", choices=installer.SUPPORTED_CLIENTS, default="all")
    inst.add_argument("--project", type=Path, default=Path.cwd())
    inst.add_argument("--force", action="store_true", help="overwrite differing existing plugin files")
    commands.add_parser("replay-demo", help="replay bundled synthetic security telemetry")
    commands.add_parser("demo", help="run review and retest against two bundled manifests")
    summary = commands.add_parser("phase-summary", help="merge phased control evidence at one revision")
    summary.add_argument("--inventory", action="append", required=True)
    summary.add_argument("--artifact", action="append", default=[])
    summary.add_argument("--scope", required=True, type=Path)
    public = commands.add_parser("public-response", help="review supplied headers or observe one authorized HTTPS root")
    choice = public.add_mutually_exclusive_group(required=True)
    choice.add_argument("--artifact", help="relative JSON file with status and header pairs")
    choice.add_argument("--authorized-host", help="operator-authorized DNS name for one HEAD / request")
    public.add_argument("--scope", type=Path)
    arep = commands.add_parser("authz-replay", help="run loopback differential authorization checks or review an offline capture")
    achoice = arep.add_mutually_exclusive_group(required=True)
    achoice.add_argument("--spec", help="relative authz-spec@1 JSON file for loopback or authorized replay")
    achoice.add_argument("--capture", help="relative authz-capture@1 JSON file for offline evaluation")
    arep.add_argument("--scope", type=Path, required=True)
    arep.add_argument("--authorized-host", default=None, help="exact non-loopback host explicitly authorized for local container testing")
    args = parser.parse_args()
    if args.command == "index":
        rebuild()
        return
    if args.command in ("list", "search"):
        db = database()
        try:
            data = catalog.catalog(db,args.domain) if args.command=="list" else catalog.search(db,args.query,args.limit,args.domain)
        finally:
            db.close()
    elif args.command == "phase-summary":
        if len(args.inventory) > 3 or len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most three inventories and eight artifacts")
        data = assessment.phase_summary([read_scoped(args.scope, name, limit=256 * 1024) for name in args.inventory],
                                        [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES)
                                         for name in args.artifact])
    elif args.command == "public-response":
        if args.artifact and args.scope is None:
            parser.error("--artifact requires --scope")
        data = (public_response.offline(read_scoped(args.scope, args.artifact, limit=65536)) if args.artifact
                else public_response.observe(args.authorized_host))
    elif args.command == "authz-replay":
        if args.capture:
            data = authz_replay.evaluate_capture(read_scoped(args.scope, args.capture, limit=256 * 1024))
        else:
            data = authz_replay.run_spec(read_scoped(args.scope, args.spec, limit=256 * 1024),
                                         allow_host=args.authorized_host)
    elif args.command == "retrieve":
        with closing(database()) as db:
            data = catalog.retrieve(db, args.query, args.limit, args.domain)
    elif args.command == "scan":
        data = finding.scan(args.tool, read_scoped(args.scope, args.report))
        if args.format == "sarif":
            data = finding.sarif(data)
    elif args.command == "scan-secrets":
        data = secret_scan.scan(args.gitleaks, args.scope, args.source)
        if args.format == "sarif":
            data = finding.sarif(data["report"])
    elif args.command == "verify":
        data = finding.verify(finding.parse(read_scoped(args.scope, args.report)),
                              read_scoped(args.scope, args.original))
    elif args.command in ("compare-findings", "retest"):
        before = finding.parse(read_scoped(args.scope, args.before))
        after = finding.parse(read_scoped(args.scope, args.after))
        if args.command == "retest":
            data = finding.retest(before, after, args.finding_id, args.before_result, args.after_result)
        else:
            data = finding.compare_reports(before, after)
    elif args.command == "coverage":
        if args.ledger is None:
            data = coverage.capabilities()
        else:
            if args.scope is None:
                parser.error("coverage requires --scope when a ledger is supplied")
            data = coverage.assess(finding.parse(read_scoped(args.scope, args.ledger)))
    elif args.command == "assessment-plan":
        with closing(database()) as db:
            data = assessment.plan(db, read_scoped(args.scope, args.inventory))
    elif args.command in ("verify-assessment", "final-report"):
        if len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most eight evidence documents")
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        if args.command == "verify-assessment":
            data = assessment.verify_evidence(read_scoped(args.scope, args.inventory), artifacts)
        else:
            pair = [read_scoped(args.scope, name) for name in args.retest_manifests] if args.retest_manifests else None
            data = final_report.assemble(read_scoped(args.scope, args.ledger), artifacts, pair)
            if args.format == "markdown":
                print(final_report.markdown(data))
                return
    elif args.command == "telemetry-summary":
        data = telemetry.summarize(args.source, read_scoped(args.scope, args.report, limit=telemetry.MAX_BYTES))
    elif args.command == "crypto-inventory":
        if args.source is None:
            data = crypto_inventory.inventory_directory(
                args.scope, max_files=args.max_files,
                production_only=args.production_only, ignore_comments=args.ignore_comments,
            )
            if not data["complete"]:
                print(f"Incomplete inventory: stopped after {data['files_scanned']} files, "
                      f"{data['files_skipped']['limit-reached']} not read. Narrow --scope or raise --max-files.",
                      file=sys.stderr)
        else:
            data = crypto_inventory.inventory(
                read_scoped(args.scope, args.source, limit=crypto_inventory.MAX_BYTES),
                args.source, ignore_comments=args.ignore_comments or args.production_only,
            )
        if args.format == "cbom":
            data = crypto_inventory.to_cbom(data)
    elif args.command == "compare-crypto-inventory":
        before = finding.parse(read_scoped(args.scope, args.before))
        after = finding.parse(read_scoped(args.scope, args.after))
        data = crypto_inventory.compare_inventories(before, after)
    elif args.command == "cbom-triage":
        data = crypto_evidence.import_cbom(read_scoped(args.scope, args.report, limit=crypto_evidence.MAX_BYTES))
    elif args.command == "handshake-evidence":
        data = crypto_evidence.inspect_handshake(
            args.source, read_scoped(args.scope, args.report, limit=crypto_evidence.MAX_BYTES))
    elif args.command == "x509-evidence":
        data = crypto_evidence.inspect_x509_pem(
            read_scoped(args.scope, args.pem, limit=crypto_evidence.MAX_PEM_BYTES), args.pem)
    elif args.command == "discover":
        report = discover.discover_repository(args.scope, max_files=args.max_files)
        if not report["complete"]:
            print("Incomplete discovery: " + ", ".join(
                k for k, v in report.get("truncated", {}).items() if v
            ) + " truncated. Narrow --scope or raise --max-files.", file=sys.stderr)
        data = (discover.to_assessment_inventory(report, revision=args.revision, mode=args.mode)
                if args.emit_inventory else report)
    elif args.command == "validate-findings":
        if len(args.artifact) > assessment.MAX_ARTIFACTS:
            parser.error("Supply at most eight evidence documents")
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        data = findings_ledger.validate_findings(read_scoped(args.scope, args.findings), artifacts, as_of=args.as_of)
    elif args.command == "skill-audit":
        data = skill_audit.audit_skills_directory(args.scope)
    elif args.command == "route-audit":
        data = route_audit.audit_routes(args.scope, max_files=args.max_files)
    elif args.command == "assess":
        scope, out = args.scope.resolve(), args.out.resolve()
        if out == scope or scope in out.parents:
            parser.error("--out must be outside --scope, or later assessments would read their own reports")
        exports = []
        for spec in args.scanner:
            tool, sep, path = spec.partition("=")
            if not sep or not path:
                parser.error("--scanner expects TOOL=FILE")
            exports.append((tool, read_bounded(Path(path))))
        report = assess.assess(args.scope, name=args.name, revision=args.revision, scanner_exports=exports,
                               action_pins=args.action_pins)
        out.mkdir(parents=True, exist_ok=True)
        _write(out / "assessment.json", json.dumps(report, indent=2, ensure_ascii=False))
        _write(out / "findings-report.html", html_reports.findings_report(report, args.lang))
        if not report["complete"]:
            print("Incomplete assessment: an analyzer hit a file or budget limit. Narrow --scope.", file=sys.stderr)
        data = {"assessment": str(out / "assessment.json"), "report": str(out / "findings-report.html"),
                "target": report["target"], "summary": {k: v for k, v in report["summary"].items() if k != "top_files"}}
    elif args.command == "findings-report":
        _write(args.out, html_reports.findings_report(assess.load(args.assessment), args.lang))
        data = {"report": str(args.out)}
    elif args.command == "fixes-report":
        comparison = assess.compare(assess.load(args.before), assess.load(args.after))
        _write(args.out, html_reports.fixes_report(comparison, args.lang))
        if args.json:
            _write(args.json, json.dumps(comparison, indent=2, ensure_ascii=False))
        data = {"report": str(args.out), "fix_rate": comparison["fix_rate"], "counts": comparison["counts"],
                "warnings": comparison["warnings"]}
    elif args.command == "taint-slice":
        data = taint_slice.slice_repository(args.scope, max_files=args.max_files)
        if not data["complete"]:
            print("Incomplete slice: file limit or analysis budget reached. Narrow --scope.", file=sys.stderr)
    elif args.command == "sigma-check":
        if args.rule is None:
            data = sigma_check.validate_sigma_directory(args.scope)
        else:
            data = sigma_check.validate_sigma(
                read_scoped(args.scope, args.rule, limit=sigma_check.MAX_BYTES), args.rule)
    elif args.command == "soc-correlate":
        data = soc_fusion.fuse_alerts(
            args.source, read_scoped(args.scope, args.report, limit=soc_fusion.MAX_BYTES))
    elif args.command == "verify-workflow":
        artifacts = [read_scoped(args.scope, name, limit=assessment.MAX_ARTIFACT_BYTES) for name in args.artifact]
        data = soc_fusion.verify_workflow_ledger(
            read_scoped(args.scope, args.ledger), artifacts, expected_head_sha256=args.expected_head)
    elif args.command == "pqc-plan":
        hs_reports = [finding.parse(read_scoped(args.scope, name)) for name in args.handshake]
        x509_reports = [finding.parse(read_scoped(args.scope, name)) for name in args.x509]
        data = pqc_readiness.build_pqc_plan(
            args.scope, handshake_reports=hs_reports, x509_reports=x509_reports, max_files=args.max_files)
    elif args.command == "install":
        data = installer.install_plugin(args.client, args.project, args.force)
    elif args.command == "replay-demo":
        data = replay_demo()
    elif args.command == "review":
        data = audit(read_bounded(args.manifest), args.profile,
                     image_digests=args.image_digests)
    elif args.command == "review-manifests":
        data = manifests.review_directory(args.scope, profile=args.profile,
                                          image_digests=args.image_digests)
        if not data["complete"]:
            print("Incomplete review: " + ", ".join(f"{k}={v}" for k, v in data["files_skipped"].items())
                  + ". Install the yaml extra to read YAML: pip install \"open-security-agent[yaml]\".",
                  file=sys.stderr)
    elif args.command == "review-cluster":
        data = audit_cluster(read_bounded(args.manifest))
    elif args.command == "retest-manifests":
        data = retest_manifests(*(read_scoped(args.scope, name) for name in (args.before, args.after)))
    elif args.command == "retest-cluster":
        data = retest_cluster_manifests(*(read_scoped(args.scope, name) for name in (args.before, args.after)))
    elif args.command == "sarif":
        data = triage(read_bounded(args.report))
    elif args.command == "aws-findings":
        data = triage_aws(read_bounded(args.report))
    elif args.command == "bandit-findings":
        data = triage_bandit(read_bounded(args.report))
    elif args.command == "compare":
        data = compare(*(finding.parse(read_bounded(p)) for p in (args.before, args.after)))
    else:
        old, new = [audit((catalog.ROOT/"examples"/stage/"pod.json").read_bytes()) for stage in ("before","after")]
        data = {"resource": old["resource"], "changes": [r for r in compare(old,new) if r["outcome"]!="unchanged"]}
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _write(path, text):
    path = Path(path)
    if path.is_symlink() or path.is_dir():
        raise ValueError(f"Refusing to write report to {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def entrypoint():
    # Agents capture output through a pipe. On Windows that pipe defaults to a legacy
    # code page, which cannot encode some characters in the catalog.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        main()
    except (OSError, ValueError, RecursionError, sqlite3.Error) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    entrypoint()
