#!/usr/bin/env python3
"""Autonomous engagement orchestrator: black box -> grey box -> white box.

The operator supplies the authorization record (scope), the target and, for
grey box, the credentials. The orchestrator plans each phase from the tools
actually installed (tools/arsenal/kali_map.py), runs every step through the
scope-enforcing runner (tools/arsenal/runner.py), and writes the surface
ledger, the audit log and a Markdown report. Nothing is hand-run: a step the
policy refuses is recorded as a refusal, not skipped silently.

Usage:
    python3 tools/arsenal/orchestrator.py --scope scope.txt --target app.example.com \
        --out runs/app --mode full --dry-run
    python3 tools/arsenal/orchestrator.py --scope scope.txt --target app.example.com \
        --out runs/app --mode full --authorized --allow-intrusive
    # grey box: add --header 'Cookie: SESSION=...' (kept out of the report)
    # white box: --repo /path/to/source
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kali_map import build as kali_build  # noqa: E402
from runner import Runner, Scope, Step, looks_like_target  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def installed() -> dict[str, bool]:
    return {tool["name"]: tool["installed"] and tool["compatible"] for tool in kali_build()["tools"]}


def plan(target: str, phase: str, have: dict[str, bool], headers: list[str],
         repo: str | None) -> list[Step]:
    steps: list[Step] = []
    base = target if "://" in target else f"https://{target}"

    if phase == "recon":
        if have.get("subfinder"):
            steps.append(Step("subfinder", ["-d", target.split("://")[-1].split("/")[0], "-silent"],
                              "passive subdomain discovery", 180))
        if have.get("httpx"):
            steps.append(Step("httpx", ["-u", base, "-silent", "-status-code", "-title", "-tech-detect"],
                              "HTTP probe and fingerprint", 120))
        if have.get("whatweb"):
            steps.append(Step("whatweb", ["-q", base], "technology fingerprint", 120))
        if have.get("wafw00f"):
            steps.append(Step("wafw00f", [base], "WAF detection", 120))
        if have.get("katana"):
            steps.append(Step("katana", ["-u", base, "-silent", "-d", "2", "-jc"],
                              "crawl and endpoint discovery", 180))

    elif phase == "black":
        if have.get("nmap"):
            steps.append(Step("nmap", ["-sV", "-Pn", "--top-ports", "1000", "-T3", target.split("://")[-1].split("/")[0]],
                              "service discovery", 300))
        if have.get("nuclei"):
            steps.append(Step("nuclei", ["-u", base, "-silent", "-jsonl", "-severity", "info,low,medium,high,critical",
                                         "-rate-limit", "15", "-timeout", "10"],
                              "template candidate discovery", 600))
        if have.get("ffuf"):
            steps.append(Step("ffuf", ["-u", f"{base}/FUZZ", "-w", "/usr/share/wordlists/dirb/common.txt",
                                       "-mc", "200,204,301,302,307,401,403", "-rate", "20", "-s"],
                              "content discovery", 300))
        if have.get("nikto"):
            steps.append(Step("nikto", ["-h", base, "-nointeractive", "-maxtime", "120s"],
                              "web server checks", 180))

    elif phase == "grey":
        header_args: list[str] = []
        for header in headers:
            header_args += ["-H", header]
        if have.get("ffuf"):
            steps.append(Step("ffuf", ["-u", f"{base}/FUZZ", "-w", "/usr/share/wordlists/dirb/common.txt",
                                       "-mc", "200,201,204,302", "-rate", "10", "-s", *header_args],
                              "authenticated endpoint discovery", 300))
        if have.get("curl"):
            steps.append(Step("curl", ["-sS", "-o", "/dev/null", "-w", "%{http_code}", base, *header_args],
                              "authenticated baseline", 60))

    elif phase == "white":
        if repo:
            steps.append(Step("python3", ["-m", "open_security_agent", "assess", "--scope", repo,
                                          "--out", str(Path("./runs/_assess").resolve())],
                              "static assessment (routes, taint, crypto, k8s, skills)", 900))
            steps.append(Step("python3", ["-m", "open_security_agent", "route-audit", "--scope", repo],
                              "route and authz extraction", 300))
            steps.append(Step("python3", ["-m", "open_security_agent", "taint-slice", "--scope", repo],
                              "source-to-sink taint slicing", 300))
    return steps


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scope", required=True, help="file with authorized hosts/CIDRs")
    parser.add_argument("--target", required=True, help="in-scope target host or URL")
    parser.add_argument("--out", required=True, help="run folder (outside the repo)")
    parser.add_argument("--mode", choices=["recon", "black", "grey", "white", "full"], default="full")
    parser.add_argument("--repo", help="local source root for the white-box phase")
    parser.add_argument("--header", action="append", default=[], help="grey-box header (Cookie/Authorization)")
    parser.add_argument("--authorized", action="store_true", help="attest written authorization")
    parser.add_argument("--allow-intrusive", action="store_true")
    parser.add_argument("--max-runs", type=int, default=40)
    parser.add_argument("--time-budget", type=int, default=3600)
    parser.add_argument("--kill-file", default="runs/KILL")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    scope = Scope(path=args.scope)
    if not scope.allows(args.target):
        raise SystemExit(f"target outside the authorized scope: {args.target}")
    if not args.authorized and not args.dry_run:
        raise SystemExit("pass --authorized (written scope and RoE) to run active steps")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    have = installed()
    phases = ["recon", "black", "grey", "white"] if args.mode == "full" else [args.mode]
    if args.mode == "full" and not args.repo:
        phases.remove("white")

    runner = Runner(scope, auditor=out / "audit.jsonl", kill_file=Path(args.kill_file),
                    allow_intrusive=args.allow_intrusive, max_runs=args.max_runs)
    started = time.time()
    plan_dump: list[dict] = []

    for phase in phases:
        steps = plan(args.target, phase, have, args.header, args.repo)
        for step in steps:
            if time.time() - started > args.time_budget:
                print(json.dumps({"stop": "time budget reached"}), file=sys.stderr)
                break
            if args.dry_run:
                plan_dump.append({"phase": phase, "tool": step.tool, "args": step.args})
                continue
            run = runner.run(step)
            status = "refused" if run.refusals else ("ok" if run.rc == 0 else "failed")
            print(f"[{phase}] {step.tool} {step.purpose}: {status}", file=sys.stderr)

    ledger = {
        "version": 1,
        "target": args.target,
        "scope": scope.describe(),
        "phases": phases,
        "dry_run": args.dry_run,
        "plan": plan_dump,
        "rows": runner.ledger_rows(),
        "kali": {k: v for k, v in have.items() if v},
    }
    (out / "ledger.json").write_text(json.dumps(ledger, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "ledger.md").write_text(render(ledger), encoding="utf-8")
    print(json.dumps({"out": str(out), "rows": len(ledger["rows"]), "dry_run": args.dry_run}, indent=2))
    return 0


def render(ledger: dict) -> str:
    lines = [
        f"# Engagement ledger — {ledger['target']}",
        "",
        f"Scope: {ledger['scope']} · phases: {', '.join(ledger['phases'])} · rows: {len(ledger['rows'])}",
        "",
        "| Tool | Purpose | Verdict | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for row in ledger["rows"]:
        lines.append(f"| {row['observation']} | {row['hypothesis']} | {row['verdict']} | {row['evidence']} |")
    lines += [
        "",
        "Every `pending` row needs an oracle verdict (`confirmed`, `refuted`, `unresolved`)",
        "before it reaches a report: `python3 tools/oracles/oracle.py dispatch --ledger ledger.json`.",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
