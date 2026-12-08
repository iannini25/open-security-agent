#!/usr/bin/env python3
"""Defensive coverage of an offensive ledger.

Reads the ledger written by tools/arsenal/orchestrator.py, maps each
observation to a detection family, and checks the family against a rule
inventory. The output is the covered/gap matrix the Purple phase retests:
an offensive step whose family has no rule is a detection gap in the report.

Usage:
    python3 tools/defense/coverage.py --ledger runs/app/ledger.json
    python3 tools/defense/coverage.py --ledger runs/app/ledger.json --rules rules.json --md
    # rules.json: [{"id": "sigma-0001", "family": "content-discovery", "source": "sigma"}]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

FAMILIES = {
    "port-scan": ("nmap", "masscan", "rustscan"),
    "web-fingerprint": ("httpx", "whatweb", "wafw00f"),
    "web-scan": ("nuclei", "nikto", "katana"),
    "content-discovery": ("ffuf", "feroxbuster", "gobuster"),
    "sqli": ("sqlmap",),
    "brute-force": ("hydra", "medusa"),
    "smb-lateral": ("nxc", "crackmapexec", "impacket", "smbclient"),
    "dns-enum": ("subfinder", "amass", "dnsx"),
    "tls-scan": ("sslscan", "testssl"),
}


def family_for(tool: str) -> str:
    for family, tools in FAMILIES.items():
        if any(tool == name or tool.startswith(name) for name in tools):
            return family
    return "other"


def tool_of(observation: str) -> str:
    return observation.split(":", 1)[0].strip().lower()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--rules", help="JSON list of {id, family, source}")
    parser.add_argument("--md", action="store_true")
    args = parser.parse_args(argv)

    ledger = json.loads(Path(args.ledger).read_text(encoding="utf-8"))
    rows = ledger.get("rows", [])
    rules = json.loads(Path(args.rules).read_text(encoding="utf-8")) if args.rules else []
    rule_families: dict[str, list[str]] = {}
    for rule in rules:
        rule_families.setdefault(rule.get("family", "other"), []).append(rule.get("id", "?"))

    families: dict[str, dict] = {}
    for row in rows:
        tool = tool_of(row.get("observation", ""))
        family = family_for(tool)
        entry = families.setdefault(family, {"steps": [], "verdicts": [], "rules": rule_families.get(family, [])})
        entry["steps"].append(tool)
        entry["verdicts"].append(row.get("verdict", "pending"))

    for family, entry in families.items():
        covered = bool(entry["rules"])
        entry["status"] = "covered" if covered else "gap"
        entry["steps"] = sorted(set(entry["steps"]))

    gaps = sorted(f for f, e in families.items() if e["status"] == "gap")
    out = {"rows": len(rows), "families": families, "gaps": gaps,
           "covered": len(families) - len(gaps), "rules": len(rules)}

    if args.md:
        print(f"# Defensive coverage ({len(rows)} offensive rows)\n")
        print(f"Covered: {out['covered']} · gaps: {len(gaps)}\n")
        print("| Family | Steps | Rules | Status |\n| --- | --- | --- | --- |")
        for family, entry in sorted(families.items()):
            print(f"| {family} | {', '.join(entry['steps'])} | {len(entry['rules'])} | {entry['status']} |")
    else:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
