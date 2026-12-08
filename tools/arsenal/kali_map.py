#!/usr/bin/env python3
"""Kali toolchain inventory for the autonomous engagement.

Detects the offensive tools available on the host (Kali Linux has the toolkit;
a Windows or macOS host does not), records versions and capability, and prints
a machine-readable map the orchestrator uses to skip absent tools instead of
failing mid-run.

Usage:
    python3 tools/arsenal/kali_map.py            # JSON map
    python3 tools/arsenal/kali_map.py --md       # Markdown summary
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys

# name, phase, capability, version flag
CATALOG = [
    ("nmap", "recon", "port and service discovery", "-V"),
    ("masscan", "recon", "fast port sweep", "--version"),
    ("rustscan", "recon", "fast port sweep", "--version"),
    ("httpx", "recon", "HTTP probe, tech, TLS, headers", "-version"),
    ("subfinder", "recon", "passive subdomain discovery", "-version"),
    ("amass", "recon", "attack surface mapping", "-version"),
    ("dnsx", "recon", "DNS resolution and records", "-version"),
    ("dig", "recon", "DNS query", "-v"),
    ("whois", "recon", "registration data", "--version"),
    ("whatweb", "recon", "technology fingerprint", "--version"),
    ("wafw00f", "recon", "WAF detection", "--version"),
    ("katana", "recon", "crawler and endpoint discovery", "-version"),
    ("nuclei", "scan", "template-based candidate discovery", "-version"),
    ("ffuf", "scan", "content, vhost and parameter fuzzing", "-V"),
    ("feroxbuster", "scan", "content discovery", "--version"),
    ("gobuster", "scan", "content and DNS discovery", "version"),
    ("nikto", "scan", "web server checks", "-Version"),
    ("sslscan", "scan", "TLS configuration", "--version"),
    ("testssl", "scan", "TLS configuration and ciphers", "--version"),
    ("openssl", "scan", "certificate and protocol read", "version"),
    ("curl", "validate", "HTTP differential and evidence", "--version"),
    ("ssh-audit", "scan", "SSH configuration", "--version"),
    ("sqlmap", "intrusive", "SQL injection validation", "--version"),
    ("hydra", "intrusive", "credential testing", "-h"),
    ("medusa", "intrusive", "credential testing", "-h"),
    ("nxc", "intrusive", "SMB/LDAP/WinRM validation", "--version"),
    ("crackmapexec", "intrusive", "SMB/LDAP/WinRM validation", "--version"),
    ("smbclient", "intrusive", "SMB share validation", "--version"),
    ("impacket-psexec", "intrusive", "remote execution validation", "--help"),
]


def version(tool: str, flag: str) -> str:
    try:
        out = subprocess.run([tool, flag], capture_output=True, text=True, timeout=10)
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0][:120] if text else ""
    except Exception:
        return ""


def compatible(name: str, version_text: str) -> bool:
    """Reject a same-name binary that is a different tool.

    Kali ships the Python ``httpx`` CLI at /usr/bin/httpx; ProjectDiscovery's
    httpx prints ``projectdiscovery`` in its version line. Planning the wrong
    one wastes a step and records a false failure, so the map marks it
    incompatible instead of installed.
    """
    if name == "httpx":
        return "projectdiscovery" in version_text.lower()
    return bool(version_text)


def build() -> dict:
    tools = []
    for name, phase, capability, flag in CATALOG:
        path = shutil.which(name)
        ver = version(name, flag) if path else ""
        tools.append({
            "name": name,
            "phase": phase,
            "capability": capability,
            "installed": bool(path),
            "compatible": bool(path) and compatible(name, ver),
            "path": path or "",
            "version": ver,
        })
    by_phase: dict[str, list[str]] = {}
    for tool in tools:
        if tool["installed"] and tool["compatible"]:
            by_phase.setdefault(tool["phase"], []).append(tool["name"])
    return {
        "platform": sys.platform,
        "installed": sum(1 for t in tools if t["installed"]),
        "missing": sum(1 for t in tools if not t["installed"]),
        "by_phase": by_phase,
        "tools": tools,
    }


def markdown(data: dict) -> str:
    lines = [
        f"# Kali toolchain ({data['platform']})",
        "",
        f"{data['installed']} installed, {data['missing']} missing.",
        "",
        "| Tool | Phase | Capability | Installed | Compatible | Version |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for tool in data["tools"]:
        lines.append(
            f"| `{tool['name']}` | {tool['phase']} | {tool['capability']} | "
            f"{'yes' if tool['installed'] else 'no'} | {tool['version']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    data = build()
    if "--md" in argv:
        print(markdown(data), end="")
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
