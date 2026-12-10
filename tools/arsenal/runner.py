#!/usr/bin/env python3
"""Safe command runner for authorized engagements.

The autonomous loop (tools/arsenal/orchestrator.py) never calls a tool
directly: every action passes through this module, which enforces the scope,
the tool allowlist, the per-tool argument allowlist of the intrusive path, the
flag denylist, the budget and the audit log before a process starts. The model
never gets an unbounded shell.

Design rules (mirrors knowledge/offensive/autonomous-pentest-agent-architecture):

* fail-closed scope: a target not on the list is refused, not discouraged;
* allowlist of tools, an argument allowlist per intrusive tool, and a denylist of destructive flags;
* per-run timeout, global budget and a kill file checked before each step;
* output captured, hashed and appended to an append-only audit log;
* secrets redacted before anything is written.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Tools allowed by default (recon and discovery, non-destructive).
SAFE_TOOLS = {
    "nmap", "masscan", "rustscan", "httpx", "nuclei", "ffuf", "feroxbuster",
    "gobuster", "whatweb", "wafw00f", "sslscan", "testssl", "nikto", "katana",
    "subfinder", "amass", "dnsx", "dig", "host", "whois", "curl", "openssl",
}
# Tools that need --allow-intrusive and a per-run cap.
INTRUSIVE_TOOLS = {"sqlmap", "hydra", "medusa", "impacket-", "nxc", "crackmapexec", "smbclient", "ssh-audit"}
# Flags that change state or flood. Refused regardless of tool.
DENY_FLAGS = re.compile(
    r"(^|[\s=])(--flood|--os-shell|--os-pwn|--sql-shell|--file-write|--file-dest|"
    r"--dump|--dump-all|--passwords|--all|--batch-wizard|--drop|--delete|--truncate|"
    r"-T5|--script\s*=\s*\S*(dos|flood|brute)|--max-rate\s+[0-9]{5,}|-b\b)",
    re.I,
)
REDACT = re.compile(r"(authorization|cookie|x-api-key|token|password)\s*[:=]\s*\S+", re.I)


@dataclass(frozen=True)
class ArgRules:
    """What an intrusive tool may be told to do.

    ``flags`` are the switches allowed without a value, ``values`` are the switches that take
    one value (``None`` allows any value such as a target URL, a set allows only those).
    ``positional_max`` is how many bare words (host, service) may follow. Names are
    case-sensitive because single-letter flags such as hydra's ``-p`` and ``-P`` differ.
    """

    flags: frozenset[str] = frozenset()
    values: dict[str, frozenset[str] | None] = field(default_factory=dict)
    positional_max: int = 0


# Allowlist for the intrusive path. A flag that is not here is refused even though DENY_FLAGS
# does not name it: the safe-proof mode is "run only invariants we wrote down", not "block the
# destructive flags someone remembered". sqlmap is limited to boolean-based detection.
INTRUSIVE_ARGS: dict[str, ArgRules] = {
    "sqlmap": ArgRules(
        flags=frozenset({"batch", "flush-session"}),
        values={
            "u": None, "url": None, "data": None,
            "level": frozenset({"1"}), "risk": frozenset({"1"}),
            "technique": frozenset({"B", "BE", "BES", "BT"}),
            "threads": frozenset({"1", "2", "3", "4"}),
        },
    ),
    "hydra": ArgRules(
        flags=frozenset({"f", "V", "q"}),
        values={"l": None, "p": None, "s": None, "t": frozenset({"1", "2"}),
                "w": frozenset({"1", "5", "10"})},
        positional_max=2,
    ),
    "medusa": ArgRules(
        flags=frozenset({"f", "v"}),
        values={"h": None, "u": None, "p": None, "M": None, "n": None,
                "t": frozenset({"1", "2"})},
    ),
    "nxc": ArgRules(
        values={"u": None, "p": None, "H": None, "d": None, "local-auth": None},
        positional_max=2,
    ),
    "crackmapexec": ArgRules(
        values={"u": None, "p": None, "H": None, "d": None, "local-auth": None},
        positional_max=2,
    ),
    "smbclient": ArgRules(
        values={"U": None, "c": frozenset({"ls", "dir"})},
        positional_max=1,
    ),
    "ssh-audit": ArgRules(
        flags=frozenset({"1", "2", "j", "n", "v"}),
        values={"p": None, "t": None},
        positional_max=1,
    ),
}


def intrusive_args_violation(tool: str, args: list[str]) -> str | None:
    """Return why ``tool`` may not run with ``args``, or None when the invocation is allowlisted."""
    rules = INTRUSIVE_ARGS.get(tool)
    if rules is None:
        return f"no argument allowlist for intrusive tool: {tool}"
    positionals = 0
    index = 0
    while index < len(args):
        token = str(args[index])
        index += 1
        if token.startswith("@"):
            return f"response-file indirection is not allowed: {token[:60]}"
        if not token.startswith("-"):
            positionals += 1
            if positionals > rules.positional_max:
                return f"too many positional arguments for {tool}: {token[:60]}"
            continue
        name, has_value, value = token.lstrip("-").partition("=")
        if name in rules.flags:
            if has_value:
                return f"{tool} does not take a value for -{name}: {token[:60]}"
            continue
        if name in rules.values:
            allowed = rules.values[name]
            if not has_value:
                if index >= len(args):
                    return f"{tool} -{name} needs a value"
                value = str(args[index])
                index += 1
            if allowed is not None and value not in allowed:
                return f"{tool} does not allow -{name}={value[:40]}"
            continue
        return f"argument not in the allowlist of {tool}: {token[:60]}"
    return None


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def redact(text: str) -> str:
    return REDACT.sub(r"\1: <redacted>", text)


class Scope:
    """Fail-closed scope: domains (suffix match) and CIDRs."""

    def __init__(self, path: str | None = None, entries: list[str] | None = None):
        self.domains: list[str] = []
        self.networks: list[ipaddress._BaseNetwork] = []
        for line in (Path(path).read_text(encoding="utf-8").splitlines() if path else []):
            line = line.split("#", 1)[0].strip()
            if line:
                self.add(line)
        for entry in entries or []:
            self.add(entry)
        if not self.domains and not self.networks:
            raise SystemExit("scope is empty: pass --scope FILE or at least one target")

    def add(self, entry: str) -> None:
        entry = entry.strip().lower()
        if not entry:
            return
        if "/" in entry or re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", entry):
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
                return
            except ValueError:
                pass
        self.domains.append(entry)

    def allows(self, value: str) -> bool:
        value = value.strip().lower()
        if not value:
            return False
        host = value
        if "://" in host:
            host = urllib.parse.urlsplit(host).hostname or ""
        host = host.split(":", 1)[0].strip("[]")
        try:
            address = ipaddress.ip_address(host)
            return any(address in net for net in self.networks)
        except ValueError:
            pass
        for domain in self.domains:
            if host == domain or host.endswith("." + domain):
                return True
        return False

    def describe(self) -> str:
        return f"{len(self.domains)} domains, {len(self.networks)} networks"


def looks_like_target(token: str) -> bool:
    if "://" in token:
        return True
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?", token):
        return True
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", token, re.I))


@dataclass
class Step:
    tool: str
    args: list[str]
    purpose: str
    timeout: int = 300
    intrusive: bool = False
    expect: str = "text"


@dataclass
class Run:
    step: Step
    command: list[str]
    rc: int
    stdout: str
    stderr: str
    elapsed: float
    out_sha256: str
    started_at: str
    scope: str
    refusals: list[str] = field(default_factory=list)


class Runner:
    def __init__(self, scope: Scope, auditor: Path, kill_file: Path | None = None,
                 allow_intrusive: bool = False, max_runs: int = 40, rate: float = 1.0):
        self.scope = scope
        self.auditor = auditor
        self.kill_file = kill_file
        self.allow_intrusive = allow_intrusive
        self.max_runs = max_runs
        self.rate = rate
        self.runs: list[Run] = []

    # -- policy -----------------------------------------------------------
    def _check_tool(self, step: Step) -> str | None:
        if not shutil.which(step.tool):
            return f"tool not installed: {step.tool}"
        if step.intrusive or step.tool.startswith(tuple(INTRUSIVE_TOOLS)):
            if not self.allow_intrusive:
                return f"intrusive tool needs --allow-intrusive: {step.tool}"
        elif step.tool not in SAFE_TOOLS:
            return f"tool not in allowlist: {step.tool}"
        joined = " ".join(step.args)
        if step.intrusive or step.tool.startswith(tuple(INTRUSIVE_TOOLS)):
            problem = intrusive_args_violation(step.tool, step.args)
            if problem:
                return problem
        # Second layer: the flags that are destructive or flooding in any tool.
        if DENY_FLAGS.search(joined):
            return f"denied flag in args: {joined[:120]}"
        return None

    def _check_targets(self, step: Step) -> list[str]:
        bad = []
        for token in step.args:
            if looks_like_target(token) and not self.scope.allows(token):
                bad.append(token)
        return bad

    # -- execution --------------------------------------------------------
    def run(self, step: Step) -> Run:
        refusals = []
        if len(self.runs) >= self.max_runs:
            refusals.append(f"budget reached ({self.max_runs} runs)")
        if self.kill_file and self.kill_file.exists():
            refusals.append("kill file present")
        problem = self._check_tool(step)
        if problem:
            refusals.append(problem)
        out_of_scope = self._check_targets(step)
        if out_of_scope:
            refusals.append(f"out-of-scope targets: {', '.join(out_of_scope)}")
        command = [step.tool, *step.args]
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if refusals:
            run = Run(step, command, -1, "", "; ".join(refusals), 0.0, "", started,
                      self.scope.describe(), refusals)
            self.runs.append(run)
            self._audit(run)
            return run
        start = time.perf_counter()
        try:
            proc = subprocess.run(command, capture_output=True, text=True,
                                  timeout=step.timeout, check=False)
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            rc, out, err = 124, (exc.stdout or ""), "timeout"
        elapsed = time.perf_counter() - start
        out = redact(out)
        err = redact(err)
        run = Run(step, command, rc, out, err, elapsed, sha256(out), started,
                  self.scope.describe())
        self.runs.append(run)
        self._audit(run)
        time.sleep(1.0 / self.rate if self.rate > 0 else 0)
        return run

    def _audit(self, run: Run) -> None:
        record = {
            "at": run.started_at,
            "tool": run.step.tool,
            "purpose": run.step.purpose,
            "command": run.command,
            "rc": run.rc,
            "elapsed_s": round(run.elapsed, 3),
            "stdout_sha256": run.out_sha256,
            "scope": run.scope,
            "refusals": run.refusals,
        }
        self.auditor.parent.mkdir(parents=True, exist_ok=True)
        with self.auditor.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def ledger_rows(self) -> list[dict[str, Any]]:
        rows = []
        for run in self.runs:
            status = "refused" if run.refusals else ("ok" if run.rc == 0 else "failed")
            rows.append({
                "surface_id": "",
                "asset": " ".join(t for t in run.step.args if looks_like_target(t)) or "n/a",
                "observation": f"{run.step.tool}: {run.step.purpose}",
                "source": f"runner:{run.out_sha256[:12]}",
                "hypothesis": run.step.expect,
                "priority": "high" if run.step.intrusive else "normal",
                "verdict": "pending" if status == "ok" else status,
                "oracle": "",
                "evidence": f"rc={run.rc} elapsed={run.elapsed:.2f}s",
                "owner": "",
                "gap_reason": "; ".join(run.refusals),
            })
        return rows
