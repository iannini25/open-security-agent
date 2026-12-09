"""Install Open Security Agent skills, agents, and rules as a plugin across coding agents."""
import filecmp
import shutil
import tempfile
from pathlib import Path

from . import catalog
from .inputs import is_link

SUPPORTED_CLIENTS = (
    "all",
    "claude",
    "codex",
    "antigravity",
    "cursor",
    "windsurf",
    "copilot",
    "gemini",
    "opencode",
    "deepseek",
)
ALL_TARGETS = (
    "claude",
    "codex",
    "antigravity",
    "cursor",
    "windsurf",
    "copilot",
    "gemini",
    "opencode",
    "deepseek",
)
SKILL_ROOTS = {
    "claude": ".claude/skills",
    "codex": ".agents/skills",
    "antigravity": ".agents/skills",
    "cursor": ".agents/skills",
    "windsurf": ".agents/skills",
    "copilot": ".agents/skills",
    "gemini": ".agents/skills",
    "opencode": ".agents/skills",
    "deepseek": ".dsh/skills",
}

WINDSURF_RULE = """---
trigger: model_decision
description: Apply Open Security Agent adversarial Red Team review, Phase 0 discovery, and evidence-backed remediation when reviewing security, architecture, or configs.
---

Use the Open Security Agent skills installed in `.agents/skills/` starting with `cybersec-discovery` for Phase 0 stack fingerprinting and trust-boundary mapping. Follow the adaptive workflow: Discover -> Threat Model -> Multi-Layer Trace -> Independent Verification -> Boundary Fix -> Retest.
"""

COPILOT_INSTRUCTIONS = """---
applyTo: "**"
---

# Open Security Agent

When performing a security review, architecture audit, or vulnerability fix, follow the Open Security Agent skills installed in `.agents/skills/`. Start with `cybersec-discovery` to fingerprint the stack, map trust boundaries and STRIDE threats, and select the matching specialist playbooks (`cybersec-web-api`, `cybersec-architecture`, `cybersec-infrastructure`, `cybersec-dependencies`, `cybersec-ai-mcp`, `cybersec-audit`, `cybersec-retest`). Keep findings anchored to file/line or JSON-pointer evidence and verify fixes with benign regression tests.
"""

ANTIGRAVITY_RULE = """# Open Security Agent

For security reviews and architecture audits, start with the `cybersec-discovery` skill in `.agents/skills/` to fingerprint the software stack, map trust boundaries and STRIDE threats, and select the matching specialist playbooks. Run `uvx open-security-agent@0.17.0 search "<topic>"` to query the bundled knowledge catalog. Challenge every finding against evidence before proposing fixes and verify remediations with regression tests.
"""


def _dir_identical(source: Path, target: Path) -> bool:
    if target.is_symlink() or not target.is_dir():
        return False
    if any(is_link(p) or not (p.is_dir() or p.is_file()) for p in target.rglob("*")):
        return False
    src_files = {p.relative_to(source) for p in source.rglob("*") if p.is_file()}
    dst_files = {p.relative_to(target) for p in target.rglob("*") if p.is_file()}
    return src_files == dst_files and all(
        filecmp.cmp(source / rel, target / rel, shallow=False) for rel in src_files
    )


def _check_no_symlinks(base: Path, target: Path) -> None:
    rel = target.relative_to(base)
    cursor = base
    for part in rel.parts:
        cursor = cursor / part
        if is_link(cursor):
            raise ValueError(f"Refusing to write through symlink: {cursor}")


def _stage_dir(project: Path, source: Path, target: Path, force: bool, pending: list, unchanged: list) -> None:
    _check_no_symlinks(project, target)
    if target.exists():
        if not target.is_dir():
            raise ValueError(f"Expected an existing directory at {target}")
        if _dir_identical(source, target):
            unchanged.append(target.relative_to(project).as_posix())
            return
        if not force:
            raise ValueError(f"A different version already exists in {target}. Use --force to overwrite.")
    pending.append(("dir", source, target))


def _stage_bytes(project: Path, payload: bytes, target: Path, force: bool, pending: list, unchanged: list) -> None:
    _check_no_symlinks(project, target)
    if target.exists():
        if not target.is_file():
            raise ValueError(f"Expected an existing regular file at {target}")
        if target.stat().st_size == len(payload) and target.read_bytes() == payload:
            unchanged.append(target.relative_to(project).as_posix())
            return
        if not force:
            raise ValueError(f"A different file already exists at {target}. Use --force to overwrite.")
    pending.append(("bytes", payload, target))


def install_plugin(client: str = "all", project: Path | None = None, force: bool = False) -> dict:
    """Install Open Security Agent skills, agents, and rules into a target project."""
    if client not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported client {client!r}. Choose from: {', '.join(SUPPORTED_CLIENTS)}")
    target_project = (project or Path.cwd()).resolve()
    if not target_project.is_dir():
        raise ValueError(f"Target project directory does not exist: {target_project}")

    root = catalog.ROOT
    skills_dir = root / "skills"
    skills = sorted(p for p in skills_dir.iterdir() if p.is_dir() and (p / "SKILL.md").is_file())
    if not skills:
        raise ValueError("No bundled skills found in package.")

    clients = ALL_TARGETS if client == "all" else (client,)
    pending: list = []
    unchanged: list[str] = []
    staged_targets: set[Path] = set()

    def queue_dir(source: Path, dest: Path) -> None:
        if dest in staged_targets:
            return
        staged_targets.add(dest)
        _stage_dir(target_project, source, dest, force, pending, unchanged)

    def queue_bytes(payload: bytes, dest: Path) -> None:
        if dest in staged_targets:
            return
        staged_targets.add(dest)
        _stage_bytes(target_project, payload, dest, force, pending, unchanged)

    for name in clients:
        skill_dest_root = target_project / SKILL_ROOTS[name]
        for skill in skills:
            queue_dir(skill, skill_dest_root / skill.name)

        if name == "claude":
            claude_agents = root / ".claude" / "agents"
            if claude_agents.is_dir():
                for agent_file in sorted(claude_agents.glob("open-security-agent-*.md")):
                    queue_bytes(agent_file.read_bytes(), target_project / ".claude" / "agents" / agent_file.name)
        elif name == "codex":
            codex_agents = root / ".codex" / "agents"
            if codex_agents.is_dir():
                for agent_file in sorted(codex_agents.glob("open-security-agent-*.toml")):
                    queue_bytes(agent_file.read_bytes(), target_project / ".codex" / "agents" / agent_file.name)
        elif name == "cursor":
            cursor_rule = root / ".cursor" / "rules" / "open_security_agent.mdc"
            if cursor_rule.is_file():
                queue_bytes(cursor_rule.read_bytes(), target_project / ".cursor" / "rules" / cursor_rule.name)
        elif name == "windsurf":
            queue_bytes(WINDSURF_RULE.encode("utf-8"), target_project / ".windsurf" / "rules" / "open-security-agent.md")
        elif name == "copilot":
            queue_bytes(
                COPILOT_INSTRUCTIONS.encode("utf-8"),
                target_project / ".github" / "instructions" / "open-security-agent.instructions.md",
            )
        elif name == "antigravity":
            queue_bytes(ANTIGRAVITY_RULE.encode("utf-8"), target_project / ".agents" / "rules" / "open-security-agent.md")

    installed: list[str] = []
    for kind, src_or_bytes, dest in pending:
        _check_no_symlinks(target_project, dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".osa-install-", dir=dest.parent) as tmp:
            stage = Path(tmp) / "incoming"
            if kind == "dir":
                shutil.copytree(src_or_bytes, stage)
                previous = Path(tmp) / "previous"
                if dest.exists():
                    dest.rename(previous)
                try:
                    stage.rename(dest)
                except OSError:
                    if previous.exists():
                        previous.rename(dest)
                    raise
            else:
                stage.write_bytes(src_or_bytes)
                stage.replace(dest)
        installed.append(dest.relative_to(target_project).as_posix())

    return {
        "schema": "open-security-agent/plugin-install@1",
        "project": target_project.as_posix(),
        "clients": list(clients),
        "installed_count": len(installed),
        "unchanged_count": len(unchanged),
        "installed": sorted(installed),
        "unchanged": sorted(unchanged),
    }
