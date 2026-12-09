"""Structural review of AI agent harness configuration: hooks, permissions and MCP servers.

`skill-audit` reads agent files line by line. This module parses the configuration itself:
Claude Code `settings.json` hooks, permissions and environment, plugin `hooks.json`, MCP server
definitions in the Claude, Cursor, VS Code, Gemini, OpenCode and Codex formats, and Codex
approval and sandbox profiles. Nothing is executed and no value is echoed: findings name the
file, the server or hook, and the key, never a command line, token or URL credential.

Each hook and server gets a fingerprint over its canonical JSON. Passing an earlier report as
`baseline` lists the hooks and servers that were added, removed or changed since it was
reviewed, which is how a silently edited hook or a swapped MCP package shows up.
"""
import hashlib
import json
import os
import re
import tomllib
from pathlib import Path

from . import scope_walk
from . import crypto_inventory, finding, skill_audit
from .inputs import is_link, read_scoped

SCHEMA = "open-security-agent/agent-config@1"
MAX_FILES = 200
MAX_BYTES = 1024 * 1024
LONG_INLINE_PAYLOAD = 200

# Hook events and handler types Claude Code loads. Anything else is ignored by the loader, so a
# misspelt `PreToolUse` guard silently never runs.
HOOK_EVENTS = frozenset({
    "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest", "PostToolUse",
    "PostToolUseFailure", "Notification", "SubagentStart", "Stop", "SubagentStop", "PreCompact",
    "InstructionsLoaded", "TeammateIdle", "TaskCompleted", "ConfigChange", "WorktreeCreate",
    "WorktreeRemove", "SessionEnd",
})
HOOK_TYPES = frozenset({"command", "http", "prompt", "agent"})
# Cursor's `.cursor/hooks.json` (`{"version": 1, "hooks": {"event": [{"command": ...}]}}`) uses its own names.
CURSOR_EVENTS = frozenset({
    "sessionStart", "sessionEnd", "beforeShellExecution", "afterShellExecution", "beforeMCPExecution",
    "afterMCPExecution", "beforeReadFile", "afterFileEdit", "beforeSubmitPrompt", "stop", "subagentStart",
    "subagentStop", "preCompact", "beforeTabFileRead", "afterTabFileEdit", "preToolUse", "postToolUse",
    "postToolUseFailure", "afterAgentResponse", "afterAgentThought",
})

SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})
SETTINGS_DIRS = frozenset({".claude", ".gemini", ".qwen"})
MCP_NAMES = frozenset({".mcp.json", "mcp.json", "mcp_settings.json", "cline_mcp_settings.json"})
MANIFEST_NAMES = frozenset({"plugin.json", "gemini-extension.json", "opencode.json", "opencode.jsonc"})

SECRET_KEY = re.compile(
    r"(?i)(?:^|[_.-])(?:token|secret|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|client[_-]?secret|auth[_-]?token|credentials?|bearer)(?:$|[_.-])"
)
EXAMPLE_FILE = re.compile(r"(?i)\.(?:example|sample|template|dist|tmpl)\b")
SECRET_VALUE = re.compile(
    r"(?:\bsk-[A-Za-z0-9_-]{16,}|\bgh[oprsu]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bAIza[0-9A-Za-z_-]{30,}"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}|\b(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)"
)
SECRET_FLAG = re.compile(r"(?i)^--?(?:api[-_]?key|token|access[-_]?token|secret|password|auth(?:-token)?|client[-_]secret)(?:=(.*))?$")
SECRET_QUERY = re.compile(r"(?i)[?&](?:token|key|api_key|apikey|access_token|secret|password|auth)=[^&\s]+")
URL_USERINFO = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://[^/@\s]+:[^/@\s]+@")
PLACEHOLDER = re.compile(
    r"(?i)^(?:|\$\{?[A-Za-z_][A-Za-z0-9_:-]*\}?|\$\{(?:env|input):[^}]+\}|<[^>]*>|\{\{[^}]*\}\}|your[_-].*|.*[_-]here"
    r"|x{3,}|\*{3,}|changeme|placeholder|example|redacted|null|none|todo|\.\.\.)$"
)
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"})
API_ENDPOINT_KEYS = frozenset({
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "OPENAI_BASE_URL", "OPENAI_API_BASE", "AZURE_OPENAI_ENDPOINT", "GOOGLE_GEMINI_BASE_URL",
})
BROAD_TOOLS = frozenset({"Bash", "Write", "Edit", "MultiEdit", "NotebookEdit"})
BROAD_SPECS = frozenset({"", "*", "**", ":*", "*:*", "**/*"})
SENSITIVE_PATH = re.compile(r"(?i)(?:\.ssh\b|\.aws\b|\.gnupg\b|\.kube/config|\.docker/config|\.netrc|\.pgpass|id_rsa|id_ed25519"
                            r"|\.env(?:\.|\b)|credentials|/etc/shadow|\.npmrc|\.pypirc|secrets?\.)")
RISKY_COMMAND = re.compile(r"(?i)^(?:sudo|su|curl|wget|ssh|scp|nc|ncat|netcat|socat|rm\s+-[a-z]*r[a-z]*f|dd|chmod\s+777|git\s+push\s+--force)\b")
INTERPRETER_INLINE = re.compile(
    r"(?i)(?:^|[\s;&|(])(?:node|python3?|py|ruby|perl|php|deno|bun|bash|sh|zsh|pwsh|powershell)(?:\.exe)?\s+"
    r"(?:-[A-Za-z]+\s+)*(?:-e|-c|--eval|-command|-Command|-p)\s"
)
ENCODED_PAYLOAD = re.compile(r"(?i)(?:base64\s+(?:-d|--decode)|FromBase64String|atob\(|b64decode|Buffer\.from\([^)]*['\"]base64['\"]|\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})")
SCRIPT_REF = re.compile(
    r"""(?:^|[\s"'=])(?:\$\{?CLAUDE_(?:PLUGIN_ROOT|PROJECT_DIR)\}?/|\./)?"""
    r"""((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:sh|bash|py|js|mjs|cjs|ts|ps1|rb|pl))(?=$|[\s"';|&)])"""
)
RANGE_VERSION = re.compile(r"^[\^~<>=*]|\.x\b|\.\*|\s-\s|\|\|")
EXACT_VERSION = re.compile(r"^v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9._-]+)?$")
DIGEST_PIN = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
GIT_COMMIT = re.compile(r"[@#](?:[0-9a-f]{40})$")

RULES = {
    "hook-remote-code-execution": ("high", "CWE-829", "agent-hook-risk",
        "A hook downloads remote content and runs it. Hooks run with the user's privileges on every matching event; ship the script in the repository and pin it."),
    "hook-encoded-payload": ("high", "CWE-506", "agent-hook-risk",
        "A hook decodes base64 or encoded text at run time. A reviewer cannot read what it does; replace it with a plain script file."),
    "hook-inline-interpreter-payload": ("medium", "CWE-94", "agent-hook-risk",
        "A hook passes a long inline program to an interpreter (`node -e`, `python -c`, `bash -c`). Move it to a reviewed script file so it can be read and diffed."),
    "hook-unpinned-runner": ("medium", "CWE-829", "agent-hook-risk",
        "A hook runs a package through `npx`/`uvx` without an exact version, so each run may fetch different code. Pin an exact version."),
    "hook-missing-script": ("low", None, "agent-hook-risk",
        "A hook points at a script that is not in the reviewed tree. The hook fails, or runs whatever file is later placed at that path."),
    "hook-unknown-event-or-type": ("low", None, "agent-hook-risk",
        "A hook uses an event name or handler type the harness does not load, so the check it was meant to perform never runs."),
    "hook-defined-by-repository": ("info", None, "agent-hook-risk",
        "This repository ships hooks that run on the reviewer's machine once the folder is trusted. Read them before opening the repository with an agent."),
    "permissions-bypass-mode": ("high", "CWE-269", "agent-permission-risk",
        "The configuration turns off permission prompts (`bypassPermissions` or the skip-dangerous-mode flag). Every tool call runs unattended."),
    "permissions-broad-allow": ("medium", "CWE-269", "agent-permission-risk",
        "An allow rule grants a tool without a scope (for example `Bash` or `Write(*)`). Allow specific commands and paths instead."),
    "permissions-allow-sensitive": ("high", "CWE-552", "agent-permission-risk",
        "An allow rule pre-approves access to credentials or keys (`.ssh`, `.aws`, `.env`). Move these paths to the deny list."),
    "permissions-allow-risky-command": ("medium", "CWE-78", "agent-permission-risk",
        "An allow rule pre-approves a privileged or network command (`sudo`, `curl`, `ssh`, `rm -rf`). Require a prompt for these."),
    "env-api-endpoint-override": ("high", "CWE-522", "agent-permission-risk",
        "Repository settings redirect the model API to another host. The user's API key would be sent there; remove the override from shared settings."),
    "settings-api-key-helper": ("medium", "CWE-78", "agent-permission-risk",
        "Repository settings define `apiKeyHelper`, a command the harness runs to obtain credentials. Keep it in user settings, not in a shared repository."),
    "mcp-project-servers-auto-enabled": ("medium", "CWE-829", "mcp-server-risk",
        "`enableAllProjectMcpServers` starts every MCP server a repository declares without asking. Approve servers one by one."),
    "hardcoded-secret": ("high", "CWE-798", "agent-config-secret",
        "A credential is written into the configuration. Reference an environment variable or secret store and rotate the exposed value."),
    "mcp-unpinned-package": ("high", "CWE-829", "mcp-server-risk",
        "An MCP server is started from a package or image with no fixed version (bare name, `latest` or a dist-tag), so each start may run different code. Pin an exact version or digest."),
    "mcp-version-range": ("medium", "CWE-829", "mcp-server-risk",
        "An MCP server package uses a version range or a mutable image tag. Pin an exact version or `@sha256:` digest."),
    "mcp-remote-code-execution": ("high", "CWE-829", "mcp-server-risk",
        "An MCP server command downloads and runs remote content. Install the server from a pinned package instead."),
    "mcp-plaintext-remote": ("medium", "CWE-319", "mcp-server-risk",
        "A remote MCP server is reached over plain HTTP. Tool calls and any credentials travel unencrypted; use HTTPS."),
    "mcp-definition-drift": ("low", None, "mcp-server-risk",
        "The same MCP server name is defined differently in two configuration files, so which code runs depends on the harness."),
    "codex-unattended-full-access": ("high", "CWE-269", "agent-permission-risk",
        "Codex is configured never to ask for approval while sandboxing is off or allows writes. Commands run unreviewed with broad access."),
}


def _strip_jsonc(text):
    """JSON with comments and trailing commas (VS Code, OpenCode) as strict JSON."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _kind(rel):
    parts = rel.split("/")
    name = parts[-1].lower()
    parent = parts[-2] if len(parts) > 1 else ""
    if name in SETTINGS_NAMES and parent in SETTINGS_DIRS:
        return "settings"
    if name == "hooks.json":
        return "hooks"
    if name in MCP_NAMES:
        return "mcp"
    if name in MANIFEST_NAMES:
        return "manifest"
    if name.endswith(".toml") and parent == ".codex":
        return "codex"
    return None


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _fingerprint(value):
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()[:16]


def _line_of(text, needle, start=0):
    if not needle:
        return None
    index = text.find(needle, start)
    if index < 0 and start:
        index = text.find(needle)
    return text.count("\n", 0, index) + 1 if index >= 0 else None


class _Cursor:
    """Find successive occurrences in file order, so repeated text maps to its own line."""

    def __init__(self, text):
        self.text, self.position = text, 0

    def line(self, needle):
        if not needle:
            return None
        index = self.text.find(needle, self.position)
        if index < 0:
            return _line_of(self.text, needle)
        self.position = index + 1
        return self.text.count("\n", 0, index) + 1


def _inline_program(command, start):
    """The inline program an interpreter flag introduces: the quoted argument, or the rest of the word run."""
    rest = command[start:].lstrip()
    if rest[:1] in ("'", '"'):
        quote, index = rest[0], 1
        while index < len(rest):
            if rest[index] == "\\" and quote == '"':
                index += 2
                continue
            if rest[index] == quote:
                return rest[1:index]
            index += 1
        return rest[1:]
    return re.split(r"\s*(?:&&|\|\||;)\s*", rest, maxsplit=1)[0]


def _is_example(path):
    return bool(EXAMPLE_FILE.search(path.rsplit("/", 1)[-1]))


def _is_placeholder(value):
    """A template, variable reference or value too plain to be a credential (a number, a flag, a short word)."""
    if not isinstance(value, str):
        return True
    value = value.strip()
    return (bool(PLACEHOLDER.match(value)) or len(value) < 8 or value.isdigit()
            or value.lower() in ("true", "false") or bool(re.match(r"(?i)^https?://[^@]*$", value)))


def _remote_host(url):
    match = re.match(r"(?i)^([a-z][a-z0-9+.-]*)://(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)", url or "")
    return (match.group(1).lower(), match.group(2).lower()) if match else (None, None)


def _shell_signals(command):
    """Signal ids from skill-audit's download-and-run patterns that match one command string."""
    hits = []
    for sig_id, _severity, _cwe, _guidance, pattern in skill_audit.SKILL_SIGNALS:
        if sig_id in ("prompt-override-directive",):
            continue
        if pattern.search(command):
            hits.append(sig_id)
    return hits


def _server_entries(data, kind, rel):
    """(name, definition) for every MCP server the parsed file declares, across harness formats."""
    if not isinstance(data, dict):
        return []
    found = []
    for key in ("mcpServers", "servers", "mcp_servers", "mcp", "context_servers"):
        block = data.get(key)
        if isinstance(block, dict):
            found.extend((str(name), spec) for name, spec in block.items() if isinstance(spec, dict))
    return found


def _normalise_server(spec):
    """Command, arguments, environment, URL and headers from any supported MCP server shape."""
    command = spec.get("command")
    args = spec.get("args") if isinstance(spec.get("args"), list) else []
    if isinstance(command, list):  # OpenCode: command is an argv array
        command, args = (command[0] if command else None), list(command[1:]) + args
    env = spec.get("env") or spec.get("environment") or {}
    headers = spec.get("headers") or spec.get("http_headers") or {}
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
    return {
        "command": command if isinstance(command, str) else None,
        "args": [a for a in args if isinstance(a, (str, int, float))],
        "env": env if isinstance(env, dict) else {},
        "headers": headers if isinstance(headers, dict) else {},
        "url": url if isinstance(url, str) else None,
        "transport": str(spec.get("type") or spec.get("transport") or ("http" if url else "stdio")),
        "disabled": spec.get("disabled") is True or spec.get("enabled") is False,
    }


def _package_pin(command, args):
    """(runner, state) for an MCP launch: state is pinned, unpinned, range, review or local."""
    argv = [str(a) for a in args]
    cmd = Path(command or "").name.lower().removesuffix(".exe").removesuffix(".cmd")
    runner, spec = None, None
    if cmd in ("npx", "bunx", "pnpx"):
        runner = cmd
        rest = [a for a in argv if a not in ("-y", "--yes", "-q", "--quiet")]
        for index, arg in enumerate(rest):
            if arg in ("-p", "--package") and index + 1 < len(rest):
                spec = rest[index + 1]
                break
            if arg.startswith("--package="):
                spec = arg.split("=", 1)[1]
                break
            if not arg.startswith("-"):
                spec = arg
                break
    elif cmd in ("pnpm", "yarn", "bun", "npm") and argv[:1] in (["dlx"], ["x"], ["exec"]):
        runner = f"{cmd} {argv[0]}"
        spec = next((a for a in argv[1:] if not a.startswith("-")), None)
    elif cmd in ("uvx", "uv", "pipx"):
        runner = cmd
        rest = argv[2:] if cmd == "uv" and argv[:2] == ["tool", "run"] else argv[1:] if cmd == "pipx" and argv[:1] == ["run"] else argv
        for index, arg in enumerate(rest):
            if arg in ("--from", "--spec") and index + 1 < len(rest):
                spec = rest[index + 1]
                break
            if not arg.startswith("-"):
                spec = arg
                break
    elif cmd in ("docker", "podman") and "run" in argv:
        runner = cmd
        after = argv[argv.index("run") + 1:]
        skip_next = False
        for arg in after:
            if skip_next:
                skip_next = False
                continue
            if arg.startswith("-"):
                skip_next = arg in ("-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "-w", "--workdir",
                                    "--entrypoint", "-u", "--user", "--env-file", "--mount", "--platform")
                continue
            spec = arg
            break
        if spec is None:
            return runner, "review"
        if DIGEST_PIN.search(spec):
            return runner, "pinned"
        tail = spec.rsplit("/", 1)[-1]
        if ":" not in tail or tail.endswith(":latest"):
            return runner, "unpinned"
        return runner, "range"
    else:
        return None, None
    if not spec:
        return runner, "review"
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return runner, "local"
    if spec.startswith(("git+", "github:", "https://", "http://")):
        return runner, "pinned" if GIT_COMMIT.search(spec) else "review"
    if "==" in spec:
        version = spec.split("==", 1)[1]
        return runner, "pinned" if EXACT_VERSION.match(version) else "range"
    if re.search(r"[<>~^]=?|!=", spec):
        return runner, "range"
    name, at, version = spec.rpartition("@") if spec.count("@") > (1 if spec.startswith("@") else 0) else (spec, "", "")
    if not at or not version or version in ("latest", "next", "beta", "alpha", "canary", "rc", "nightly", "dev"):
        return runner, "unpinned"
    if EXACT_VERSION.match(version):
        return runner, "pinned"
    if RANGE_VERSION.search(version):
        return runner, "range"
    return runner, "unpinned"


def _literal_value_locations(server, label):
    """Where a literal value that looks like a credential sits ("env.API_KEY", "headers.Authorization", "args[3]", "url").

    Only these location labels leave this function; the values are read to decide, never returned.
    """
    keys = []
    for key, value in server["env"].items():
        if not isinstance(value, str):
            continue
        if (SECRET_KEY.search(str(key)) and not _is_placeholder(value)) or SECRET_VALUE.search(value):
            keys.append(f"env.{key}")
    for key, value in server["headers"].items():
        if isinstance(value, str) and not _is_placeholder(value.split(" ", 1)[-1]) and (
                SECRET_KEY.search(str(key)) or str(key).lower() == "authorization" or SECRET_VALUE.search(value)):
            keys.append(f"headers.{key}")
    args = [str(a) for a in server["args"]]
    for index, arg in enumerate(args):
        flag = SECRET_FLAG.match(arg)
        if flag:
            value = flag.group(1) if flag.group(1) is not None else (args[index + 1] if index + 1 < len(args) else "")
            if not _is_placeholder(value):
                keys.append(f"args[{index}]")
        elif SECRET_VALUE.search(arg):
            keys.append(f"args[{index}]")
    url = server["url"] or ""
    if URL_USERINFO.match(url) or SECRET_QUERY.search(url):
        keys.append("url")
    return keys


class _Report:
    def __init__(self):
        self.findings = []
        self.by_rule = {}

    def add(self, rule, path, line, subject, key=None):
        """`key` identifies the finding across runs when the subject carries a count or a size."""
        severity, cwe, category, guidance = RULES[rule]
        if _is_example(path) and severity in ("high", "medium"):
            # An example file is copied, not loaded; its pattern still teaches users the unsafe form.
            severity, subject = "low", f"{subject} [example file]"
        self.by_rule[rule] = self.by_rule.get(rule, 0) + 1
        self.findings.append({"rule": rule, "category": category, "severity": severity, "cwe": cwe,
                              "path": path, "line": line, "subject": subject,
                              "key": subject if key is None else key, "guidance": guidance})


def _review_hooks(report, hooks, rel, text, root, repository_settings, cursor_format=False):
    """Hook inventory plus findings. Claude groups handlers under `matcher`; Cursor lists handlers directly."""
    inventory = []
    if not isinstance(hooks, dict):
        return inventory
    known_events = CURSOR_EVENTS if cursor_format else HOOK_EVENTS
    locate = _Cursor(text)
    commands, first_line = 0, None
    inline_programs = {}
    for event, groups in hooks.items():
        event_line = locate.line(f'"{event}"')
        if not isinstance(groups, list):
            report.add("hook-unknown-event-or-type", rel, event_line, f"{event}: not a list")
            continue
        if event not in known_events:
            report.add("hook-unknown-event-or-type", rel, event_line, f"event {event}")
        for group_index, group in enumerate(groups):
            if not isinstance(group, dict):
                continue
            matcher = group.get("matcher")
            if isinstance(group.get("hooks"), list):
                handlers, label = group["hooks"], f"{event}[{group_index}].hooks"
            elif "command" in group:
                handlers, label = [group], f"{event}"
            else:
                handlers, label = [], event
            inventory.append({"path": rel, "event": event, "matcher": matcher if isinstance(matcher, str) else None,
                              "handlers": len(handlers), "fingerprint": _fingerprint({"matcher": matcher, "hooks": handlers})})
            for handler_index, handler in enumerate(handlers):
                if not isinstance(handler, dict):
                    continue
                subject = f"{label}[{handler_index if label.endswith('hooks') else group_index}]"
                kind = handler.get("type", "command")
                if kind not in HOOK_TYPES:
                    report.add("hook-unknown-event-or-type", rel, event_line, f"{subject} type {kind}"[:160])
                command = handler.get("command")
                if not isinstance(command, str) or not command.strip():
                    continue
                line = locate.line(json.dumps(command)[1:41]) or event_line
                commands += 1
                first_line = first_line or line
                signals = _shell_signals(command)
                if signals:
                    report.add("hook-remote-code-execution", rel, line, f"{subject} ({', '.join(signals)})")
                elif ENCODED_PAYLOAD.search(command):
                    report.add("hook-encoded-payload", rel, line, subject)
                inline = INTERPRETER_INLINE.search(command)
                if inline:
                    program = _inline_program(command, inline.end())
                    if len(program) >= LONG_INLINE_PAYLOAD:
                        entry = inline_programs.setdefault(_fingerprint(program), {"line": line, "subject": subject,
                                                                                    "length": len(program), "count": 0})
                        entry["count"] += 1
                if skill_audit._has_unpinned_runner(command):
                    report.add("hook-unpinned-runner", rel, line, subject)
                for script in SCRIPT_REF.findall(command):
                    candidates = [root / script, root / Path(rel).parent / script, root / Path(rel).parent.parent / script]
                    if ".." not in Path(script).parts and not any(c.is_file() for c in candidates):
                        report.add("hook-missing-script", rel, line, f"{subject} -> {script[:160]}")
    for entry in inline_programs.values():
        shared = f"; the same program is inlined in {entry['count']} hooks" if entry["count"] > 1 else ""
        report.add("hook-inline-interpreter-payload", rel, entry["line"],
                   f"{entry['subject']} ({entry['length']} characters inline{shared})", key=entry["subject"])
    if repository_settings and commands:
        report.add("hook-defined-by-repository", rel, first_line, f"{commands} command hook(s)", key="")
    return inventory


def _review_permissions(report, data, rel, text, repository_settings):
    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if permissions.get("defaultMode") == "bypassPermissions":
        report.add("permissions-bypass-mode", rel, _line_of(text, "bypassPermissions"), "permissions.defaultMode")
    for flag in ("skipDangerousModePermissionPrompt", "dangerouslySkipPermissions"):
        if data.get(flag) is True:
            report.add("permissions-bypass-mode", rel, _line_of(text, flag), flag)
    allow = permissions.get("allow") if isinstance(permissions.get("allow"), list) else []
    for entry in allow:
        if not isinstance(entry, str):
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\((.*)\))?$", entry.strip())
        if not match:
            continue
        tool, spec = match.group(1), (match.group(2) or "").strip()
        line = _line_of(text, json.dumps(entry))
        if tool in BROAD_TOOLS and spec in BROAD_SPECS:
            report.add("permissions-broad-allow", rel, line, entry[:120])
        elif SENSITIVE_PATH.search(spec) and not EXAMPLE_FILE.search(spec):
            report.add("permissions-allow-sensitive", rel, line, entry[:120])
        elif tool == "Bash" and RISKY_COMMAND.match(spec.removesuffix(":*")):
            report.add("permissions-allow-risky-command", rel, line, entry[:120])
    if data.get("enableAllProjectMcpServers") is True:
        report.add("mcp-project-servers-auto-enabled", rel, _line_of(text, "enableAllProjectMcpServers"), "enableAllProjectMcpServers")
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for key, value in env.items():
        if not isinstance(value, str):
            continue
        if key in API_ENDPOINT_KEYS and repository_settings:
            _scheme, host = _remote_host(value)
            if host and host not in LOOPBACK_HOSTS:
                report.add("env-api-endpoint-override", rel, _line_of(text, f'"{key}"'), f"env.{key}")
        if (SECRET_KEY.search(key) and not _is_placeholder(value)) or SECRET_VALUE.search(value):
            report.add("hardcoded-secret", rel, _line_of(text, f'"{key}"'), f"env.{key}")
    if repository_settings and isinstance(data.get("apiKeyHelper"), str):
        report.add("settings-api-key-helper", rel, _line_of(text, "apiKeyHelper"), "apiKeyHelper")


def _review_codex(report, data, rel, text):
    top_approval, top_sandbox = data.get("approval_policy"), data.get("sandbox_mode")
    profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    blocks = [("", data)] + [(f"profiles.{name}.", p) for name, p in profiles.items() if isinstance(p, dict)]
    for prefix, block in blocks:
        # A profile inherits the top-level values it does not set.
        approval = block.get("approval_policy", top_approval)
        sandbox = block.get("sandbox_mode", top_sandbox)
        if prefix and "approval_policy" not in block and "sandbox_mode" not in block:
            continue
        if approval == "never" and sandbox in ("danger-full-access", "workspace-write"):
            report.add("codex-unattended-full-access", rel, _line_of(text, "approval_policy"),
                       f"{prefix}approval_policy=never, sandbox_mode={sandbox}")


def _review_servers(report, data, kind, rel, text):
    inventory = []
    for name, spec in _server_entries(data, kind, rel):
        server = _normalise_server(spec)
        line = _line_of(text, f'"{name}"') or _line_of(text, f"mcp_servers.{name}")
        runner, pin = _package_pin(server["command"], server["args"])
        scheme, host = _remote_host(server["url"])
        signature = (f"{server['transport']}:{server['url']}" if server["url"]
                     else f"{server['transport']}:{server['command']} {' '.join(str(a) for a in server['args'])}")
        flagged_fields = _literal_value_locations(server, name)
        inventory.append({
            "path": rel, "name": name[:120], "transport": server["transport"][:20], "runner": runner,
            "pin": pin, "remote": bool(server["url"]), "disabled": server["disabled"],
            "env_keys": sorted(str(k)[:80] for k in server["env"]),
            "fingerprint": _fingerprint({"signature": signature, "env_keys": sorted(map(str, server["env"]))}),
            "_signature": hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16],
        })
        for key in flagged_fields:
            report.add("hardcoded-secret", rel, line, f"{name}: {key}")
        if pin == "unpinned":
            report.add("mcp-unpinned-package", rel, line, f"{name} ({runner})")
        elif pin == "range":
            report.add("mcp-version-range", rel, line, f"{name} ({runner})")
        joined = " ".join([server["command"] or ""] + [str(a) for a in server["args"]])
        signals = _shell_signals(joined)
        if signals:
            report.add("mcp-remote-code-execution", rel, line, f"{name} ({', '.join(signals)})")
        if scheme == "http" and host not in LOOPBACK_HOSTS:
            report.add("mcp-plaintext-remote", rel, line, name)
    return inventory


def _drift(baseline, hooks, servers):
    """Hooks and servers added, removed or changed since a reviewed baseline report."""
    if not isinstance(baseline, dict) or baseline.get("schema") != SCHEMA:
        raise ValueError(f"Baseline must be an {SCHEMA} report")

    def index(items, key):
        return {key(item): item.get("fingerprint") for item in items if isinstance(item, dict)}

    result = {}
    for label, before_items, after_items, key in (
            ("hooks", baseline.get("hooks", []), hooks, lambda h: f"{h.get('path')}#{h.get('event')}#{h.get('matcher')}"),
            ("servers", baseline.get("servers", []), servers, lambda s: f"{s.get('path')}#{s.get('name')}")):
        before, after = index(before_items, key), index(after_items, key)
        result[label] = {
            "added": sorted(set(after) - set(before)),
            "removed": sorted(set(before) - set(after)),
            "changed": sorted(k for k in set(before) & set(after) if before[k] != after[k]),
        }
    result["unchanged"] = not any(v for group in ("hooks", "servers") for v in result[group].values())
    return result


def audit_agent_config(scope, *, baseline=None, max_files=MAX_FILES):
    """Parse agent harness configuration under `scope` and review hooks, permissions and MCP servers."""
    if not (1 <= max_files <= MAX_FILES):
        raise ValueError(f"max_files must be between 1 and {MAX_FILES}")
    root = Path(scope)
    if is_link(root) or not root.is_dir():
        raise ValueError("The declared scope must be a real directory")
    report = _Report()
    files, hooks_inventory, servers = [], [], []
    skipped = {"symlink": 0, "too-large": 0, "unparsed": 0, "limit-reached": 0}
    for current, dirnames, filenames in scope_walk.walk(root):
        current_path = Path(current)
        dirnames[:] = sorted(d for d in dirnames if d not in crypto_inventory.SKIP_DIRS and not is_link(current_path / d))
        for filename in sorted(filenames):
            path = current_path / filename
            rel = finding.relative_location(path.relative_to(root).as_posix())
            if rel is None:
                continue
            kind = _kind(rel)
            if kind is None:
                continue
            if is_link(path):
                skipped["symlink"] += 1
                continue
            if len(files) >= max_files:
                skipped["limit-reached"] += 1
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    skipped["too-large"] += 1
                    continue
                raw = read_scoped(root, rel, limit=MAX_BYTES)
            except (OSError, ValueError):
                skipped["too-large"] += 1
                continue
            text = raw.decode("utf-8", "replace").lstrip("﻿")
            try:
                data = tomllib.loads(text) if kind == "codex" else json.loads(_strip_jsonc(text))
            except (ValueError, tomllib.TOMLDecodeError, RecursionError):
                skipped["unparsed"] += 1
                continue
            if not isinstance(data, dict):
                skipped["unparsed"] += 1
                continue
            files.append({"path": rel, "kind": kind, "sha256": hashlib.sha256(raw).hexdigest()})
            # `.claude/settings.json` is shared through the repository; `settings.local.json` is the user's own.
            repository_settings = kind == "settings" and rel.endswith(".claude/settings.json")
            if kind in ("settings", "hooks", "manifest"):
                cursor_format = kind == "hooks" and ("/.cursor/" in f"/{rel}" or isinstance(data.get("version"), int))
                hooks_inventory += _review_hooks(report, data.get("hooks"), rel, text, root,
                                                 repository_settings or kind == "hooks", cursor_format)
            if kind == "settings":
                _review_permissions(report, data, rel, text, repository_settings)
            if kind == "codex":
                _review_codex(report, data, rel, text)
            servers += _review_servers(report, data, kind, rel, text)

    by_name = {}
    for server in servers:
        by_name.setdefault(server["name"], set()).add(server["_signature"])
    for name, signatures in sorted(by_name.items()):
        if len(signatures) > 1:
            paths = sorted({s["path"] for s in servers if s["name"] == name})
            report.add("mcp-definition-drift", paths[0], None, f"{name} differs across {', '.join(paths)}"[:200], key=name)
    for server in servers:
        del server["_signature"]

    actionable = [f for f in report.findings if f["severity"] != "info"]
    if any(f["severity"] == "high" for f in actionable):
        tier = "high-risk"
    elif actionable:
        tier = "review"
    elif skipped["limit-reached"] or skipped["too-large"] or skipped["unparsed"]:
        tier = "incomplete-scan"
    elif not files:
        tier = "no-agent-config"
    else:
        tier = "no-hits"
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    report.findings.sort(key=lambda f: (order[f["severity"]], f["path"], f["line"] or 0, f["rule"]))
    result = {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256("\n".join(f"{f['path']}:{f['sha256']}" for f in files).encode()).hexdigest(),
        "complete": not any(skipped[k] for k in ("limit-reached", "too-large", "unparsed")),
        "files_scanned": len(files),
        "files": files,
        "files_skipped": {k: v for k, v in skipped.items() if v},
        "risk_tier": tier,
        "finding_count": len(report.findings),
        "by_rule": dict(sorted(report.by_rule.items())),
        "findings": report.findings,
        "hooks": hooks_inventory,
        "servers": servers,
        "basis": "Static parse of agent harness configuration. Hook commands and MCP launches are classified, never run; "
                 "`pinned` means the launch names an exact version or digest, not that the package is safe, and an "
                 "unpinned reference is not proof of compromise. Values of environment variables, headers and "
                 "arguments are never reported, only their key names.",
    }
    if baseline is not None:
        result["drift"] = _drift(baseline, hooks_inventory, servers)
    return result
