# Use your coding agent

Open Security Agent ships as a **universal plugin** for modern coding agents (`plugin.json` for Antigravity, `.claude-plugin/` for Claude Code, `.cursor-plugin/` for Cursor, `gemini-extension.json` for Gemini CLI, plus the universal `open-security-agent install` CLI for Codex, Windsurf, GitHub Copilot, OpenCode, and DeepSeek).

## Fastest setup — paste one prompt into your AI

Open your target project in your coding agent and paste:

> Install the Open Security Agent plugin from `https://github.com/iannini25/open-security-agent` into this project. Run `uvx open-security-agent@0.19.0 install --client all --project .` (or clone the repo and run `python3 -m open_security_agent install --client all --project <this-project>`). Then activate `cybersec-discovery`, map trust boundaries and STRIDE threats, and lead a scoped Red Team review of our highest-risk controls.

## Native & CLI plugin installation by client

| Client | Plugin manifest / installed layout | How to install |
| --- | --- | --- |
| **All supported layouts** | `.agents/skills/`, `.claude/`, `.codex/`, `.cursor/`, `.windsurf/`, `.github/instructions/`, `.dsh/` | `uvx open-security-agent@0.19.0 install --client all --project .` |
| **Claude Code** | `.claude-plugin/marketplace.json`, `.claude/skills/`, `.claude/agents/*.md` | `/plugin marketplace add iannini25/open-security-agent` then `/plugin install open-security-agent@open-security-agent` (or `--client claude`) |
| **Antigravity** | Root `plugin.json`, `skills/`, `agents/`, `rules/AGENTS.md` | `git clone --branch v0.19.0 --depth 1 https://github.com/iannini25/open-security-agent.git ~/.gemini/config/plugins/open-security-agent` (or `--client antigravity`) |
| **Codex** | `AGENTS.md`, `.agents/skills/`, `.codex/agents/*.toml` | `uvx open-security-agent@0.19.0 install --client codex --project .` |
| **Cursor** | `.cursor-plugin/plugin.json`, `.cursor/rules/open_security_agent.mdc`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client cursor --project .` |
| **Windsurf** | `.windsurf/rules/open-security-agent.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client windsurf --project .` |
| **GitHub Copilot** | `.github/instructions/open-security-agent.instructions.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client copilot --project .` |
| **Gemini CLI** | `gemini-extension.json`, `GEMINI.md`, `.agents/skills/` | `gemini extensions install https://github.com/iannini25/open-security-agent` (or `--client gemini`) |
| **OpenCode / Grok Build** | `AGENTS.md`, `.agents/skills/` | `uvx open-security-agent@0.19.0 install --client opencode --project .` |
| **DeepSeek Harness** | `AGENTS.md`, `.dsh/skills/` and optional Cordis profile | `uvx open-security-agent@0.19.0 install --client deepseek --project .` |

The project includes eight native role declarations for each of Codex and Claude. The other entries use role briefs on demand. Host versions and permissions determine tool and model access. The profile for Harness emphasizes skills and the catalog. The terminal CLI can perform the manifest or browser check separately. [Validation by client](validation.md)

## MCP for the local catalog and evidence tools

The stdio server supports SDK 1.29 and 2.3. The installation extra permits both major versions. The protocol checks exercise resource listing, resource reads, and tool calls on both.

From the checkout, create a virtual environment using Python 3.11 or later:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-mcp.txt
```

In a client's MCP settings, add a **stdio** server named `open_security_agent`. Choose the absolute path to `.venv/bin/python` for the executable and the absolute path to `integrations/mcp_server.py` as its single argument. On Windows use `.venv\Scripts\python.exe`. The server locates the index relative to its own file. It publishes `open-security-agent://notes/<id>` resources, `find_notes` and `list_domains`. Some clients show tools but omit resource browsing in the UI. The same list is available through the CLI. Use `retrieve_context` for a cited answer context and `telemetry_summary` for Wazuh and Suricata exports. The server also supports `assessment_plan` for a declared inventory, `verify_assessment` for its evidence references, and `retest_manifests` for built-in static policy checks over two supplied JSON manifests.

### Copy-paste client configurations

Replace `/abs/path/to/open-security-agent` with the absolute path to your local checkout. No environment variables are required: the server locates the catalog relative to its own file and reads no `os.environ` settings.

If you installed the package with the MCP extra (`pip install -e ".[mcp]"` or `pip install "open-security-agent[mcp]"`), `pyproject.toml` also provides the `open-security-agent-mcp` console script (`open_security_agent.mcp_server:main`), so you can set `"command"` to the absolute path of `.venv/bin/open-security-agent-mcp` and `"args"` to `[]`.

#### Claude Desktop

Add this to `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`, Windows: `%APPDATA%\Claude\claude_desktop_config.json`, Linux: `~/.config/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "open_security_agent": {
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### Cursor

Add this to `.cursor/mcp.json` (project-level) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "open_security_agent": {
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### VS Code

Add this to `.vscode/mcp.json` in your workspace (or your user MCP settings):

```json
{
  "servers": {
    "open_security_agent": {
      "type": "stdio",
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### Windsurf Cascade

Open **Open MCP config file** from Cascade's MCP menu and add this entry under the existing top-level `mcpServers` object. The active config file depends on the build; the current Cascade docs list `~/.config/devin/mcp_config.json` on macOS and Linux (or `$XDG_CONFIG_HOME/devin/mcp_config.json` when set) and `%AppData%/devin/mcp_config.json` on Windows. The editor's MCP discovery can use a separate file, so use the file opened by Cascade. See the [official Windsurf Cascade MCP guide](https://docs.devin.ai/windsurf/plugins/cascade/mcp).

```json
{
  "mcpServers": {
    "open_security_agent": {
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### Cline

In the Cline panel, open **MCP Servers** → **Configure** → **Configure MCP Servers**, then add this entry under the existing top-level `mcpServers` object. The CLI can also add local stdio servers with `cline mcp`. See the [official Cline MCP guide](https://docs.cline.bot/mcp/mcp-overview).

```json
{
  "mcpServers": {
    "open_security_agent": {
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### Zed

In Zed, open **Settings** → **AI** → **MCP Servers** and add a local server, or run `zed: open settings file`. Put this entry under the existing top-level `context_servers` object. See the [official Zed MCP guide](https://zed.dev/docs/ai/mcp).

```json
{
  "context_servers": {
    "open_security_agent": {
      "command": "/abs/path/to/open-security-agent/.venv/bin/python",
      "args": ["/abs/path/to/open-security-agent/integrations/mcp_server.py"]
    }
  }
}
```

#### Windows paths

In JSON files on Windows, escape backslashes and point to `.venv\Scripts\python.exe`:

```json
{
  "command": "C:\\path\\to\\open-security-agent\\.venv\\Scripts\\python.exe",
  "args": ["C:\\path\\to\\open-security-agent\\integrations\\mcp_server.py"]
}
```

### Verify the MCP server starts and lists tools

1. Check that the MCP module imports cleanly from the virtual environment:

   ```bash
   .venv/bin/python -c "import open_security_agent.mcp_server as s; print(s.app.name)"
   ```

   This prints `open-security-agent-knowledge`.

2. To inspect the stdio server and list its tools outside an IDE, run the MCP Inspector:

   ```bash
   npx @modelcontextprotocol/inspector /abs/path/to/open-security-agent/.venv/bin/python /abs/path/to/open-security-agent/integrations/mcp_server.py
   ```

   Click **Connect**, open the **Tools** tab, and select **List Tools** to confirm the 33 tools (`find_notes`, `list_domains`, `retrieve_context`, and the evidence tools) are registered.

3. After saving the JSON config, restart or reload Claude Desktop, Cursor, or VS Code and call `list_domains` or `find_notes` to confirm the client can reach the server.

## Harness web profile on Kali

With the venv prepared, run these commands from the checkout. The patch contains absolute paths. Regenerate it if you move the checkout. Use a compatible Node version (24.9+ for the tested release).

```bash
mkdir -p .open-security-agent-runs
.venv/bin/python integrations/deepseek_patch.py > .open-security-agent-runs/open_security_agent.cordis.yml
npx --yes --package @deepseek-ai/dsh@0.2.2-rc.5 -- dsh web --patch "$PWD/.open-security-agent-runs/open_security_agent.cordis.yml" --host 127.0.0.1
```

Open the local URL printed by Harness, select this checkout as the workspace, select the **open_security_agent** preset and configure your model in Harness. To check configuration without starting a model session, replace the profile-specific `--host 127.0.0.1` arguments with `--dump-config`. [Official Harness](https://github.com/deepseek-ai/deepseek-harness)

## Portable specialty installation

Run `python3 -m open_security_agent install --help` or `python3 integrations/install_skills.py --help`. The universal installer supports `all`, `claude`, `codex`, `antigravity`, `cursor`, `windsurf`, `copilot`, `gemini`, `opencode`, and `deepseek`, installing the bundled skills plus native agent briefs and rules cleanly without overwriting modified user files.

[Codex skills](https://developers.openai.com/codex/skills/) · [Codex agents](https://developers.openai.com/codex/subagents/) · [Claude Code skills](https://code.claude.com/docs/en/skills) · [Claude subagents](https://code.claude.com/docs/en/sub-agents) · [Cursor rules](https://cursor.com/docs/context/rules) · [Grok Build](https://x.ai/news/grok-build-cli) · [Antigravity workspace rules](https://antigravity.google/docs/commands/learn/)
