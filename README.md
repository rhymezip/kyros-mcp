<p align="center">
  <img src="assets/banner.svg" alt="kyros-mcp — Cross-Platform MCP Host, Policy Gateway &amp; Modular Server Suite" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/rhymezip/kyros-mcp/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/rhymezip/kyros-mcp/ci.yml?label=CI%20(Linux%20%7C%20Win%20%7C%20macOS)&style=flat-square" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/MCP%20SDK-2.3.0-818CF8?style=flat-square" alt="MCP SDK 2.3.0" />
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-0EA5E9?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/mypy-strict-10B981?style=flat-square" alt="mypy strict" />
  <img src="https://img.shields.io/badge/ruff-0%20errors-F59E0B?style=flat-square" alt="ruff clean" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748B?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="README.tr.md">Türkçe</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## What Is `kyros-mcp`?

`kyros-mcp` is a standalone, cross-platform (**Linux, Windows, macOS**) **MCP Host, Fail-Closed Security Gateway, and Modular Server Suite** written in strictly typed Python 3.12+.

It has **zero UI, audio, or LLM lock-in** — plug in any local/cloud LLM (`llama-server`, Gemma 4, OpenAI, Claude), any voice engine (e.g. `locavoice`), or any external 3rd-party MCP server behind one verified permission, confirmation, and audit boundary.

```mermaid
flowchart LR
    A["LLM / Voice Agent / CLI"] --> B["McpHub (Policy · Confirmation · Validation · Audit)"]
    B --> C["system (6 tools)"]
    B --> D["workspace (7 jailed tools)"]
    B --> E["web (3 SSRF-safe tools)"]
    B --> F["desktop (9 OS-adapted tools)"]
    B --> G["External 3rd-Party MCPs (stdio / HTTP)"]
```

### Key Capabilities

- **Universal `McpHub`**: Unifies in-process built-in servers and external `stdio` / `streamable-http` MCP servers behind one catalog, schema exporter, and execution gateway.
- **Default-Deny, Fail-Closed Gateway**: Explicit capability gates (`allow_write`, `allow_network`, `allow_private_data`, `allow_external_servers`, `max_risk`, `denied_tools`, `allowed_servers`) evaluated strictly on host-owned `ExecutionContext`.
- **One-Time Cryptographic Confirmation**: High-risk / confirmation-gated tools issue single-use tokens bound to `(session_id, operation_id, tool_name, arguments_sha256, server_name)` with TTL expiry.
- **25 Cross-Platform Built-In Tools**: Modular `system`, `workspace`, `web`, and `desktop` servers with Pydantic v2 (`extra="forbid"`) schemas and verified `Evidence`.
- **Dual-Mode Ready**: Use as a Python library (`list_openai_tools()` / `list_anthropic_tools()` / `call_tool()`) **or** run any built-in server standalone over `stdio` (`kyros-mcp serve <server>`) for Claude Desktop, Cursor, or Antigravity.
- **Secret-Redacting Audit Log**: Scrubs API keys, Bearer tokens, PEM blocks, and URL credentials automatically while preserving SHA-256 file digests.

---

## Quickstart

```bash
git clone https://github.com/rhymezip/kyros-mcp.git
cd kyros-mcp
uv sync --group dev

# 1. Inspect OS, MCP SDK, built-in servers, and desktop backend readiness
uv run kyros-mcp doctor

# 2. List all discovered tools (table, openai, anthropic, or json)
uv run kyros-mcp list --format table

# 3. Run a verified read-only tool
uv run kyros-mcp call system__get_cpu_memory

# 4. Run any built-in server as a standalone stdio MCP server
uv run kyros-mcp serve system
```

<details>
<summary><strong>Sample <code>kyros-mcp doctor</code> output</strong></summary>

```text
kyros-mcp doctor
  Python      : 3.13.15 (CPython)
  Platform    : Linux (x86_64)
  MCP SDK     : 2.3.0
  Config      : default
  Workspace   : (not set)
  Hub Healthy : True
  Desktop     : available=True (platform=linux)

SERVER     KIND     TRANSPORT   CONNECTED  TOOLS  ERROR
---------  -------  ----------  ---------  -----  -----
system     builtin  in-process  yes        6      -
workspace  builtin  in-process  yes        7      -
web        builtin  in-process  yes        3      -
desktop    builtin  in-process  yes        9      -
```

</details>

---

## 3-Line Python Usage

```python
import asyncio
from kyros_mcp import HubConfig, McpHub

async def main() -> None:
    async with McpHub.from_config(HubConfig()) as hub:
        tools = await hub.list_openai_tools()
        outcome = await hub.call_tool("system__get_cpu_memory", {})
        print(len(tools), outcome.status, outcome.message)

asyncio.run(main())
```

See [examples/agent_loop.py](examples/agent_loop.py) for a complete OpenAI-compatible (`llama-server` / Gemma 4 / OpenAI API) + voice I/O loop with interactive confirmation handling and verified `Evidence` output.

---

## Built-In Modular Servers (25 Tools)

Each server is independent and can be enabled/disabled individually via config:

| Server | Tools | Cross-Platform Implementation | Security Boundary |
| :--- | :---: | :--- | :--- |
| **`system`** | **6** | Pure Python + `psutil` (Linux / Win / macOS) | Read-only; never exposes process `cmdline` or `environ` |
| **`workspace`** | **7** | `pathlib` + atomic `os.replace` (Linux / Win / macOS) | Host-owned root jail; blocks `..`, Windows drive/UNC, symlinks & `.git`; `expected_sha256` + conflict-checked rollback |
| **`web`** | **3** | `httpx` + stdlib `html.parser` (Linux / Win / macOS) | SSRF guard (blocks private/loopback/link-local/`169.254.169.254`), DNS-rebinding IP pinning (`Host` + `sni_hostname`), redirect re-validation, 512 KiB stream cap |
| **`desktop`** | **9** | Pluggable `linux.py` / `windows.py` / `macos.py` adapters | Zero `shell=True`, zero hardcoded app brands, graceful `unsupported` when optional OS tools are absent |

<details>
<summary><strong>Full 25-tool matrix (click to expand)</strong></summary>

All built-in tools use canonical `<server>__<action>` names and validate inputs with Pydantic v2 (`extra="forbid"`).

| Server | Tool | Access | Risk | Policy Flags | Linux | Windows | macOS |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `system` | `system__get_time` | `read` | `low` | — | Yes | Yes | Yes |
| `system` | `system__get_info` | `read` | `low` | — | Yes | Yes | Yes |
| `system` | `system__get_cpu_memory` | `read` | `low` | — | Yes | Yes | Yes |
| `system` | `system__get_disk_usage` | `read` | `low` | — | Yes | Yes | Yes |
| `system` | `system__get_battery` | `read` | `low` | — | Yes | Yes | Yes |
| `system` | `system__list_processes` | `read` | `low` | — | Yes | Yes | Yes |
| `workspace` | `workspace__list_tree` | `read` | `low` | `private_data` | Yes | Yes | Yes |
| `workspace` | `workspace__read_file` | `read` | `low` | `private_data` | Yes | Yes | Yes |
| `workspace` | `workspace__search_text` | `read` | `low` | `private_data` | Yes | Yes | Yes |
| `workspace` | `workspace__write_file` | `write` | `medium` | `private_data`, `side_effect="local"` | Yes | Yes | Yes |
| `workspace` | `workspace__make_directory` | `write` | `medium` | `private_data`, `side_effect="local"` | Yes | Yes | Yes |
| `workspace` | `workspace__diff_change` | `read` | `low` | `private_data` | Yes | Yes | Yes |
| `workspace` | `workspace__rollback_change` | `write` | `medium` | `private_data`, `side_effect="local"` | Yes | Yes | Yes |
| `web` | `web__search` | `read` | `low` | `network`, `side_effect="network_request"` | Yes | Yes | Yes |
| `web` | `web__fetch_page` | `read` | `low` | `network`, `side_effect="network_request"` | Yes | Yes | Yes |
| `web` | `web__extract_links` | `read` | `low` | `network`, `side_effect="network_request"` | Yes | Yes | Yes |
| `desktop` | `desktop__list_apps` | `read` | `low` | — | Yes | Yes | Yes |
| `desktop` | `desktop__open_app` | `write` | `medium` | `side_effect="system"` | Yes | Yes | Yes |
| `desktop` | `desktop__open_url` | `write` | `medium` | `network`, `requires_confirmation`, `side_effect="external"` | Yes | Yes | Yes |
| `desktop` | `desktop__clipboard_read` | `read` | `medium` | `private_data` | Yes | Yes | Yes |
| `desktop` | `desktop__clipboard_write` | `write` | `medium` | `private_data`, `side_effect="local"` | Yes | Yes | Yes |
| `desktop` | `desktop__volume_get` | `read` | `low` | — | Yes | Yes | Yes |
| `desktop` | `desktop__volume_set` | `write` | `low` | `side_effect="system"` | Yes | Yes | Yes |
| `desktop` | `desktop__media_control` | `write` | `low` | `side_effect="system"` | Yes | Yes | Yes |
| `desktop` | `desktop__notify` | `write` | `low` | `side_effect="local"` | Yes | Yes | Yes |

</details>

---

## CLI Reference & External MCP Plugins

```bash
# Diagnostics with config file + JSON output
kyros-mcp --config examples/kyros-mcp.example.toml doctor --json

# Export tool definitions for OpenAI / Gemma / llama-server or Anthropic
kyros-mcp list --format openai
kyros-mcp list --format anthropic

# Run workspace tools with explicit root jail (and optional write + ledger persistence)
kyros-mcp call workspace__list_tree --workspace . --args '{"path": ".", "max_depth": 2}'
kyros-mcp call workspace__write_file --workspace /tmp/demo --writable --ledger-file /tmp/ledger.json \
  --args '{"path": "hello.txt", "content": "hello"}'

# Confirmation-gated call
kyros-mcp call desktop__open_url --args '{"url": "https://example.com"}' --confirm

# Expose any built-in server over stdio
kyros-mcp serve workspace --workspace /path/to/repo --writable
```

### Plugging In 3rd-Party MCP Servers

`HubConfig` loads both `kyros-mcp.toml` ([examples/kyros-mcp.example.toml](examples/kyros-mcp.example.toml)) and Claude/Cursor-compatible `mcp_servers.json` ([examples/mcp_servers.example.json](examples/mcp_servers.example.json)). External servers stay disabled until `permissions.allow_external_servers = true` and are automatically namespaced as `<server_name>__<tool_name>` with size caps, timeout, cancellation, and secret redaction.

### Connecting Claude Desktop, Cursor, or Antigravity

```json
{
  "mcpServers": {
    "kyros-system": {
      "command": "kyros-mcp",
      "args": ["serve", "system"]
    },
    "kyros-workspace": {
      "command": "kyros-mcp",
      "args": ["serve", "workspace", "--workspace", "/path/to/project"]
    }
  }
}
```

---

## Repository Structure

```text
kyros-mcp/
├── src/kyros_mcp/
│   ├── core/        # Contracts (ToolOutcome, Evidence, ExecutionContext), specs, secret-redacting audit log
│   ├── security/    # RBAC PolicyEngine, one-time ConfirmationManager, wire validation, workspace_guard
│   ├── hub/         # HubConfig (TOML/JSON), transports (in-process/stdio/http), McpHub
│   ├── servers/     # Modular built-in servers: system, workspace, web, desktop
│   ├── backends/    # Cross-platform desktop adapters (linux, windows, macos) + phonetic fuzzy matcher
│   └── cli.py       # doctor, list, call, serve (standalone stdio server)
├── tests/           # 115 isolated + live stdio subprocess tests
├── examples/        # agent_loop.py, kyros-mcp.example.toml, mcp_servers.example.json
├── ARCHITECTURE.md  # Detailed trust boundaries, diagrams & extension guide
└── .github/         # Linux / Windows / macOS CI matrix (pytest + ruff + mypy)
```

---

## Development & License

```bash
uv run pytest -v
uv run ruff check src tests examples
uv run mypy src examples/agent_loop.py
```

Released under the [MIT License](LICENSE). See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md) for deep technical details.
