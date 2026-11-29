# kyros-mcp

Cross-platform MCP host, fail-closed policy gateway, and modular built-in server suite for Python 3.12+ (Linux, Windows, macOS).

[Türkçe Dokümantasyon (README.tr.md)](README.tr.md) · [Architecture & Security](ARCHITECTURE.md)

## Features

- **Universal `McpHub`**: Unifies in-process built-in servers and external `stdio` / `streamable-http` MCP servers behind one catalog and execution gateway.
- **Fail-Closed Policy Gateway**: Capability-gated execution (`allow_write`, `allow_network`, `allow_private_data`, `allow_external_servers`, `max_risk`, `denied_tools`, `allowed_servers`) using trusted host-side `ExecutionContext`.
- **One-Time Confirmation Tokens**: High-risk and confirmation-gated tools issue cryptographic challenges bound to `session_id`, `operation_id`, `tool_name`, `arguments_sha256`, and server fingerprint.
- **25 Built-In Cross-Platform Tools**: Modular `system`, `workspace`, `web`, and `desktop` servers with strict Pydantic v2 (`extra="forbid"`) schemas and verified `Evidence`.
- **LLM & MCP Client Ready**: Exports OpenAI / Gemma / `llama-server` and Anthropic tool schemas, or exposes any built-in server over `stdio` via `kyros-mcp serve`.
- **Secret-Redacting Audit Log**: In-memory ring buffer + pluggable sinks that scrub API keys, Bearer tokens, PEM blocks, and URL credentials.

## Quickstart

```bash
git clone <repo-url>
cd kyros-mcp
uv sync --group dev

# Inspect environment, configured servers, and backend availability
uv run kyros-mcp doctor

# List discovered tools (table, openai, anthropic, or json)
uv run kyros-mcp list --format table

# Execute a read-only tool
uv run kyros-mcp call system__get_cpu_memory

# Serve a built-in MCP server over stdio for Claude Desktop / Cursor / Antigravity
uv run kyros-mcp serve system
```

## 3-Line Python Usage

```python
import asyncio
from kyros_mcp import HubConfig, McpHub

async def main() -> None:
    async with McpHub.from_config(HubConfig()) as hub:
        tools = await hub.list_openai_tools()
        outcome = await hub.call_tool("system__get_cpu_memory", {})
        print(len(tools), outcome.status, outcome.data)

asyncio.run(main())
```

See [examples/agent_loop.py](examples/agent_loop.py) for a complete OpenAI-compatible (`llama-server` / Gemma 4 / OpenAI API) + voice I/O integration loop with confirmation handling and verified `Evidence` output.

## Built-In Modular Server Matrix (25 Tools)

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

Desktop tools degrade gracefully (`supported=False` / `unsupported`) when an optional OS CLI utility (e.g., `wl-paste`, `playerctl`, `notify-send`) is absent on Linux.

## CLI Reference

```bash
# Diagnostics with optional config file and JSON output
kyros-mcp --config examples/kyros-mcp.example.toml doctor --json

# Export tool definitions for OpenAI / Gemma / llama-server or Anthropic
kyros-mcp list --format openai
kyros-mcp list --format anthropic

# Run a tool with explicit workspace jail and confirmation
kyros-mcp call workspace__list_tree --workspace . --args '{"path": ".", "max_depth": 2}'
kyros-mcp call desktop__open_url --args '{"url": "https://example.com"}' --confirm

# Run a standalone stdio MCP server
kyros-mcp serve workspace --workspace /path/to/repo --writable
```

## Plugging In External MCP Servers

`HubConfig` loads either `kyros-mcp.toml` (`HubConfig.from_toml`) or Claude/Cursor-compatible `mcp_servers.json` (`HubConfig.from_mcp_json`).

- TOML template: [examples/kyros-mcp.example.toml](examples/kyros-mcp.example.toml)
- JSON template: [examples/mcp_servers.example.json](examples/mcp_servers.example.json)

External servers are disabled by default (`permissions.allow_external_servers = false`) and run over `StdioServerConnection` or `HttpServerConnection` (`https://` or loopback `http://` only, redirects blocked by default). External tools are automatically namespaced as `<server_name>__<tool_name>` and wrapped into bounded `ToolOutcome` objects.

## Connecting Claude Desktop, Cursor, or Antigravity

Point your MCP client at `kyros-mcp serve <server>` over `stdio`:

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

## Security Model Overview

1. **Default-Deny Permissions**: `Permissions()` starts with `allow_write=False`, `allow_network=False`, `allow_private_data=False`, and `allow_external_servers=False`.
2. **Trusted `ExecutionContext`**: Session IDs, operation IDs, caller identity, and confirmation state live exclusively on host-created `ExecutionContext` objects and are never accepted from model arguments.
3. **One-Time Confirmation Challenges**: Calling a high-risk or `requires_confirmation=True` tool without a valid `confirmation_id` returns `status="confirmation_required"` and a single-use token bound to exact canonical argument hashes.
4. **Root Jail & SSRF Guards**: `workspace` tools require an explicit host-side `WorkspaceGrant` and validate every path and parent symlink against the root; `web` tools block private/loopback/link-local IPs (`169.254.169.254`, `127.0.0.1`, `[::1]`, `::ffff:127.0.0.1`) on initial requests and every redirect hop.
5. **Fail-Closed Verification**: Effectful built-in tools must report `effect_state="verified"` with at least one `Evidence(verified=True)`; invalid wire payloads, control-field smuggling, or oversized outputs fail closed with `retryable=False`.

See [ARCHITECTURE.md](ARCHITECTURE.md) for diagrams and extension guides.
