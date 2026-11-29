# kyros-mcp Architecture

This document describes the trust boundaries, transport lifecycle, security enforcement layers, and extension points in `kyros-mcp`.

## Trust Boundary Diagram

```mermaid
flowchart TD
    LLM["LLM / Voice Client (Untrusted Tool Arguments)"] -->|"tool_name, raw JSON args"| Host["Host Application (Trusted ExecutionContext & Permissions)"]
    Host -->|"call_tool(name, args, context, confirmation_id)"| Hub["McpHub Gateway (src/kyros_mcp/hub/hub.py)"]

    subgraph Gateway["Fail-Closed Gateway"]
        Hub --> Policy["PolicyEngine (Access, Network, Private Data, Risk)"]
        Policy --> InputVal["Pydantic v2 Input Validation (extra=forbid, finite JSON)"]
        InputVal --> Confirm["ConfirmationManager (One-Time SHA-256 Bound Challenge)"]
    end

    Confirm -->|"InProcessServerConnection (Zero Sockets)"| BuiltIns["Built-In Servers (system, workspace, web, desktop)"]
    Confirm -->|"StdioServerConnection (Subprocess)"| ExtStdio["External Stdio MCP Servers"]
    Confirm -->|"HttpServerConnection (HTTPS / Loopback, No Redirects)"| ExtHttp["External Streamable-HTTP MCP Servers"]

    BuiltIns --> OutVal["Output & Evidence Validator (max_output_bytes, CONTROL_OUTCOME_FIELDS strip)"]
    ExtStdio --> OutVal
    ExtHttp --> OutVal

    OutVal --> Audit["AuditLogger (Secret Redaction + Ring Buffer)"]
    Audit --> Host
```

## Lifecycle & Transport Design

`McpHub` (`src/kyros_mcp/hub/hub.py`) manages server slots uniformly through the `ServerConnection` protocol (`src/kyros_mcp/hub/transports.py`).

### Connection Modes

1. **`InProcessServerConnection`**: Wraps a `BuiltInServer` over `mcp.client.Client(..., mode="legacy")` using in-memory streams with zero network sockets. Host `ExecutionContext` is propagated to handlers via the `ACTIVE_EXECUTION_CONTEXT` `ContextVar` during dispatch and reset in `finally`.
2. **`StdioServerConnection`**: Spawns external `stdio` MCP servers via `mcp.client.stdio.StdioServerParameters` with explicit argv, optional scoped `env`, and `cwd`.
3. **`HttpServerConnection`**: Connects to remote `streamable-http` MCP servers via `httpx` + `mcp.client.streamable_http.streamable_http_client`. `validate_http_url` rejects embedded URL credentials (`user:pass@host`) and rejects plaintext `http://` unless the target is a loopback host (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) or `allow_insecure_http=True`. HTTP `3xx` redirects are rejected by default (`block_redirects=True`).

### Hub Lifecycle & Fault Isolation

- `McpHub.from_config(config)` instantiates enabled built-in servers (`system`, `workspace`, `web`, `desktop`) via lazy factories in `kyros_mcp.servers` and registers enabled `external_servers`.
- `await hub.start()` (or `async with McpHub.from_config(...) as hub:`) connects each server independently. Connection failures on one server are logged as `server_connect_failed` without crashing other servers.
- `_BaseClientConnection` runs each session in a dedicated owner task with an `AsyncExitStack` and `anyio.CancelScope(shield=True)` cleanup, preventing cross-task cancel-scope corruption.
- Tool discovery (`hub.list_tools()`) is revision-cached and enforces unique canonical `<server>__<action>` names (`NamespaceCollisionError` on duplicates).
- `await hub.aclose()` cancels in-flight calls, closes all transport sessions concurrently, and marks the hub permanently closed (`hub_closed`).

## Execution Gateway Pipeline

Every `hub.call_tool(...)` traverses six deterministic stages:

1. **Catalog & Availability Check**: Closed hubs return `status="cancelled"`; disconnected servers fail closed with `server_unavailable`; unknown tools return `status="unsupported"`.
2. **Policy Evaluation (`PolicyEngine.evaluate`)**: Evaluates `context.purpose` (rejecting `"information"` and `"clarification"`), `denied_tools`, `allowed_servers`, `allow_external_servers`, `allow_write`, `allow_network`, `allow_private_data`, and `max_risk`.
3. **Input Validation**: Enforces finite JSON (`is_finite_json_value` rejects `NaN`, `Inf`, non-string dict keys) and validates built-in arguments against the tool's Pydantic `input_model`.
4. **One-Time Confirmation Protocol (`ConfirmationManager`)**:
   - Triggered when `metadata.requires_confirmation=True`, `metadata.risk == "high"`, or a `confirmation_id` is supplied.
   - If no `confirmation_id` is provided, the hub generates a `secrets.token_urlsafe(32)` challenge bound to `(session_id, operation_id, tool_name, canonical_arguments_hash(arguments), server_name, expires_at)` and returns `ToolOutcome(status="confirmation_required", confirmation_id=..., pending_arguments=...)`.
   - When the host retries with `confirmation_id` and the original `ExecutionContext`, `ConfirmationManager.consume()` pops the record atomically before checking expiry and constant-time (`secrets.compare_digest`) equality across every binding. Any mismatch, replay, or expiration immediately burns the token and fails closed.
5. **Transport Dispatch & Timeout**: Wraps `connection.call_tool(...)` with `metadata.timeout_seconds`. `asyncio.CancelledError` is audited and re-raised; timeouts and transport errors map to `fail_closed_outcome` (`status="partial"` and `effect_state="unknown"` if an effectful tool was already dispatched).
6. **Output Validation (`security/validation.py`)**:
   - Strips/forbids `CONTROL_OUTCOME_FIELDS` (`operation_id`, `confirmation_id`, `confirmation_expires_at`, `pending_arguments`) on wire payloads so servers cannot forge host control tokens.
   - Enforces strict finite JSON and `metadata.max_output_bytes`.
   - For built-in effectful tools (`side_effect in {"local", "system", "external"}`) returning `status="succeeded"`, requires `effect_state == "verified"` and at least one `Evidence(verified=True)`, otherwise fails closed with `verification_evidence_missing`.
   - Wraps untrusted external MCP `CallToolResult` payloads into bounded `ToolOutcome` objects with `data={"structured": ..., "content": ...}`.

## SSRF & Root-Jail Defenses

### Web Server (`src/kyros_mcp/servers/web.py`)

- `validate_public_url` restricts URLs to `http` / `https`, rejects embedded credentials, control characters, and empty hosts.
- Hostnames are resolved via `getaddrinfo` (or an injected test resolver) and every resolved IP (including IPv4-mapped IPv6 such as `::ffff:127.0.0.1`) must pass `ipaddress` public-globality checks (`is_global` and not `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified`). This blocks cloud metadata (`169.254.169.254`) and RFC1918 targets.
- HTTP clients run with `follow_redirects=False` and `trust_env=False` (preventing ambient proxy credential leaks); redirects are manually followed up to a bounded hop limit with full URL + DNS re-validation at every hop.
- Streaming response reads enforce a strict byte cap (`max_download_bytes`) and reject non-text/binary payloads.

### Workspace Server (`src/kyros_mcp/security/workspace_guard.py`, `src/kyros_mcp/servers/workspace.py`)

- `WorkspaceGrantManager` binds workspace roots per `session_id` (or host-configured root) on the host side; no MCP tool exposes `set_root` or `grant`.
- `resolve_jailed_path` rejects null bytes, POSIX absolute paths (`/etc/passwd`), Windows drive/UNC paths (`C:\...`, `\\server\share`), `..` segments, writes into `.git/`, and symlink escapes—checking every existing ancestor symlink even when creating a new file.
- Writes use a temporary file in the target directory followed by `os.replace`, read back and verify the on-disk SHA-256, and record a `ChangeLedger` entry (`before_content`, `before_sha256`, `after_sha256`, unified diff) so `workspace__rollback_change` can verify no external modification occurred before restoring.

## Secret-Redacting Audit Log

`AuditLogger` (`src/kyros_mcp/core/audit.py`) stores bounded `AuditEvent` entries in a thread-safe `deque(maxlen=max_events)` and forwards events to synchronous `AuditSink` callbacks. Before storage or logging, `redact_secrets` / `redact_text` recursively mask:

- Sensitive keys (`password`, `secret`, `token`, `api_key`, `authorization`, `bearer`, `cookie`, `private_key`, `credential`, etc.).
- Auth headers (`Bearer ...`, `Basic ...`, `Token ...`, `ApiKey ...`).
- Known token prefixes (`sk-`, `ghp_` / `github_pat_`, `AKIA`, `AIza`, `xoxb-`, `hf_`).
- PEM private key blocks, URL `user:pass@` userinfo, secret query parameters, and long opaque base64-like tokens.

## Extending kyros-mcp

### Authoring a Custom OS Desktop Backend

1. Implement the `DesktopBackend` protocol in `src/kyros_mcp/backends/base.py` (all methods `async`, returning `BackendResult` and `DesktopApp` dataclasses).
2. Keep platform-specific imports lazy or guarded so importing the module succeeds on Linux, Windows, and macOS.
3. Never invoke a shell (`shell=True`); pass explicit argv sequences to `asyncio.create_subprocess_exec` with timeouts and `shutil.which` availability checks.
4. Register the platform branch in `src/kyros_mcp/backends/factory.py` (`create_desktop_backend`), or inject your custom instance via `build_desktop_server(config, backend=my_backend)`.

### Authoring a Custom Built-In Server or External MCP Plugin

For an in-process `BuiltInServer`:

```python
from pydantic import BaseModel, ConfigDict
from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome

class PingArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str

server = BuiltInServer("custom", version="0.1.0", description="Custom plugin")

@server.tool(
    "ping",
    description="Return a verified ping observation.",
    input_model=PingArgs,
    access="read",
    risk="low",
    side_effect="none",
)
async def ping(args: PingArgs, ctx: ExecutionContext) -> ToolOutcome:
    return ToolOutcome(
        status="succeeded",
        tool_name="custom__ping",
        data={"target": args.target, "session": ctx.session_id},
        message=f"Pong {args.target}",
        evidence=[Evidence(source="custom__ping", kind="observation", verified=True)],
    )
```

Register it in-process with `hub.register_builtin(server)`, or run `server.build_mcp_server()` over `mcp.server.stdio.stdio_server()` and attach it to any `HubConfig` as an external `stdio` entry in `kyros-mcp.toml` or `mcp_servers.json`.
