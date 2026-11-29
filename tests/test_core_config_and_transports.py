"""Tests for HubConfig loaders and InProcess / Stdio / HTTP transports."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from textwrap import dedent

import pytest
from pydantic import BaseModel

from kyros_mcp.core import BuiltInServer, ExecutionContext, ToolOutcome
from kyros_mcp.hub import (
    ExternalServerConfig,
    HttpServerConnection,
    HubConfig,
    InProcessServerConnection,
    StdioServerConnection,
    TransportError,
    validate_http_url,
)
from kyros_mcp.security import validate_builtin_call_result


class _EchoInput(BaseModel):
    text: str


class _DelayInput(BaseModel):
    delay_seconds: float


def test_hub_config_toml_and_mcp_json_loaders(tmp_path: Path) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            confirmation_ttl_seconds = 45.0
            default_timeout_seconds = 20.0

            [builtins]
            system = true
            workspace = true
            web = false
            desktop = false

            [permissions]
            allow_write = true
            allow_network = false
            allow_external_servers = true
            max_risk = "high"

            [external_servers.notes]
            transport = "stdio"
            command = "python3"
            args = ["-m", "notes_mcp"]
            allow_write = false
            risk = "low"

            [external_servers.remote]
            transport = "http"
            url = "https://mcp.example.com/mcp"
            allow_network = true
            """
        ),
        encoding="utf-8",
    )
    cfg = HubConfig.from_file(toml_path)
    assert cfg.builtins.system is True
    assert cfg.builtins.web is False
    assert cfg.permissions.allow_write is True
    assert cfg.permissions.allow_external_servers is True
    assert cfg.external_servers["notes"].transport == "stdio"
    assert cfg.external_servers["remote"].url == "https://mcp.example.com/mcp"

    json_path = tmp_path / "mcp_servers.json"
    json_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "filesystem": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", str(tmp_path)],
                        "env": {"NODE_ENV": "production"},
                    },
                    "local_http": {
                        "url": "http://127.0.0.1:8765/mcp",
                        "headers": {"Authorization": "Bearer secret-token"},
                    },
                    "disabled_srv": {
                        "command": "echo",
                        "disabled": True,
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    jcfg = HubConfig.from_file(json_path)
    assert jcfg.external_servers["filesystem"].transport == "stdio"
    assert jcfg.external_servers["filesystem"].enabled is True
    assert jcfg.external_servers["local_http"].transport == "http"
    assert jcfg.external_servers["disabled_srv"].enabled is False

    with pytest.raises(ValueError):
        ExternalServerConfig(transport="stdio", url="https://example.com")
    with pytest.raises(ValueError):
        ExternalServerConfig(transport="http", command="echo")


def test_http_url_policy_and_header_redaction() -> None:
    assert validate_http_url("https://mcp.example.com/mcp") == "https://mcp.example.com/mcp"
    assert validate_http_url("http://127.0.0.1:9000/mcp") == "http://127.0.0.1:9000/mcp"
    assert validate_http_url("http://localhost:9000/mcp") == "http://localhost:9000/mcp"
    assert validate_http_url("http://[::1]:9000/mcp") == "http://[::1]:9000/mcp"

    with pytest.raises(ValueError):
        validate_http_url("http://remote.example.com/mcp")
    with pytest.raises(ValueError):
        validate_http_url("https://user:pass@remote.example.com/mcp")

    assert (
        validate_http_url("http://remote.example.com/mcp", allow_insecure_http=True)
        == "http://remote.example.com/mcp"
    )

    conn = HttpServerConnection(
        "remote",
        ExternalServerConfig(
            transport="http",
            url="https://mcp.example.com/mcp?token=topsecret123&ok=1",
            headers={"Authorization": "Bearer super-secret-value", "X-Env": "dev"},
        ),
    )
    redacted = conn.redacted_headers()
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["X-Env"] == "dev"
    details = conn._health_details()
    assert "topsecret123" not in details["url"]
    assert "[REDACTED]" in details["url"]


async def test_inprocess_connection_schema_timeout_cancellation_and_late_drop() -> None:
    server = BuiltInServer("sample")
    cancelled_events: list[str] = []
    completed_late: list[str] = []

    @server.tool("echo", description="Echo input", input_model=_EchoInput)
    async def echo(args: _EchoInput, ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="sample__echo",
            data={"text": args.text, "session": ctx.session_id},
            message=args.text,
        )

    @server.tool("slow", description="Slow op", input_model=_DelayInput, timeout_seconds=0.1)
    async def slow(args: _DelayInput, _ctx: ExecutionContext) -> ToolOutcome:
        try:
            await asyncio.sleep(args.delay_seconds)
            completed_late.append("done")
            return ToolOutcome(status="succeeded", tool_name="sample__slow", message="late")
        except asyncio.CancelledError:
            cancelled_events.append("cancelled")
            raise

    conn = InProcessServerConnection(server)
    await conn.connect()
    try:
        tools = await conn.list_tools()
        assert [t.name for t in tools] == ["sample__echo", "sample__slow"]
        meta_echo = server.get_spec("sample__echo")
        assert meta_echo is not None
        assert tools[0].input_schema == meta_echo.metadata.json_schema()

        # Normal call
        ctx = ExecutionContext(session_id="sess-inproc")
        raw = await conn.call_tool("sample__echo", {"text": "hi"}, timeout_seconds=2.0, context=ctx)
        outcome = validate_builtin_call_result(raw, meta_echo.metadata)
        assert outcome.status == "succeeded"
        assert outcome.data == {"text": "hi", "session": "sess-inproc"}

        # Timeout sends notifications/cancelled and drops any late response
        with pytest.raises(TimeoutError):
            await conn.call_tool("sample__slow", {"delay_seconds": 2.0}, timeout_seconds=0.05)
        await asyncio.sleep(0.05)
        assert "cancelled" in cancelled_events
        assert completed_late == []

        # Task cancellation propagates cleanly and keeps session healthy
        task = asyncio.create_task(
            conn.call_tool("sample__slow", {"delay_seconds": 2.0}, timeout_seconds=5.0)
        )
        await asyncio.sleep(0.04)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.05)
        assert len(cancelled_events) >= 2

        # Subsequent call still works after timeout and cancellation
        raw2 = await conn.call_tool("sample__echo", {"text": "still-alive"}, timeout_seconds=2.0)
        outcome2 = validate_builtin_call_result(raw2, meta_echo.metadata)
        assert outcome2.status == "succeeded"
        assert outcome2.message == "still-alive"
    finally:
        await conn.aclose()

    # Closed connection fails closed
    with pytest.raises(TransportError) as exc_info:
        await conn.call_tool("sample__echo", {"text": "after-close"}, timeout_seconds=1.0)
    assert exc_info.value.code == "server_closed"


async def test_stdio_server_connection_real_subprocess_and_teardown() -> None:
    inline_server = dedent(
        """
        import asyncio
        import os
        from mcp import types
        from mcp.server.lowlevel import Server
        from mcp.server.stdio import stdio_server

        srv = Server("mini-stdio")

        async def on_list_tools(_ctx, _params):
            return types.ListToolsResult(
                tools=[
                    types.Tool(
                        name="ping",
                        description="Return pong",
                        input_schema={"type": "object", "properties": {"msg": {"type": "string"}}},
                    )
                ]
            )

        async def on_call_tool(_ctx, params):
            msg = (params.arguments or {}).get("msg", "")
            if msg == "crash":
                os._exit(1)
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=f"pong:{msg}")],
                structured_content={"pong": msg},
                is_error=False,
            )

        srv = Server("mini-stdio", on_list_tools=on_list_tools, on_call_tool=on_call_tool)

        async def main():
            async with stdio_server() as (r, w):
                await srv.run(r, w, srv.create_initialization_options())

        asyncio.run(main())
        """
    )

    cfg = ExternalServerConfig(
        transport="stdio",
        command=sys.executable,
        args=["-u", "-c", inline_server],
        timeout_seconds=10.0,
    )
    conn = StdioServerConnection("mini", cfg)
    await conn.connect()
    try:
        tools = await conn.list_tools()
        assert [t.name for t in tools] == ["ping"]
        res = await conn.call_tool("ping", {"msg": "hello"}, timeout_seconds=5.0)
        assert res.is_error is False
        assert res.structured_content == {"pong": "hello"}

        # Subprocess crash mid-call fails closed and marks connection disconnected
        with pytest.raises(TransportError) as crash_exc:
            await conn.call_tool("ping", {"msg": "crash"}, timeout_seconds=5.0)
        assert crash_exc.value.code in {"server_unavailable", "mcp_protocol_error"}
    finally:
        await conn.aclose()

    assert conn.is_closed is True
    assert conn.is_connected is False
