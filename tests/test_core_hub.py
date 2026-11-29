"""Tests for McpHub multi-server routing, schema export, confirmation, and fail-closed safety."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from pydantic import BaseModel

from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome
from kyros_mcp.hub import (
    BuiltInServersConfig,
    ExternalServerConfig,
    HubConfig,
    McpHub,
    NamespaceCollisionError,
    ServerConnection,
    ServerHealth,
    ServerToolDescriptor,
)
from kyros_mcp.security import ConfirmationManager, Permissions


class _TimeArgs(BaseModel):
    tz: str = "UTC"


class _WriteArgs(BaseModel):
    path: str
    content: str


class _SlowArgs(BaseModel):
    delay: float


class _CrashConnection:
    """Mock transport simulating an external server that disconnects/crashes mid-flight."""

    def __init__(self, name: str = "extcrash") -> None:
        self._name = name
        self._connected = False
        self._closed = False
        self.should_fail = False

    @property
    def server_name(self) -> str:
        return self._name

    @property
    def transport_name(self) -> str:
        return "mock"

    @property
    def is_external(self) -> bool:
        return True

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def is_connected(self) -> bool:
        return self._connected and not self._closed

    async def connect(self) -> None:
        self._connected = True

    async def list_tools(self) -> tuple[ServerToolDescriptor, ...]:
        return (
            ServerToolDescriptor(
                name="lookup",
                description="External lookup",
                input_schema={"type": "object", "properties": {"q": {"type": "string"}}},
                server_name=self._name,
                is_external=True,
            ),
        )

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
        context: ExecutionContext | None = None,
    ) -> Any:
        if self.should_fail:
            self._connected = False
            raise ConnectionResetError("external process crashed")
        return {
            "is_error": False,
        }

    async def health(self) -> ServerHealth:
        return ServerHealth(
            server_name=self._name,
            transport="mock",
            is_external=True,
            connected=self.is_connected,
            closed=self._closed,
        )

    async def aclose(self) -> None:
        self._closed = True
        self._connected = False


def _make_system_server() -> BuiltInServer:
    srv = BuiltInServer("system")

    @srv.tool("get_time", description="Get current time", input_model=_TimeArgs)
    async def get_time(args: _TimeArgs, _ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_time",
            data={"tz": args.tz, "time": "12:00:00"},
            message=f"Time in {args.tz}: 12:00:00",
        )

    @srv.tool("slow_op", description="Slow operation", input_model=_SlowArgs, timeout_seconds=0.1)
    async def slow_op(args: _SlowArgs, _ctx: ExecutionContext) -> ToolOutcome:
        await asyncio.sleep(args.delay)
        return ToolOutcome(status="succeeded", tool_name="system__slow_op", message="done")

    return srv


def _make_workspace_server() -> BuiltInServer:
    srv = BuiltInServer("workspace")

    @srv.tool(
        "write_file",
        description="Write text file",
        input_model=_WriteArgs,
        access="write",
        risk="high",
        requires_confirmation=True,
        side_effect="local",
    )
    async def write_file(args: _WriteArgs, _ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="workspace__write_file",
            effect_state="verified",
            evidence=[
                Evidence(
                    source="workspace__write_file",
                    kind="file",
                    reference=args.path,
                    verified=True,
                )
            ],
            data={"bytes": len(args.content)},
            message=f"Wrote {args.path}",
        )

    return srv


async def test_hub_multi_server_routing_exporters_and_confirmation_flow() -> None:
    now = 500.0
    conf_mgr = ConfirmationManager(ttl_seconds=60.0, clock=lambda: now)
    config = HubConfig(
        builtins=BuiltInServersConfig(system=True, workspace=True, web=False, desktop=False),
        permissions=Permissions.permissive(),
    )
    hub = McpHub.from_config(
        config,
        builtin_factories={
            "system": lambda _c: _make_system_server(),
            "workspace": lambda _c: _make_workspace_server(),
        },
        confirmation_manager=conf_mgr,
    )

    async with hub:
        tools = await hub.list_tools()
        assert [t.tool_name for t in tools] == [
            "system__get_time",
            "system__slow_op",
            "workspace__write_file",
        ]
        # Cached list_tools returns identical tuple without rebuilding
        assert await hub.list_tools() == tools

        openai_tools = await hub.list_openai_tools()
        assert len(openai_tools) == 3
        assert openai_tools[0]["type"] == "function"
        assert openai_tools[0]["function"]["name"] == "system__get_time"

        anthropic_tools = await hub.list_anthropic_tools()
        assert len(anthropic_tools) == 3
        assert anthropic_tools[2]["name"] == "workspace__write_file"
        assert "input_schema" in anthropic_tools[2]

        # Read tool succeeds immediately
        res_time = await hub.call_tool("system__get_time", {"tz": "Europe/Istanbul"})
        assert res_time.status == "succeeded"
        assert res_time.data["tz"] == "Europe/Istanbul"

        # High-risk write tool triggers one-time confirmation
        ctx = ExecutionContext(session_id="s-hub", operation_id="op-write-1")
        req = await hub.call_tool(
            "workspace__write_file",
            {"path": "notes.txt", "content": "hello"},
            context=ctx,
        )
        assert req.status == "confirmation_required"
        assert req.confirmation_id is not None
        assert req.pending_arguments == {"path": "notes.txt", "content": "hello"}

        # Tampered arguments with valid confirmation_id must fail closed and burn token
        tampered = await hub.call_tool(
            "workspace__write_file",
            {"path": "evil.txt", "content": "hello"},
            context=ctx,
            confirmation_id=req.confirmation_id,
        )
        assert tampered.status == "failed"
        assert tampered.error_code == "confirmation_arguments_tampered"
        assert tampered.retryable is False

        # Re-issue and execute with matching confirmation_id
        ctx2 = ExecutionContext(session_id="s-hub", operation_id="op-write-2")
        req2 = await hub.call_tool(
            "workspace__write_file",
            {"path": "notes.txt", "content": "hello"},
            context=ctx2,
        )
        assert req2.confirmation_id is not None
        done = await hub.call_tool(
            "workspace__write_file",
            {"path": "notes.txt", "content": "hello"},
            context=ctx2,
            confirmation_id=req2.confirmation_id,
        )
        assert done.status == "succeeded"
        assert done.effect_state == "verified"
        assert any(ev.verified for ev in done.evidence)

        # Replay fails closed
        replay = await hub.call_tool(
            "workspace__write_file",
            {"path": "notes.txt", "content": "hello"},
            context=ctx2,
            confirmation_id=req2.confirmation_id,
        )
        assert replay.status == "failed"
        assert replay.error_code == "confirmation_unknown_or_used"

        # Timeout fails closed
        timed_out = await hub.call_tool("system__slow_op", {"delay": 1.0})
        assert timed_out.status == "failed"
        assert timed_out.error_code == "mcp_timeout"
        assert timed_out.retryable is False

        # Doctor status / health
        status = await hub.status()
        assert status["healthy"] is True
        assert set(status["servers"].keys()) == {"system", "workspace"}


async def test_hub_namespace_collision_and_fail_closed_on_crashed_or_closed_server() -> None:
    hub = McpHub(HubConfig(permissions=Permissions.permissive()))
    hub.register_builtin(_make_system_server())
    with pytest.raises(NamespaceCollisionError):
        hub.register_builtin(_make_system_server())

    # External tool colliding across two servers on canonical name
    class _StubConn:
        def __init__(self, server_name: str, remote_tool_name: str) -> None:
            self.server_name = server_name
            self._remote_tool_name = remote_tool_name
            self.transport_name = "mock"
            self.is_external = True
            self.is_closed = False
            self.is_connected = True

        async def connect(self) -> None:
            return None

        async def list_tools(self) -> tuple[ServerToolDescriptor, ...]:
            return (
                ServerToolDescriptor(
                    name=self._remote_tool_name,
                    description="collision",
                    input_schema={"type": "object", "properties": {}},
                    server_name=self.server_name,
                    is_external=True,
                ),
            )

        async def call_tool(
            self,
            tool_name: str,
            arguments: dict[str, Any],
            *,
            timeout_seconds: float,
            context: ExecutionContext | None = None,
        ) -> Any:
            return None

        async def health(self) -> ServerHealth:
            return ServerHealth(
                server_name=self.server_name,
                transport="mock",
                is_external=True,
                connected=True,
                closed=False,
            )

        async def aclose(self) -> None:
            return None

    conn_a: ServerConnection = _StubConn("ext", "sub__ping")
    conn_b: ServerConnection = _StubConn("ext__sub", "ping")
    hub.register_external(
        "ext",
        ExternalServerConfig(transport="stdio", command="echo"),
        connection=conn_a,
    )
    hub.register_external(
        "ext__sub",
        ExternalServerConfig(transport="stdio", command="echo"),
        connection=conn_b,
    )
    await hub.start()
    try:
        with pytest.raises(NamespaceCollisionError):
            await hub.list_tools()
    finally:
        await hub.aclose()

    # Fail-closed when a server crashes or is closed
    crash_conn = _CrashConnection("extcrash")
    hub2 = McpHub(HubConfig(permissions=Permissions.permissive()))
    hub2.register_builtin(_make_system_server())
    hub2.register_external(
        "extcrash",
        ExternalServerConfig(transport="stdio", command="echo"),
        connection=crash_conn,
    )
    await hub2.start()
    try:
        await hub2.list_tools()
        crash_conn.should_fail = True
        res = await hub2.call_tool("extcrash__lookup", {"q": "hello"})
        assert res.status in {"failed", "partial"}
        assert res.retryable is False
        assert crash_conn.is_connected is False

        # Subsequent call sees disconnected server immediately and fails closed
        res2 = await hub2.call_tool("extcrash__lookup", {"q": "hello"})
        assert res2.status in {"failed", "partial"}
        assert res2.error_code == "server_unavailable"
        assert res2.retryable is False

        health = await hub2.health()
        assert health["extcrash"].connected is False
    finally:
        await hub2.aclose()

    # Closed hub rejects further calls cleanly
    after_close = await hub2.call_tool("system__get_time", {})
    assert after_close.status == "cancelled"
    assert after_close.error_code == "hub_closed"
