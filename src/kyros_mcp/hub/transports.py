"""Cross-platform MCP transport wrappers (in-process, stdio, streamable-http)."""

from __future__ import annotations

import asyncio
import ipaddress
from contextlib import AsyncExitStack
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

import anyio
from pydantic import BaseModel, ConfigDict

from kyros_mcp.core.audit import redact_secrets, redact_text
from kyros_mcp.core.contracts import ExecutionContext
from kyros_mcp.core.specs import ACTIVE_EXECUTION_CONTEXT, BuiltInServer
from kyros_mcp.hub.config import ExternalServerConfig


class TransportError(RuntimeError):
    """Raised when an MCP transport is closed, crashed, or fails protocol framing."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ServerToolDescriptor:
    """Plain-Python tool descriptor extracted from a server's tools/list."""

    name: str
    description: str
    input_schema: dict[str, Any]
    server_name: str
    is_external: bool = False


class ServerHealth(BaseModel):
    """Health snapshot for a single registered MCP server connection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_name: str
    transport: str
    is_external: bool
    connected: bool
    closed: bool
    tool_count: int = 0
    last_error: str | None = None
    details: dict[str, Any] = {}


class ServerConnection(Protocol):
    """Unified async transport interface consumed by McpHub."""

    @property
    def server_name(self) -> str: ...

    @property
    def transport_name(self) -> str: ...

    @property
    def is_external(self) -> bool: ...

    @property
    def is_closed(self) -> bool: ...

    @property
    def is_connected(self) -> bool: ...

    async def connect(self) -> None: ...

    async def list_tools(self) -> tuple[ServerToolDescriptor, ...]: ...

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
        context: ExecutionContext | None = None,
    ) -> Any: ...

    async def health(self) -> ServerHealth: ...

    async def aclose(self) -> None: ...


def is_loopback_host(hostname: str | None) -> bool:
    """Return True if *hostname* refers to a local loopback address."""
    if not hostname:
        return False
    lowered = hostname.strip().lower()
    if lowered == "localhost" or lowered.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def validate_http_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Enforce HTTPS (or loopback HTTP) and forbid embedded URL credentials."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid MCP HTTP URL {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("MCP HTTP URL must not embed username/password credentials")
    if (
        parsed.scheme == "http"
        and not allow_insecure_http
        and not is_loopback_host(parsed.hostname)
    ):
        raise ValueError(
            "Plain http:// MCP URLs require loopback hosts unless allow_insecure_http=True"
        )
    return url


def _flatten_exceptions(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        leaves: list[BaseException] = []
        for child in exc.exceptions:
            leaves.extend(_flatten_exceptions(child))
        return leaves
    return [exc]


def _extract_tool_descriptors(
    result: Any,
    *,
    server_name: str,
    is_external: bool,
) -> tuple[ServerToolDescriptor, ...]:
    descriptors: list[ServerToolDescriptor] = []
    for tool in getattr(result, "tools", ()) or ():
        name = getattr(tool, "name", None)
        if type(name) is not str or not name:
            continue
        raw_schema = getattr(tool, "input_schema", None)
        if raw_schema is None:
            raw_schema = getattr(tool, "inputSchema", None)
        if type(raw_schema) is not dict:
            raw_schema = {"type": "object", "properties": {}}
        description = getattr(tool, "description", "")
        descriptors.append(
            ServerToolDescriptor(
                name=name,
                description=description if isinstance(description, str) else "",
                input_schema=deepcopy(raw_schema),
                server_name=server_name,
                is_external=is_external,
            )
        )
    return tuple(descriptors)


class _BaseClientConnection:
    """Shared lifecycle, cancellation, and error-isolation logic for mcp==2.3.0 sessions."""

    def __init__(self, *, server_name: str, transport_name: str, is_external: bool) -> None:
        self._server_name = server_name
        self._transport_name = transport_name
        self._is_external = is_external
        self._session: Any = None
        self._connected = False
        self._closed = False
        self._last_error: str | None = None
        self._last_tool_count = 0
        self._inflight: set[asyncio.Task[Any]] = set()
        self._connect_lock = asyncio.Lock()
        self._owner_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None

    @property
    def server_name(self) -> str:
        return self._server_name

    @property
    def transport_name(self) -> str:
        return self._transport_name

    @property
    def is_external(self) -> bool:
        return self._is_external

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def is_connected(self) -> bool:
        return self._connected and not self._closed

    async def _open_session(self, stack: AsyncExitStack) -> Any:
        raise NotImplementedError

    def _health_details(self) -> dict[str, Any]:
        return {}

    async def _run_owner(
        self,
        ready: asyncio.Event,
        stop: asyncio.Event,
        error_holder: list[BaseException],
    ) -> None:
        stack = AsyncExitStack()
        try:
            session = await self._open_session(stack)
            self._session = session
            self._connected = True
            self._last_error = None
            ready.set()
            await stop.wait()
        except BaseException as exc:
            self._connected = False
            self._session = None
            self._last_error = redact_text(f"{type(exc).__name__}: {exc}")
            error_holder.append(exc)
            ready.set()
        finally:
            self._connected = False
            self._session = None
            with anyio.CancelScope(shield=True):
                try:
                    await stack.aclose()
                except BaseException as exc:
                    if not self._last_error:
                        self._last_error = f"close_error: {type(exc).__name__}"

    async def connect(self) -> None:
        async with self._connect_lock:
            if self._closed:
                raise TransportError("server_closed", f"Server {self._server_name!r} is closed")
            if self._connected and self._session is not None:
                return

            ready = asyncio.Event()
            stop = asyncio.Event()
            error_holder: list[BaseException] = []
            self._stop_event = stop
            self._owner_task = asyncio.create_task(
                self._run_owner(ready, stop, error_holder),
                name=f"kyros_mcp.{self._server_name}.owner",
            )
            await ready.wait()
            if error_holder:
                exc = error_holder[0]
                await asyncio.gather(self._owner_task, return_exceptions=True)
                self._owner_task = None
                self._stop_event = None
                if isinstance(exc, asyncio.CancelledError):
                    raise exc
                raise TransportError(
                    "connect_failed",
                    f"Failed to connect to {self._server_name!r}: {exc}",
                ) from exc

    def _require_session(self) -> Any:
        if self._closed:
            raise TransportError("server_closed", f"Server {self._server_name!r} is closed")
        if not self._connected or self._session is None:
            raise TransportError(
                "server_unavailable",
                f"Server {self._server_name!r} is not connected",
            )
        return self._session

    async def list_tools(self) -> tuple[ServerToolDescriptor, ...]:
        session = self._require_session()
        try:
            result = await session.list_tools()
        except BaseException as exc:
            self._handle_transport_failure(exc)
            raise  # pragma: no cover
        descriptors = _extract_tool_descriptors(
            result,
            server_name=self._server_name,
            is_external=self._is_external,
        )
        self._last_tool_count = len(descriptors)
        return descriptors

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        timeout_seconds: float,
        context: ExecutionContext | None = None,
    ) -> Any:
        session = self._require_session()
        task = asyncio.current_task()
        if task is not None:
            self._inflight.add(task)

        token = ACTIVE_EXECUTION_CONTEXT.set(context) if context is not None else None
        try:
            return await asyncio.wait_for(
                session.call_tool(
                    tool_name,
                    deepcopy(arguments),
                    read_timeout_seconds=float(timeout_seconds),
                ),
                timeout=float(timeout_seconds) + 0.5,
            )
        except BaseException as exc:
            self._handle_transport_failure(exc)
            raise  # pragma: no cover
        finally:
            if token is not None:
                ACTIVE_EXECUTION_CONTEXT.reset(token)
            if task is not None:
                self._inflight.discard(task)

    def _handle_transport_failure(self, exc: BaseException) -> None:
        from mcp import types
        from mcp.shared.exceptions import MCPError

        leaves = _flatten_exceptions(exc)
        for leaf in leaves:
            if isinstance(leaf, (KeyboardInterrupt, SystemExit)):
                raise leaf
        for leaf in leaves:
            if isinstance(leaf, asyncio.CancelledError):
                raise asyncio.CancelledError() from None
        for leaf in leaves:
            if isinstance(leaf, TimeoutError):
                self._last_error = "mcp_timeout"
                raise TimeoutError("MCP tool call timed out") from exc
            if isinstance(leaf, MCPError) and getattr(leaf, "code", None) == types.REQUEST_TIMEOUT:
                self._last_error = "mcp_timeout"
                raise TimeoutError("MCP tool call timed out") from exc
        for leaf in leaves:
            if isinstance(leaf, MCPError):
                self._last_error = redact_text(f"MCPError: {leaf}")
                raise TransportError("mcp_protocol_error", redact_text(str(leaf))) from exc

        # Stream/subprocess died or protocol framing broke -> fail closed and mark disconnected.
        self._connected = False
        self._last_error = redact_text(f"{type(exc).__name__}: {exc}")
        raise TransportError(
            "server_unavailable",
            redact_text(f"Server {self._server_name!r} failed: {exc}"),
        ) from exc

    async def health(self) -> ServerHealth:
        return ServerHealth(
            server_name=self._server_name,
            transport=self._transport_name,
            is_external=self._is_external,
            connected=self.is_connected,
            closed=self._closed,
            tool_count=self._last_tool_count,
            last_error=self._last_error,
            details=self._health_details(),
        )

    async def aclose(self) -> None:
        self._closed = True
        self._connected = False
        current = asyncio.current_task()
        pending = [t for t in self._inflight if t is not current and not t.done()]
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

        stop = self._stop_event
        owner = self._owner_task
        self._stop_event = None
        self._owner_task = None
        self._session = None
        if stop is not None:
            stop.set()
        if owner is not None and not owner.done():
            await asyncio.gather(owner, return_exceptions=True)


class InProcessServerConnection(_BaseClientConnection):
    """In-process JSON-RPC connection over `mcp==2.3.0` memory streams (zero sockets)."""

    def __init__(
        self,
        builtin_server: BuiltInServer | None = None,
        *,
        server_name: str | None = None,
        mcp_server: Any | None = None,
    ) -> None:
        if builtin_server is not None:
            name = builtin_server.name
            raw_server = builtin_server.build_mcp_server()
        elif server_name is not None and mcp_server is not None:
            name = server_name
            raw_server = mcp_server
        else:
            raise ValueError("Provide either builtin_server or both server_name and mcp_server")
        super().__init__(server_name=name, transport_name="in-process", is_external=False)
        self._builtin_server = builtin_server
        self._mcp_server = raw_server

    async def _open_session(self, stack: AsyncExitStack) -> Any:
        from mcp.client import Client

        client = Client(self._mcp_server, mode="legacy")
        return await stack.enter_async_context(client)


class StdioServerConnection(_BaseClientConnection):
    """External MCP server subprocess transport over `mcp.client.stdio`."""

    def __init__(self, server_name: str, config: ExternalServerConfig) -> None:
        if config.transport != "stdio" or not config.command:
            raise ValueError("StdioServerConnection requires transport='stdio' and command")
        super().__init__(server_name=server_name, transport_name="stdio", is_external=True)
        self._config = config

    def _health_details(self) -> dict[str, Any]:
        return {
            "command": self._config.command,
            "args": list(self._config.args),
            "cwd": self._config.cwd,
        }

    async def _open_session(self, stack: AsyncExitStack) -> Any:
        from mcp.client import Client
        from mcp.client.stdio import StdioServerParameters

        params = StdioServerParameters(
            command=self._config.command or "",
            args=list(self._config.args),
            env=dict(self._config.env) if self._config.env else None,
            cwd=self._config.cwd,
        )
        client = Client(
            params,
            mode="legacy",
            read_timeout_seconds=float(self._config.timeout_seconds),
        )
        return await stack.enter_async_context(client)


class HttpServerConnection(_BaseClientConnection):
    """External Streamable-HTTP MCP server transport with HTTPS/loopback and redirect checks."""

    def __init__(
        self,
        server_name: str,
        config: ExternalServerConfig,
        *,
        allow_insecure_http: bool = False,
        block_redirects: bool = True,
    ) -> None:
        if config.transport != "http" or not config.url:
            raise ValueError("HttpServerConnection requires transport='http' and url")
        validated_url = validate_http_url(config.url, allow_insecure_http=allow_insecure_http)
        super().__init__(
            server_name=server_name,
            transport_name="streamable-http",
            is_external=True,
        )
        self._config = config
        self._url = validated_url
        self._block_redirects = block_redirects

    def redacted_headers(self) -> dict[str, Any]:
        """Return a secret-redacted copy of configured HTTP headers."""
        redacted = redact_secrets(self._config.headers)
        return redacted if isinstance(redacted, dict) else {}

    def _health_details(self) -> dict[str, Any]:
        return {
            "url": redact_text(self._url),
            "headers": self.redacted_headers(),
        }

    async def _open_session(self, stack: AsyncExitStack) -> Any:
        import httpx2
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        headers = dict(self._config.headers) if self._config.headers else None
        timeout = httpx2.Timeout(float(self._config.timeout_seconds))
        http_client = httpx2.AsyncClient(headers=headers, timeout=timeout)
        if self._block_redirects:
            async def _reject_redirect(response: httpx2.Response) -> None:
                if 300 <= response.status_code < 400:
                    raise httpx2.HTTPError(
                        f"Redirect blocked by kyros-mcp HTTP policy (status={response.status_code})"
                    )

            http_client.event_hooks["response"].append(_reject_redirect)

        await stack.enter_async_context(http_client)
        read_stream, write_stream = await stack.enter_async_context(
            streamable_http_client(self._url, http_client=http_client)
        )
        session = await stack.enter_async_context(
            ClientSession(
                read_stream,
                write_stream,
                read_timeout_seconds=float(self._config.timeout_seconds),
            )
        )
        await session.initialize()
        return session


__all__ = [
    "HttpServerConnection",
    "InProcessServerConnection",
    "ServerConnection",
    "ServerHealth",
    "ServerToolDescriptor",
    "StdioServerConnection",
    "TransportError",
    "is_loopback_host",
    "validate_http_url",
]
