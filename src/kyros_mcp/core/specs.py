"""Tool metadata specifications and BuiltInServer declarative wiring."""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, cast, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from kyros_mcp.core.contracts import (
    AccessMode,
    ExecutionContext,
    RiskLevel,
    SideEffectKind,
    ToolOutcome,
)

_CANONICAL_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*__[a-zA-Z0-9_.-]+$")
_SEGMENT_RE = re.compile(r"^[a-z][a-z0-9_]*$")

ModelT = TypeVar("ModelT", bound=BaseModel)
AsyncToolHandler = Callable[[Any, ExecutionContext], Awaitable[ToolOutcome]]
SyncOrAsyncToolHandler = Callable[[Any, ExecutionContext], Awaitable[ToolOutcome] | ToolOutcome]

ACTIVE_EXECUTION_CONTEXT: ContextVar[ExecutionContext | None] = ContextVar(
    "kyros_mcp_active_execution_context",
    default=None,
)


def canonical_tool_name(server_name: str, action: str) -> str:
    """Build and validate a canonical `<server>__<action>` tool name."""
    if not _SEGMENT_RE.match(server_name):
        raise ValueError(f"Invalid server name {server_name!r}; expected lowercase [a-z][a-z0-9_]*")
    if not _SEGMENT_RE.match(action):
        raise ValueError(f"Invalid action name {action!r}; expected lowercase [a-z][a-z0-9_]*")
    return f"{server_name}__{action}"


class ToolMetadata(BaseModel):
    """Declarative policy and schema metadata for a canonical `<server>__<action>` tool."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=False)

    name: str
    description: str
    access: AccessMode = "read"
    risk: RiskLevel = "low"
    network: bool = False
    private_data: bool = False
    requires_confirmation: bool = False
    timeout_seconds: float = Field(default=15.0, gt=0.0)
    max_output_bytes: int = Field(default=65536, ge=256)
    side_effect: SideEffectKind = "none"
    input_model: type[BaseModel]

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _CANONICAL_NAME_RE.match(value):
            raise ValueError(
                f"ToolMetadata.name {value!r} must follow canonical '<server>__<action>' format"
            )
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("ToolMetadata.description must be non-empty")
        return value

    @field_validator("input_model")
    @classmethod
    def _validate_input_model(cls, value: type[BaseModel]) -> type[BaseModel]:
        if not (isinstance(value, type) and issubclass(value, BaseModel)):
            raise TypeError("ToolMetadata.input_model must be a Pydantic BaseModel subclass")
        return value

    @property
    def server_name(self) -> str:
        return self.name.split("__", 1)[0]

    @property
    def action_name(self) -> str:
        return self.name.split("__", 1)[1]

    def json_schema(self) -> dict[str, Any]:
        """Return a deep copy of the Pydantic JSON schema for tool parameters."""
        return deepcopy(self.input_model.model_json_schema())

    def to_openai_tool(self) -> dict[str, Any]:
        """Export tool definition in OpenAI / Gemma / llama.cpp function-calling format."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.json_schema(),
            },
        }

    def to_anthropic_tool(self) -> dict[str, Any]:
        """Export tool definition in Anthropic tool-use format."""
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.json_schema(),
        }


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Bound tool specification pairing `ToolMetadata` with an async execution handler."""

    metadata: ToolMetadata
    handler: AsyncToolHandler

    @property
    def name(self) -> str:
        return self.metadata.name

    @property
    def description(self) -> str:
        return self.metadata.description

    @classmethod
    def create(
        cls,
        *,
        name: str,
        description: str,
        input_model: type[BaseModel],
        handler: SyncOrAsyncToolHandler,
        access: AccessMode = "read",
        risk: RiskLevel = "low",
        network: bool = False,
        private_data: bool = False,
        requires_confirmation: bool = False,
        timeout_seconds: float = 15.0,
        max_output_bytes: int = 65536,
        side_effect: SideEffectKind = "none",
    ) -> ToolSpec:
        metadata = ToolMetadata(
            name=name,
            description=description,
            access=access,
            risk=risk,
            network=network,
            private_data=private_data,
            requires_confirmation=requires_confirmation,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
            side_effect=side_effect,
            input_model=input_model,
        )
        return cls(metadata=metadata, handler=_normalize_handler(handler))


def _normalize_handler(handler: SyncOrAsyncToolHandler) -> AsyncToolHandler:
    async def _wrapped(args: Any, ctx: ExecutionContext) -> ToolOutcome:
        if inspect.iscoroutinefunction(handler) or inspect.iscoroutinefunction(
            type(handler).__call__
        ):
            async_fn = cast(Callable[[Any, ExecutionContext], Awaitable[ToolOutcome]], handler)
            result = await async_fn(args, ctx)
        else:
            raw = await asyncio.to_thread(handler, args, ctx)
            result = await raw if inspect.isawaitable(raw) else raw
        if not isinstance(result, ToolOutcome):
            raise TypeError(f"Tool handler must return ToolOutcome, got {type(result).__name__}")
        return result

    return _wrapped


@runtime_checkable
class BuiltInServerProtocol(Protocol):
    """Protocol implemented by all modular built-in MCP servers."""

    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def specs(self) -> Mapping[str, ToolSpec]: ...

    def tool_metadata(self) -> tuple[ToolMetadata, ...]: ...

    def build_mcp_server(self) -> Any: ...


class BuiltInServer:
    """Declarative base/builder for built-in MCP servers with automatic `mcp.server` wiring."""

    def __init__(
        self,
        name: str,
        *,
        version: str = "0.1.0",
        description: str = "",
    ) -> None:
        if not _SEGMENT_RE.match(name):
            raise ValueError(f"Invalid server name {name!r}; expected lowercase [a-z][a-z0-9_]*")
        self._name = name
        self._version = version
        self._description = description
        self._specs: dict[str, ToolSpec] = {}

    @property
    def name(self) -> str:
        return self._name

    @property
    def version(self) -> str:
        return self._version

    @property
    def description(self) -> str:
        return self._description

    @property
    def specs(self) -> Mapping[str, ToolSpec]:
        return dict(self._specs)

    def tool_metadata(self) -> tuple[ToolMetadata, ...]:
        """Return immutable metadata tuple for all registered tools in declaration order."""
        return tuple(spec.metadata for spec in self._specs.values())

    def get_spec(self, tool_name: str) -> ToolSpec | None:
        """Look up a registered `ToolSpec` by canonical `<server>__<action>` name."""
        return self._specs.get(tool_name)

    def add_tool(self, spec: ToolSpec) -> ToolSpec:
        """Register an already-constructed `ToolSpec` on this server."""
        if spec.metadata.server_name != self._name:
            raise ValueError(
                f"Tool {spec.name!r} does not belong to server {self._name!r}"
            )
        if spec.name in self._specs:
            raise ValueError(f"Duplicate tool registration {spec.name!r} on server {self._name!r}")
        self._specs[spec.name] = spec
        return spec

    def tool(
        self,
        action: str,
        *,
        description: str,
        input_model: type[ModelT],
        access: AccessMode = "read",
        risk: RiskLevel = "low",
        network: bool = False,
        private_data: bool = False,
        requires_confirmation: bool = False,
        timeout_seconds: float = 15.0,
        max_output_bytes: int = 65536,
        side_effect: SideEffectKind = "none",
    ) -> Callable[
        [Callable[[ModelT, ExecutionContext], Awaitable[ToolOutcome] | ToolOutcome]],
        Callable[[ModelT, ExecutionContext], Awaitable[ToolOutcome] | ToolOutcome],
    ]:
        """Decorator that registers a tool handler under `<server>__<action>`."""
        full_name = canonical_tool_name(self._name, action)

        def decorator(
            fn: Callable[[ModelT, ExecutionContext], Awaitable[ToolOutcome] | ToolOutcome],
        ) -> Callable[[ModelT, ExecutionContext], Awaitable[ToolOutcome] | ToolOutcome]:
            spec = ToolSpec.create(
                name=full_name,
                description=description,
                input_model=input_model,
                handler=fn,
                access=access,
                risk=risk,
                network=network,
                private_data=private_data,
                requires_confirmation=requires_confirmation,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                side_effect=side_effect,
            )
            self.add_tool(spec)
            return fn

        return decorator

    def build_mcp_server(self) -> Any:
        """Build an official `mcp.server.lowlevel.Server` wired to this server's `ToolSpec`s."""
        from mcp import types
        from mcp.server.lowlevel import Server

        built_in = self

        async def handle_list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
            tools = [
                types.Tool(
                    name=spec.name,
                    description=spec.description,
                    input_schema=spec.metadata.json_schema(),
                )
                for spec in built_in._specs.values()
            ]
            return types.ListToolsResult(tools=tools)

        async def handle_call_tool(
            ctx: Any,
            params: types.CallToolRequestParams,
        ) -> types.CallToolResult:
            if getattr(ctx, "request_id", None) is None:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text="Missing request context.")],
                    is_error=True,
                )
            tool_name = getattr(params, "name", "")
            spec = built_in._specs.get(tool_name)
            if spec is None:
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=f"Unknown tool: {tool_name}")],
                    is_error=True,
                )
            raw_args = getattr(params, "arguments", None)
            args_dict: dict[str, Any] = {} if raw_args is None else dict(raw_args)
            try:
                parsed = spec.metadata.input_model.model_validate(args_dict)
            except ValidationError as exc:
                invalid = ToolOutcome(
                    status="failed",
                    tool_name=spec.name,
                    error_code="invalid_arguments",
                    retryable=False,
                    message=(
                        f"Invalid arguments for {spec.name}: "
                        f"{exc.error_count()} validation error(s)."
                    ),
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=invalid.message)],
                    structured_content=invalid.wire_projection(),
                    is_error=False,
                )

            exec_ctx = ACTIVE_EXECUTION_CONTEXT.get()
            if exec_ctx is None:
                exec_ctx = ExecutionContext(purpose="action", caller="mcp-wire", confirmed=False)

            try:
                outcome = await spec.handler(parsed, exec_ctx)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                effectful = spec.metadata.side_effect in {"local", "system", "external"}
                failed = ToolOutcome(
                    status="partial" if effectful else "failed",
                    tool_name=spec.name,
                    error_code="handler_error",
                    retryable=False,
                    effect_state="unknown" if effectful else None,
                    message=f"Tool execution failed: {type(exc).__name__}",
                )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=failed.message)],
                    structured_content=failed.wire_projection(),
                    is_error=False,
                )

            normalized = outcome.model_copy(
                deep=True,
                update={
                    "tool_name": spec.name,
                    "retryable": False,
                },
            )
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=normalized.message)],
                structured_content=normalized.wire_projection(),
                is_error=False,
            )

        return Server(
            self._name,
            version=self._version,
            instructions=self._description or None,
            on_list_tools=handle_list_tools,
            on_call_tool=handle_call_tool,
        )


__all__ = [
    "ACTIVE_EXECUTION_CONTEXT",
    "AsyncToolHandler",
    "BuiltInServer",
    "BuiltInServerProtocol",
    "SyncOrAsyncToolHandler",
    "ToolMetadata",
    "ToolSpec",
    "canonical_tool_name",
]
