"""Universal MCP Hub: unified discovery, LLM schema export, and fail-closed execution gateway."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict

from kyros_mcp.core.audit import AuditLogger
from kyros_mcp.core.contracts import (
    ExecutionContext,
    ToolOutcome,
    is_finite_json_value,
)
from kyros_mcp.core.specs import BuiltInServer, ToolMetadata
from kyros_mcp.hub.config import ExternalServerConfig, HubConfig
from kyros_mcp.hub.transports import (
    HttpServerConnection,
    InProcessServerConnection,
    ServerConnection,
    ServerHealth,
    StdioServerConnection,
    TransportError,
)
from kyros_mcp.security.confirmation import ConfirmationManager
from kyros_mcp.security.policy import Permissions, PolicyEngine
from kyros_mcp.security.validation import (
    fail_closed_outcome,
    validate_builtin_call_result,
    validate_external_call_result,
)


class NamespaceCollisionError(ValueError):
    """Raised when two MCP servers attempt to expose the same canonical tool name."""


class _ExternalArguments(BaseModel):
    """Permissive validated carrier for external MCP tool JSON objects."""

    model_config = ConfigDict(extra="allow")


@dataclass(frozen=True, slots=True)
class RegisteredTool:
    """Discovered and policy-annotated tool entry inside McpHub."""

    tool_name: str
    server_name: str
    remote_name: str
    description: str
    input_schema: dict[str, Any]
    metadata: ToolMetadata
    is_external: bool


@dataclass(slots=True)
class _ServerSlot:
    name: str
    connection: ServerConnection
    is_external: bool
    builtin: BuiltInServer | None = None
    external_config: ExternalServerConfig | None = None


class McpHub:
    """Universal MCP host managing built-in and external servers behind a fail-closed gateway."""

    def __init__(
        self,
        config: HubConfig | None = None,
        *,
        audit_logger: AuditLogger | None = None,
        policy_engine: PolicyEngine | None = None,
        confirmation_manager: ConfirmationManager | None = None,
    ) -> None:
        self._config = config or HubConfig()
        self._audit = audit_logger or AuditLogger(max_events=self._config.max_audit_events)
        self._policy = policy_engine or PolicyEngine()
        self._confirmations = confirmation_manager or ConfirmationManager(
            ttl_seconds=self._config.confirmation_ttl_seconds
        )
        self._slots: dict[str, _ServerSlot] = {}
        self._revision = 0
        self._cached_revision: int | None = None
        self._catalog: dict[str, RegisteredTool] = {}
        self._started = False
        self._closed = False
        self._lifecycle_lock = asyncio.Lock()

    @property
    def config(self) -> HubConfig:
        return self._config

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit

    @property
    def policy_engine(self) -> PolicyEngine:
        return self._policy

    @property
    def confirmation_manager(self) -> ConfirmationManager:
        return self._confirmations

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def revision(self) -> int:
        return self._revision

    @classmethod
    def from_config(
        cls,
        config: HubConfig,
        *,
        builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
        audit_logger: AuditLogger | None = None,
        policy_engine: PolicyEngine | None = None,
        confirmation_manager: ConfirmationManager | None = None,
    ) -> McpHub:
        """Build an McpHub from *config*, instantiating enabled built-ins and external servers."""
        hub = cls(
            config,
            audit_logger=audit_logger,
            policy_engine=policy_engine,
            confirmation_manager=confirmation_manager,
        )
        for name in config.builtins.enabled_names():
            factory: Callable[[HubConfig], BuiltInServer] | None = None
            if builtin_factories is not None and name in builtin_factories:
                factory = builtin_factories[name]
            else:
                from kyros_mcp.servers import get_builtin_server_factory

                factory = get_builtin_server_factory(name)
            server = factory(config)
            hub.register_builtin(server)

        for ext_name, ext_cfg in config.external_servers.items():
            if ext_cfg.enabled:
                hub.register_external(ext_name, ext_cfg)
        return hub

    @classmethod
    def from_file(
        cls,
        path: str,
        *,
        builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
        audit_logger: AuditLogger | None = None,
        policy_engine: PolicyEngine | None = None,
        confirmation_manager: ConfirmationManager | None = None,
    ) -> McpHub:
        """Load HubConfig from TOML or mcp_servers.json and construct an McpHub."""
        config = HubConfig.from_file(path)
        return cls.from_config(
            config,
            builtin_factories=builtin_factories,
            audit_logger=audit_logger,
            policy_engine=policy_engine,
            confirmation_manager=confirmation_manager,
        )

    async def __aenter__(self) -> McpHub:
        await self.start()
        return self

    async def __aexit__(self, *_args: Any) -> None:
        await self.aclose()

    def register_builtin(
        self,
        server: BuiltInServer,
        *,
        connection: ServerConnection | None = None,
    ) -> None:
        """Register a built-in server (connected over InProcessServerConnection)."""
        if self._closed:
            raise RuntimeError("Cannot register server on a closed McpHub")
        if server.name in self._slots:
            raise NamespaceCollisionError(f"Server {server.name!r} is already registered")
        conn = connection if connection is not None else InProcessServerConnection(server)
        self._slots[server.name] = _ServerSlot(
            name=server.name,
            connection=conn,
            is_external=False,
            builtin=server,
        )
        self._bump_revision()

    def register_external(
        self,
        name: str,
        config: ExternalServerConfig,
        *,
        connection: ServerConnection | None = None,
    ) -> None:
        """Register an external stdio or streamable-http MCP server."""
        if self._closed:
            raise RuntimeError("Cannot register server on a closed McpHub")
        if not name.strip():
            raise ValueError("External server name must be non-empty")
        if name in self._slots:
            raise NamespaceCollisionError(f"Server {name!r} is already registered")
        if connection is not None:
            conn = connection
        elif config.transport == "stdio":
            conn = StdioServerConnection(name, config)
        elif config.transport == "http":
            conn = HttpServerConnection(
                name,
                config,
                allow_insecure_http=self._config.allow_insecure_http,
            )
        else:
            raise ValueError(f"Unsupported transport {config.transport!r}")

        self._slots[name] = _ServerSlot(
            name=name,
            connection=conn,
            is_external=True,
            external_config=config,
        )
        self._bump_revision()

    def _bump_revision(self) -> None:
        self._revision += 1
        self._cached_revision = None
        self._catalog.clear()

    async def start(self) -> None:
        """Connect all registered servers. Connection failures are isolated per server."""
        async with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("McpHub is closed")
            slots = list(self._slots.values())
            for slot in slots:
                if slot.connection.is_connected or slot.connection.is_closed:
                    continue
                try:
                    await slot.connection.connect()
                except Exception as exc:
                    self._audit.log(
                        event_type="server_connect_failed",
                        session_id="hub",
                        operation_id="startup",
                        server_name=slot.name,
                        status="failed",
                        reason=type(exc).__name__,
                        details={"error": str(exc)},
                    )
            self._started = True
            self._bump_revision()

    async def aclose(self) -> None:
        """Close all registered server connections cleanly."""
        async with self._lifecycle_lock:
            self._closed = True
            slots = list(self._slots.values())
            if slots:
                await asyncio.gather(
                    *(slot.connection.aclose() for slot in slots),
                    return_exceptions=True,
                )
            self._catalog.clear()
            self._cached_revision = None

    async def _ensure_catalog(self, *, refresh: bool = False) -> dict[str, RegisteredTool]:
        if self._closed:
            raise RuntimeError("McpHub is closed")
        if not refresh and self._cached_revision == self._revision and self._catalog:
            return self._catalog

        catalog: dict[str, RegisteredTool] = {}
        for slot in self._slots.values():
            if not slot.connection.is_connected or slot.connection.is_closed:
                continue
            descriptors = await slot.connection.list_tools()
            for desc in descriptors:
                if not slot.is_external:
                    assert slot.builtin is not None
                    spec = slot.builtin.get_spec(desc.name)
                    if spec is None:
                        continue
                    canonical_name = spec.name
                    metadata = spec.metadata
                else:
                    assert slot.external_config is not None
                    ext_cfg = slot.external_config
                    prefix = f"{slot.name}__"
                    canonical_name = (
                        desc.name if desc.name.startswith(prefix) else f"{prefix}{desc.name}"
                    )
                    metadata = ToolMetadata(
                        name=canonical_name,
                        description=(
                            desc.description or f"External tool {desc.name} from {slot.name}"
                        ),
                        access="write" if ext_cfg.allow_write else "read",
                        risk=ext_cfg.risk,
                        network=ext_cfg.allow_network,
                        private_data=ext_cfg.private_data,
                        requires_confirmation=ext_cfg.requires_confirmation,
                        timeout_seconds=ext_cfg.timeout_seconds,
                        max_output_bytes=ext_cfg.max_output_bytes,
                        side_effect="external",
                        input_model=_ExternalArguments,
                    )

                if canonical_name in catalog:
                    existing = catalog[canonical_name]
                    raise NamespaceCollisionError(
                        f"Tool name collision for {canonical_name!r} between "
                        f"{existing.server_name!r} and {slot.name!r}"
                    )

                catalog[canonical_name] = RegisteredTool(
                    tool_name=canonical_name,
                    server_name=slot.name,
                    remote_name=desc.name,
                    description=desc.description or metadata.description,
                    input_schema=deepcopy(desc.input_schema),
                    metadata=metadata,
                    is_external=slot.is_external,
                )

        self._catalog = catalog
        self._cached_revision = self._revision
        return self._catalog

    async def list_tools(
        self,
        *,
        server: str | None = None,
        refresh: bool = False,
    ) -> tuple[RegisteredTool, ...]:
        """List discovered tools across connected servers (revision-cached)."""
        catalog = await self._ensure_catalog(refresh=refresh)
        if server is None:
            return tuple(catalog.values())
        return tuple(entry for entry in catalog.values() if entry.server_name == server)

    async def list_openai_tools(self, *, server: str | None = None) -> list[dict[str, Any]]:
        """Export discovered tools in OpenAI / Gemma / llama.cpp function-calling schema."""
        tools = await self.list_tools(server=server)
        return [
            {
                "type": "function",
                "function": {
                    "name": tool.tool_name,
                    "description": tool.description,
                    "parameters": deepcopy(tool.input_schema),
                },
            }
            for tool in tools
        ]

    async def list_anthropic_tools(self, *, server: str | None = None) -> list[dict[str, Any]]:
        """Export discovered tools in Anthropic tool-use schema."""
        tools = await self.list_tools(server=server)
        return [
            {
                "name": tool.tool_name,
                "description": tool.description,
                "input_schema": deepcopy(tool.input_schema),
            }
            for tool in tools
        ]

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        context: ExecutionContext | None = None,
        confirmation_id: str | None = None,
        permissions: Permissions | None = None,
    ) -> ToolOutcome:
        """Execute a tool through the single fail-closed policy, validation, and audit gateway."""
        started_ns = time.perf_counter_ns()
        ctx = context if context is not None else ExecutionContext()
        effective_perms = permissions if permissions is not None else self._config.permissions
        raw_args = {} if arguments is None else arguments

        if self._closed:
            return ToolOutcome(
                status="cancelled",
                tool_name=tool_name,
                error_code="hub_closed",
                retryable=False,
                operation_id=ctx.operation_id,
                message="McpHub is closed.",
            )

        try:
            catalog = await self._ensure_catalog()
        except NamespaceCollisionError as exc:
            return fail_closed_outcome(
                tool_name,
                "namespace_collision",
                dispatched=False,
                message=str(exc),
            ).model_copy(update={"operation_id": ctx.operation_id})
        except Exception:
            return fail_closed_outcome(
                tool_name,
                "catalog_unavailable",
                dispatched=False,
            ).model_copy(update={"operation_id": ctx.operation_id})

        entry = catalog.get(tool_name)
        if entry is None:
            # Check if a known server exists for this prefix but is disconnected/crashed.
            prefix = tool_name.split("__", 1)[0] if "__" in tool_name else ""
            slot = self._slots.get(prefix)
            if slot is not None and (slot.connection.is_closed or not slot.connection.is_connected):
                self._audit.log(
                    event_type="server_unavailable",
                    session_id=ctx.session_id,
                    operation_id=ctx.operation_id,
                    tool_name=tool_name,
                    server_name=slot.name,
                    status="failed",
                    reason="server_unavailable",
                )
                return fail_closed_outcome(
                    tool_name,
                    "server_unavailable",
                    dispatched=False,
                    message=f"Server {slot.name!r} is unavailable or closed.",
                ).model_copy(update={"operation_id": ctx.operation_id})

            self._audit.log(
                event_type="unknown_tool",
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                status="unsupported",
                reason="unknown_tool",
            )
            return ToolOutcome(
                status="unsupported",
                tool_name=tool_name,
                error_code="unknown_tool",
                retryable=False,
                operation_id=ctx.operation_id,
                message=f"Unknown tool: {tool_name}",
            )

        slot = self._slots[entry.server_name]
        if slot.connection.is_closed or not slot.connection.is_connected:
            self._audit.log(
                event_type="server_unavailable",
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                server_name=slot.name,
                status="failed",
                reason="server_unavailable",
            )
            return fail_closed_outcome(
                tool_name,
                "server_unavailable",
                side_effect=entry.metadata.side_effect,
                dispatched=False,
                message=f"Server {slot.name!r} is unavailable or closed.",
            ).model_copy(update={"operation_id": ctx.operation_id})

        # 1. Policy check (non-confirmation policy gates first).
        decision = self._policy.evaluate(
            entry.metadata,
            ctx,
            permissions=effective_perms,
            is_external=entry.is_external,
            server_name=entry.server_name,
        )
        if not decision.allowed and decision.reason != "confirmation_required":
            self._audit.log(
                event_type="policy_denied",
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                server_name=entry.server_name,
                status="unsupported",
                reason=decision.reason,
                details={"arguments": raw_args},
            )
            return ToolOutcome(
                status="unsupported",
                tool_name=tool_name,
                error_code=decision.reason,
                retryable=False,
                operation_id=ctx.operation_id,
                message=decision.message,
            )

        # 2. Input validation.
        if not isinstance(raw_args, dict) or not is_finite_json_value(raw_args):
            self._audit.log(
                event_type="invalid_arguments",
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                server_name=entry.server_name,
                status="failed",
                reason="invalid_arguments",
            )
            return ToolOutcome(
                status="failed",
                tool_name=tool_name,
                error_code="invalid_arguments",
                retryable=False,
                operation_id=ctx.operation_id,
                message="Tool arguments must be a finite JSON object.",
            )

        if not entry.is_external:
            try:
                parsed = entry.metadata.input_model.model_validate(deepcopy(raw_args))
                validated_args = parsed.model_dump(mode="json")
            except Exception as exc:
                self._audit.log(
                    event_type="invalid_arguments",
                    session_id=ctx.session_id,
                    operation_id=ctx.operation_id,
                    tool_name=tool_name,
                    server_name=entry.server_name,
                    status="failed",
                    reason="invalid_arguments",
                    details={"error": str(exc)},
                )
                return ToolOutcome(
                    status="failed",
                    tool_name=tool_name,
                    error_code="invalid_arguments",
                    retryable=False,
                    operation_id=ctx.operation_id,
                    message=f"Invalid arguments for {tool_name}.",
                )
        else:
            validated_args = deepcopy(raw_args)

        # 3. One-time confirmation challenge / verification.
        exec_ctx = ctx
        effective_cid = confirmation_id if confirmation_id is not None else ctx.confirmation_id
        needs_confirmation = decision.requires_confirmation or effective_cid is not None
        if needs_confirmation:
            if effective_cid is None:
                challenge = self._confirmations.issue(
                    session_id=ctx.session_id,
                    operation_id=ctx.operation_id,
                    tool_name=tool_name,
                    arguments=validated_args,
                    fingerprint=entry.server_name,
                )
                self._audit.log(
                    event_type="confirmation_issued",
                    session_id=ctx.session_id,
                    operation_id=ctx.operation_id,
                    tool_name=tool_name,
                    server_name=entry.server_name,
                    status="confirmation_required",
                    reason="confirmation_required",
                    details={"arguments": validated_args},
                )
                return ToolOutcome(
                    status="confirmation_required",
                    tool_name=tool_name,
                    error_code="confirmation_required",
                    retryable=False,
                    message=f"Confirmation required to execute {tool_name}.",
                    operation_id=ctx.operation_id,
                    confirmation_id=challenge.confirmation_id,
                    confirmation_expires_at=challenge.expires_at,
                    pending_arguments=deepcopy(validated_args),
                )

            verification = self._confirmations.consume(
                effective_cid,
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                arguments=validated_args,
                fingerprint=entry.server_name,
            )
            if not verification.valid:
                self._audit.log(
                    event_type="confirmation_rejected",
                    session_id=ctx.session_id,
                    operation_id=ctx.operation_id,
                    tool_name=tool_name,
                    server_name=entry.server_name,
                    status="failed",
                    reason=f"confirmation_{verification.reason}",
                    details={"arguments": validated_args},
                )
                return ToolOutcome(
                    status="failed",
                    tool_name=tool_name,
                    error_code=f"confirmation_{verification.reason}",
                    retryable=False,
                    operation_id=ctx.operation_id,
                    message=f"Confirmation rejected ({verification.reason}).",
                )
            exec_ctx = ctx.with_confirmation(effective_cid)

        # 4. Dispatch to transport with timeout & cancellation propagation.
        dispatched = True
        try:
            raw_result = await slot.connection.call_tool(
                entry.remote_name,
                deepcopy(validated_args),
                timeout_seconds=entry.metadata.timeout_seconds,
                context=exec_ctx,
            )
        except asyncio.CancelledError:
            duration_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0
            self._audit.log(
                event_type="tool_call",
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name=tool_name,
                server_name=entry.server_name,
                status="cancelled",
                reason="tool_cancelled",
                duration_ms=duration_ms,
                details={"arguments": validated_args},
            )
            raise
        except TimeoutError:
            outcome = fail_closed_outcome(
                tool_name,
                "mcp_timeout",
                side_effect=entry.metadata.side_effect,
                dispatched=dispatched,
            )
        except TransportError as exc:
            outcome = fail_closed_outcome(
                tool_name,
                exc.code,
                side_effect=entry.metadata.side_effect,
                dispatched=dispatched,
                message=str(exc),
            )
        except Exception as exc:
            outcome = fail_closed_outcome(
                tool_name,
                "mcp_protocol_error",
                side_effect=entry.metadata.side_effect,
                dispatched=dispatched,
                message=f"Tool call failed: {type(exc).__name__}",
            )
        else:
            # 5. Output validation & byte cap.
            if entry.is_external:
                outcome = validate_external_call_result(
                    raw_result,
                    entry.metadata,
                    dispatched=dispatched,
                )
            else:
                outcome = validate_builtin_call_result(
                    raw_result,
                    entry.metadata,
                    dispatched=dispatched,
                )

        final_outcome = outcome.model_copy(
            deep=True,
            update={"operation_id": ctx.operation_id, "retryable": False},
        )
        duration_ms = (time.perf_counter_ns() - started_ns) / 1_000_000.0

        # 6. Secret-redacted audit event.
        self._audit.log(
            event_type="tool_call",
            session_id=ctx.session_id,
            operation_id=ctx.operation_id,
            tool_name=tool_name,
            server_name=entry.server_name,
            status=final_outcome.status,
            reason=final_outcome.error_code,
            duration_ms=duration_ms,
            details={
                "arguments": validated_args,
                "effect_state": final_outcome.effect_state,
                "data": final_outcome.data,
            },
        )
        return final_outcome

    async def health(self) -> dict[str, ServerHealth]:
        """Return per-server health snapshots across all registered servers."""
        results: dict[str, ServerHealth] = {}
        for name, slot in self._slots.items():
            results[name] = await slot.connection.health()
        return results

    async def status(self) -> dict[str, Any]:
        """Return a structured summary suitable for `kyros-mcp doctor`."""
        server_health = await self.health()
        all_ok = all(item.connected and not item.closed for item in server_health.values())
        return {
            "closed": self._closed,
            "started": self._started,
            "healthy": all_ok,
            "revision": self._revision,
            "servers": {name: item.model_dump(mode="json") for name, item in server_health.items()},
        }


__all__ = [
    "McpHub",
    "NamespaceCollisionError",
    "RegisteredTool",
]
