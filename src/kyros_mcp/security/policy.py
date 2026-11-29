"""Permission model and fail-closed PolicyEngine for kyros-mcp."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from kyros_mcp.core.contracts import ExecutionContext, RiskLevel
from kyros_mcp.core.specs import ToolMetadata

_RISK_ORDER: dict[RiskLevel, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
}


class Permissions(BaseModel):
    """Per-session or hub-wide capability policy toggles."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allow_write: bool = False
    allow_network: bool = False
    allow_private_data: bool = False
    allow_external_servers: bool = False
    denied_tools: frozenset[str] = Field(default_factory=frozenset)
    allowed_servers: frozenset[str] | None = None
    max_risk: RiskLevel = "high"

    @classmethod
    def read_only(cls) -> Permissions:
        """Return strict read-only local permissions."""
        return cls(
            allow_write=False,
            allow_network=False,
            allow_private_data=False,
            allow_external_servers=False,
            max_risk="low",
        )

    @classmethod
    def permissive(cls) -> Permissions:
        """Return permissive permissions (high-risk tools still require confirmation)."""
        return cls(
            allow_write=True,
            allow_network=True,
            allow_private_data=True,
            allow_external_servers=True,
            max_risk="high",
        )


class PolicyDecision(BaseModel):
    """Result of evaluating a tool invocation against Permissions and ExecutionContext."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed: bool
    reason: str
    requires_confirmation: bool = False
    message: str = ""


class PolicyEngine:
    """Stateless fail-closed policy evaluator."""

    def evaluate(
        self,
        metadata: ToolMetadata,
        context: ExecutionContext,
        *,
        permissions: Permissions,
        is_external: bool = False,
        server_name: str | None = None,
    ) -> PolicyDecision:
        """Evaluate whether *metadata* may execute under *permissions* and *context*."""
        effective_server = server_name if server_name is not None else metadata.server_name

        if context.purpose in {"information", "clarification"}:
            return PolicyDecision(
                allowed=False,
                reason="purpose_not_executable",
                message=f"Execution purpose {context.purpose!r} is non-executable.",
            )

        if metadata.name in permissions.denied_tools:
            return PolicyDecision(
                allowed=False,
                reason="tool_denied",
                message=f"Tool {metadata.name!r} is explicitly denied by policy.",
            )

        if (
            permissions.allowed_servers is not None
            and effective_server not in permissions.allowed_servers
        ):
            return PolicyDecision(
                allowed=False,
                reason="server_not_allowed",
                message=f"Server {effective_server!r} is not in allowed_servers.",
            )

        if is_external and not permissions.allow_external_servers:
            return PolicyDecision(
                allowed=False,
                reason="external_servers_disabled",
                message="External MCP servers are disabled by policy.",
            )

        if metadata.access == "write" and not permissions.allow_write:
            return PolicyDecision(
                allowed=False,
                reason="write_not_allowed",
                message=f"Write tool {metadata.name!r} is denied when allow_write=False.",
            )

        if metadata.network and not permissions.allow_network:
            return PolicyDecision(
                allowed=False,
                reason="network_not_allowed",
                message=f"Network tool {metadata.name!r} is denied when allow_network=False.",
            )

        if metadata.private_data and not permissions.allow_private_data:
            return PolicyDecision(
                allowed=False,
                reason="private_data_not_allowed",
                message=(
                    f"Private-data tool {metadata.name!r} is denied "
                    "when allow_private_data=False."
                ),
            )

        if _RISK_ORDER[metadata.risk] > _RISK_ORDER[permissions.max_risk]:
            return PolicyDecision(
                allowed=False,
                reason="risk_exceeds_max",
                message=(
                    f"Tool {metadata.name!r} risk {metadata.risk!r} exceeds "
                    f"max_risk {permissions.max_risk!r}."
                ),
            )

        needs_confirmation = metadata.requires_confirmation or metadata.risk == "high"
        if needs_confirmation and not context.confirmed:
            return PolicyDecision(
                allowed=False,
                reason="confirmation_required",
                requires_confirmation=True,
                message=f"Confirmation required before executing {metadata.name!r}.",
            )

        return PolicyDecision(
            allowed=True,
            reason="allowed",
            requires_confirmation=needs_confirmation,
            message="Allowed.",
        )


__all__ = [
    "Permissions",
    "PolicyDecision",
    "PolicyEngine",
]
