"""Kyros MCP: Cross-platform MCP Host, Policy Gateway & Modular Server Suite."""

from __future__ import annotations

from kyros_mcp.backends import create_desktop_backend
from kyros_mcp.core import (
    AuditEvent,
    AuditLogger,
    BuiltInServer,
    BuiltInServerProtocol,
    Evidence,
    ExecutionContext,
    ToolMetadata,
    ToolOutcome,
    ToolSpec,
    Uncertainty,
    canonical_tool_name,
    redact_secrets,
    redact_text,
)
from kyros_mcp.hub import (
    BuiltInServersConfig,
    ExternalServerConfig,
    HubConfig,
    McpHub,
    NamespaceCollisionError,
    RegisteredTool,
    ServerHealth,
    TransportError,
)
from kyros_mcp.security import (
    ConfirmationChallenge,
    ConfirmationManager,
    ConfirmationVerification,
    Permissions,
    PolicyDecision,
    PolicyEngine,
    WorkspaceGrant,
    WorkspaceGrantManager,
)
from kyros_mcp.servers import (
    build_desktop_server,
    build_system_server,
    build_web_server,
    build_workspace_server,
)

__version__ = "0.1.0"

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "BuiltInServer",
    "BuiltInServerProtocol",
    "BuiltInServersConfig",
    "ConfirmationChallenge",
    "ConfirmationManager",
    "ConfirmationVerification",
    "Evidence",
    "ExecutionContext",
    "ExternalServerConfig",
    "HubConfig",
    "McpHub",
    "NamespaceCollisionError",
    "Permissions",
    "PolicyDecision",
    "PolicyEngine",
    "RegisteredTool",
    "ServerHealth",
    "ToolMetadata",
    "ToolOutcome",
    "ToolSpec",
    "TransportError",
    "Uncertainty",
    "WorkspaceGrant",
    "WorkspaceGrantManager",
    "__version__",
    "build_desktop_server",
    "build_system_server",
    "build_web_server",
    "build_workspace_server",
    "canonical_tool_name",
    "create_desktop_backend",
    "redact_secrets",
    "redact_text",
]
