"""Configuration models and TOML / mcp_servers.json loaders for kyros-mcp."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from kyros_mcp.core.contracts import RiskLevel
from kyros_mcp.security.policy import Permissions


class BuiltInServersConfig(BaseModel):
    """Independent enable/disable flags for the 4 modular built-in MCP servers."""

    model_config = ConfigDict(extra="forbid")

    system: bool = True
    workspace: bool = True
    web: bool = True
    desktop: bool = True

    def enabled_names(self) -> tuple[str, ...]:
        """Return enabled built-in server names in deterministic order."""
        names: list[str] = []
        if self.system:
            names.append("system")
        if self.workspace:
            names.append("workspace")
        if self.web:
            names.append("web")
        if self.desktop:
            names.append("desktop")
        return tuple(names)


class ExternalServerConfig(BaseModel):
    """Configuration for an external stdio or streamable-http MCP server."""

    model_config = ConfigDict(extra="forbid")

    transport: Literal["stdio", "http"]
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    max_output_bytes: int = Field(default=131072, ge=256)
    risk: RiskLevel = "medium"
    requires_confirmation: bool = False
    allow_write: bool = False
    allow_network: bool = False
    private_data: bool = False

    @model_validator(mode="after")
    def _validate_transport_fields(self) -> ExternalServerConfig:
        if self.transport == "stdio":
            if not self.command or not self.command.strip():
                raise ValueError(
                    "ExternalServerConfig(transport='stdio') requires non-empty command"
                )
            if self.url is not None:
                raise ValueError("ExternalServerConfig(transport='stdio') cannot specify url")
        elif self.transport == "http":
            if not self.url or not self.url.strip():
                raise ValueError("ExternalServerConfig(transport='http') requires non-empty url")
            parsed = urlsplit(self.url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("ExternalServerConfig.url must be a valid http:// or https:// URL")
            if self.command is not None:
                raise ValueError("ExternalServerConfig(transport='http') cannot specify command")
        return self


class HubConfig(BaseModel):
    """Top-level configuration for McpHub and built-in/external servers."""

    model_config = ConfigDict(extra="forbid")

    builtins: BuiltInServersConfig = Field(default_factory=BuiltInServersConfig)
    external_servers: dict[str, ExternalServerConfig] = Field(default_factory=dict)
    permissions: Permissions = Field(default_factory=Permissions)
    workspace_root: Path | None = None
    confirmation_ttl_seconds: float = Field(default=60.0, gt=0.0)
    default_timeout_seconds: float = Field(default=30.0, gt=0.0)
    max_audit_events: int = Field(default=1000, ge=1)
    allow_insecure_http: bool = False

    @classmethod
    def from_toml_str(cls, text: str) -> HubConfig:
        """Parse HubConfig from a TOML string (`kyros-mcp.toml` format)."""
        raw = tomllib.loads(text)
        return cls.model_validate(raw)

    @classmethod
    def from_toml(cls, path: Path | str) -> HubConfig:
        """Load HubConfig from a `kyros-mcp.toml` file."""
        file_path = Path(path)
        return cls.from_toml_str(file_path.read_text(encoding="utf-8"))

    @classmethod
    def from_mcp_json_dict(
        cls,
        data: dict[str, Any],
        *,
        builtins: BuiltInServersConfig | None = None,
        permissions: Permissions | None = None,
        workspace_root: Path | None = None,
        allow_insecure_http: bool = False,
    ) -> HubConfig:
        """Parse HubConfig from Claude/Cursor-compatible `{"mcpServers": {...}}` JSON dict."""
        servers_raw = data.get("mcpServers")
        if not isinstance(servers_raw, dict):
            raise ValueError("mcp_servers.json must contain a top-level 'mcpServers' object")

        external_servers: dict[str, ExternalServerConfig] = {}
        for name, entry in servers_raw.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("External server name in mcpServers must be a non-empty string")
            if not isinstance(entry, dict):
                raise ValueError(f"mcpServers[{name!r}] must be an object")

            entry_copy = dict(entry)
            disabled = bool(entry_copy.pop("disabled", False))
            enabled = bool(entry_copy.pop("enabled", not disabled))

            if "transport" in entry_copy:
                transport = entry_copy["transport"]
            elif "url" in entry_copy and "command" not in entry_copy:
                transport = "http"
            else:
                transport = "stdio"

            external_servers[name] = ExternalServerConfig(
                transport=transport,
                enabled=enabled,
                **{k: v for k, v in entry_copy.items() if k != "transport"},
            )

        return cls(
            builtins=builtins or BuiltInServersConfig(),
            external_servers=external_servers,
            permissions=permissions or Permissions(),
            workspace_root=workspace_root,
            allow_insecure_http=allow_insecure_http,
        )

    @classmethod
    def from_mcp_json(
        cls,
        path: Path | str,
        *,
        builtins: BuiltInServersConfig | None = None,
        permissions: Permissions | None = None,
        workspace_root: Path | None = None,
        allow_insecure_http: bool = False,
    ) -> HubConfig:
        """Load HubConfig from a Claude/Cursor-compatible `mcp_servers.json` file."""
        file_path = Path(path)
        parsed = json.loads(file_path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("mcp_servers.json root must be a JSON object")
        return cls.from_mcp_json_dict(
            parsed,
            builtins=builtins,
            permissions=permissions,
            workspace_root=workspace_root,
            allow_insecure_http=allow_insecure_http,
        )

    @classmethod
    def from_file(cls, path: Path | str) -> HubConfig:
        """Load HubConfig automatically detecting `.toml` or `.json` by file extension."""
        file_path = Path(path)
        suffix = file_path.suffix.lower()
        if suffix == ".toml":
            return cls.from_toml(file_path)
        if suffix == ".json":
            return cls.from_mcp_json(file_path)
        raise ValueError(f"Unsupported config file extension {suffix!r}; expected .toml or .json")


__all__ = [
    "BuiltInServersConfig",
    "ExternalServerConfig",
    "HubConfig",
]
