"""Modular built-in MCP server registry hooks and factory exports."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import TYPE_CHECKING

from kyros_mcp.servers.desktop import build_desktop_server
from kyros_mcp.servers.system import build_system_server
from kyros_mcp.servers.web import build_web_server
from kyros_mcp.servers.workspace import build_workspace_server

if TYPE_CHECKING:
    from kyros_mcp.core.specs import BuiltInServer
    from kyros_mcp.hub.config import HubConfig

BUILTIN_SERVER_NAMES: tuple[str, ...] = ("system", "workspace", "web", "desktop")

_FACTORY_SPECS: dict[str, tuple[str, str]] = {
    "system": ("kyros_mcp.servers.system", "build_system_server"),
    "workspace": ("kyros_mcp.servers.workspace", "build_workspace_server"),
    "web": ("kyros_mcp.servers.web", "build_web_server"),
    "desktop": ("kyros_mcp.servers.desktop", "build_desktop_server"),
}

_CUSTOM_FACTORIES: dict[str, Callable[[HubConfig], BuiltInServer]] = {}


def register_builtin_factory(
    name: str,
    factory: Callable[[HubConfig], BuiltInServer],
) -> None:
    """Register or override a built-in server factory by name."""
    if name not in _FACTORY_SPECS:
        raise ValueError(
            f"Unknown built-in server name {name!r}; expected one of {BUILTIN_SERVER_NAMES}"
        )
    _CUSTOM_FACTORIES[name] = factory


def get_builtin_server_factory(name: str) -> Callable[[HubConfig], BuiltInServer]:
    """Return the factory callable for built-in server *name* (lazy-imported)."""
    if name in _CUSTOM_FACTORIES:
        return _CUSTOM_FACTORIES[name]
    spec = _FACTORY_SPECS.get(name)
    if spec is None:
        raise ValueError(
            f"Unknown built-in server name {name!r}; expected one of {BUILTIN_SERVER_NAMES}"
        )
    module_path, attr_name = spec
    try:
        module = importlib.import_module(module_path)
    except ModuleNotFoundError as exc:
        raise NotImplementedError(
            f"Built-in server {name!r} ({module_path}) is not installed or not yet implemented"
        ) from exc
    factory = getattr(module, attr_name, None)
    if not callable(factory):
        raise RuntimeError(f"{module_path}.{attr_name} is missing or not callable")
    return factory  # type: ignore[no-any-return]


__all__ = [
    "BUILTIN_SERVER_NAMES",
    "build_desktop_server",
    "build_system_server",
    "build_web_server",
    "build_workspace_server",
    "get_builtin_server_factory",
    "register_builtin_factory",
]
