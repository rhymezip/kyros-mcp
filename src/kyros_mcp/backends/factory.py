"""Platform-selecting factory for DesktopBackend implementations."""

from __future__ import annotations

import sys

from kyros_mcp.backends.base import CommandRunner, DesktopBackend
from kyros_mcp.backends.linux import LinuxDesktopBackend
from kyros_mcp.backends.macos import MacOSDesktopBackend
from kyros_mcp.backends.windows import WindowsDesktopBackend


def create_desktop_backend(
    platform_override: str | None = None,
    *,
    runner: CommandRunner | None = None,
) -> DesktopBackend:
    """Create the appropriate OS DesktopBackend based on `sys.platform` or *platform_override*."""
    raw = (platform_override if platform_override is not None else sys.platform).strip().lower()
    if raw.startswith("linux"):
        return LinuxDesktopBackend(runner=runner)
    if raw.startswith("win") or raw in {"windows", "cygwin", "msys"}:
        return WindowsDesktopBackend(runner=runner)
    if raw in {"darwin", "macos", "osx"}:
        return MacOSDesktopBackend(runner=runner)
    raise ValueError(f"Unsupported desktop platform: {raw!r}")


__all__ = ["create_desktop_backend"]
