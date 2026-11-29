"""Cross-platform desktop adapter layer (Linux, Windows, macOS) and app fuzzy matcher."""

from kyros_mcp.backends.base import (
    BackendResult,
    CommandResult,
    CommandRunner,
    DesktopApp,
    DesktopBackend,
    SubprocessCommandRunner,
    validate_http_url,
)
from kyros_mcp.backends.factory import create_desktop_backend
from kyros_mcp.backends.linux import LinuxDesktopBackend
from kyros_mcp.backends.macos import MacOSDesktopBackend
from kyros_mcp.backends.matching import (
    MatchCandidate,
    MatchResult,
    MatchStatus,
    fold_text,
    match_app,
    phonetic_skeleton,
    strip_suffixes,
)
from kyros_mcp.backends.windows import WindowsDesktopBackend

__all__ = [
    "BackendResult",
    "CommandResult",
    "CommandRunner",
    "DesktopApp",
    "DesktopBackend",
    "LinuxDesktopBackend",
    "MacOSDesktopBackend",
    "MatchCandidate",
    "MatchResult",
    "MatchStatus",
    "SubprocessCommandRunner",
    "WindowsDesktopBackend",
    "create_desktop_backend",
    "fold_text",
    "match_app",
    "phonetic_skeleton",
    "strip_suffixes",
    "validate_http_url",
]
