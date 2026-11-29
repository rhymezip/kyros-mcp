"""Shared DesktopBackend protocol, DTOs, URL validation, and safe subprocess runner."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

_FORBIDDEN_URL_CHARS = frozenset(" \t\r\n\x00\"'`<>|\\^`{};$")


@dataclass(frozen=True, slots=True)
class DesktopApp:
    """Normalized representation of an installed desktop application."""

    app_id: str
    name: str
    aliases: tuple[str, ...] = ()
    executable: str = ""
    platform: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this desktop application."""
        return {
            "app_id": self.app_id,
            "name": self.name,
            "aliases": list(self.aliases),
            "executable": self.executable,
            "platform": self.platform,
        }


@dataclass(frozen=True, slots=True)
class BackendResult:
    """Normalized outcome returned by OS desktop backends."""

    ok: bool
    supported: bool = True
    data: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    error_code: str | None = None
    verified: bool = False


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Result of running an argv-only subprocess without shell interpretation."""

    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


@runtime_checkable
class CommandRunner(Protocol):
    """Injectable command execution abstraction for cross-platform testing."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: float = 10.0,
        stdin_text: str | None = None,
    ) -> CommandResult: ...

    def which(self, executable: str) -> str | None: ...


class SubprocessCommandRunner:
    """Default async subprocess runner using `create_subprocess_exec` (never `shell=True`)."""

    def which(self, executable: str) -> str | None:
        return shutil.which(executable)

    async def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: float = 10.0,
        stdin_text: str | None = None,
    ) -> CommandResult:
        if not argv:
            return CommandResult(returncode=1, stderr="Empty command argv")

        stdin_mode = (
            asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL
        )
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=stdin_mode,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return CommandResult(returncode=127, stderr=f"Executable not found: {argv[0]}")
        except OSError as exc:
            return CommandResult(returncode=1, stderr=f"{type(exc).__name__}: {exc}")

        stdin_bytes = stdin_text.encode("utf-8") if stdin_text is not None else None
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=timeout_seconds,
            )
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            return CommandResult(
                returncode=-1,
                stdout="",
                stderr=f"Command timed out after {timeout_seconds}s",
                timed_out=True,
            )
        except asyncio.CancelledError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            raise

        return CommandResult(
            returncode=proc.returncode if proc.returncode is not None else 0,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            timed_out=False,
        )

    async def spawn(self, argv: Sequence[str]) -> CommandResult:
        """Spawn a detached GUI application without waiting for it to exit."""
        if not argv:
            return CommandResult(returncode=1, stderr="Empty command argv")

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                start_new_session=True,
            )
        except FileNotFoundError:
            return CommandResult(returncode=127, stderr=f"Executable not found: {argv[0]}")
        except OSError as exc:
            return CommandResult(returncode=1, stderr=f"{type(exc).__name__}: {exc}")

        return CommandResult(returncode=0, stdout=f"pid={proc.pid}", stderr="")


async def spawn_or_run(runner: CommandRunner, argv: Sequence[str]) -> CommandResult:
    """Use `runner.spawn` when available (real GUI launch), else fall back to `runner.run`."""
    spawn_fn = getattr(runner, "spawn", None)
    if callable(spawn_fn):
        result = await spawn_fn(argv)
        if isinstance(result, CommandResult):
            return result
    return await runner.run(argv, timeout_seconds=10.0)


def validate_http_url(url: str) -> tuple[bool, str, str]:
    """Validate that *url* is a strict http/https URL without control or shell metachars."""
    candidate = url.strip()
    if not candidate:
        return False, "", "URL must not be empty."

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _FORBIDDEN_URL_CHARS for ch in candidate):
        return False, "", "URL contains forbidden whitespace, control, or shell characters."

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        return False, "", f"Malformed URL: {exc}"

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return (
            False,
            "",
            f"URL scheme {scheme!r} is not allowed; only http and https are permitted.",
        )

    if not parsed.netloc or not parsed.hostname:
        return False, "", "URL must include a valid hostname."

    if any(ch in parsed.netloc for ch in ("&", "?")):
        return False, "", "URL authority contains invalid characters."

    return True, candidate, ""


@runtime_checkable
class DesktopBackend(Protocol):
    """Cross-platform protocol implemented by Linux, Windows, and macOS desktop adapters."""

    @property
    def platform_name(self) -> str: ...

    async def capabilities_probe(self) -> BackendResult: ...

    async def list_apps(self) -> BackendResult: ...

    async def open_app(self, app: DesktopApp) -> BackendResult: ...

    async def open_url(self, url: str) -> BackendResult: ...

    async def clipboard_read(self) -> BackendResult: ...

    async def clipboard_write(self, text: str) -> BackendResult: ...

    async def volume_get(self) -> BackendResult: ...

    async def volume_set(
        self,
        level: int | None = None,
        mute: bool | None = None,
    ) -> BackendResult: ...

    async def media_control(self, action: str) -> BackendResult: ...

    async def notify(self, title: str, body: str) -> BackendResult: ...


__all__ = [
    "BackendResult",
    "CommandResult",
    "CommandRunner",
    "DesktopApp",
    "DesktopBackend",
    "SubprocessCommandRunner",
    "spawn_or_run",
    "validate_http_url",
]
