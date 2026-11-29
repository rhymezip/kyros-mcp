"""macOS desktop adapter using .app bundles, open, pbcopy/pbpaste, and osascript."""

from __future__ import annotations

import plistlib
import re
from collections.abc import Sequence
from pathlib import Path

from kyros_mcp.backends.base import (
    BackendResult,
    CommandRunner,
    DesktopApp,
    SubprocessCommandRunner,
    validate_http_url,
)

_VALID_MEDIA_ACTIONS: frozenset[str] = frozenset({"play", "pause", "stop", "next", "previous"})
_VOL_RE = re.compile(r"output volume:\s*(\d+)")
_MUTE_RE = re.compile(r"output muted:\s*(true|false)", re.IGNORECASE)

_MEDIA_KEY_CODES: dict[str, int] = {
    "play": 16,
    "pause": 16,
    "next": 17,
    "previous": 18,
}


def _default_macos_app_dirs() -> tuple[Path, ...]:
    return (
        Path("/Applications"),
        Path("/Applications/Utilities"),
        Path("/System/Applications"),
        Path.home() / "Applications",
    )


def _read_app_bundle(bundle_path: Path) -> DesktopApp:
    stem = bundle_path.stem
    name = stem
    app_id = stem
    aliases: list[str] = []

    info_plist = bundle_path / "Contents" / "Info.plist"
    if info_plist.is_file():
        try:
            raw = plistlib.loads(info_plist.read_bytes())
        except (OSError, plistlib.InvalidFileException, ValueError):
            raw = {}
        if isinstance(raw, dict):
            display = raw.get("CFBundleDisplayName") or raw.get("CFBundleName")
            if isinstance(display, str) and display.strip():
                name = display.strip()
            bundle_id = raw.get("CFBundleIdentifier")
            if isinstance(bundle_id, str) and bundle_id.strip():
                app_id = bundle_id.strip()
            if stem != name:
                aliases.append(stem)

    return DesktopApp(
        app_id=app_id,
        name=name,
        aliases=tuple(aliases),
        executable=str(bundle_path),
        platform="macos",
    )


class MacOSDesktopBackend:
    """macOS DesktopBackend implementation backed by .app bundles and Apple CLI tools."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        app_dirs: Sequence[Path] | None = None,
    ) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._app_dirs: tuple[Path, ...] | None = tuple(app_dirs) if app_dirs is not None else None

    @property
    def platform_name(self) -> str:
        return "macos"

    def _resolve_app_dirs(self) -> tuple[Path, ...]:
        if self._app_dirs is not None:
            return self._app_dirs
        return _default_macos_app_dirs()

    async def capabilities_probe(self) -> BackendResult:
        tools = {
            "open": self._runner.which("open") is not None,
            "pbpaste": self._runner.which("pbpaste") is not None,
            "pbcopy": self._runner.which("pbcopy") is not None,
            "osascript": self._runner.which("osascript") is not None,
        }
        capabilities = {
            "list_apps": True,
            "open_app": tools["open"],
            "open_url": tools["open"],
            "clipboard_read": tools["pbpaste"],
            "clipboard_write": tools["pbcopy"],
            "volume_get": tools["osascript"],
            "volume_set": tools["osascript"],
            "media_control": tools["osascript"],
            "notify": tools["osascript"],
        }
        return BackendResult(
            ok=True,
            supported=True,
            data={"platform": self.platform_name, "tools": tools, "capabilities": capabilities},
            message="macOS desktop capabilities probed.",
            verified=True,
        )

    async def list_apps(self) -> BackendResult:
        discovered: dict[str, DesktopApp] = {}
        for directory in self._resolve_app_dirs():
            if not directory.is_dir():
                continue
            try:
                entries = sorted(directory.glob("*.app"))
            except OSError:
                continue
            for bundle in entries:
                app = _read_app_bundle(bundle)
                if app.app_id not in discovered:
                    discovered[app.app_id] = app

        apps = sorted(discovered.values(), key=lambda item: (item.name.lower(), item.app_id))
        return BackendResult(
            ok=True,
            supported=True,
            data={"apps": [app.to_dict() for app in apps], "app_objects": apps},
            message=f"Discovered {len(apps)} macOS applications.",
            verified=True,
        )

    async def open_app(self, app: DesktopApp) -> BackendResult:
        if not self._runner.which("open"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="macOS 'open' command is not available.",
            )
        target = app.executable if app.executable.endswith(".app") else app.name
        res = await self._runner.run(["open", "-a", target], timeout_seconds=10.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"app_id": app.app_id, "name": app.name, "launcher": "open"},
                message=f"Launched {app.name} via open -a.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="launch_failed",
            message=res.stderr.strip() or f"open -a exited with code {res.returncode}.",
        )

    async def open_url(self, url: str) -> BackendResult:
        valid, cleaned, reason = validate_http_url(url)
        if not valid:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="invalid_url",
                message=reason,
            )
        if not self._runner.which("open"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="macOS 'open' command is not available.",
            )
        res = await self._runner.run(["open", cleaned], timeout_seconds=10.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"url": cleaned, "launcher": "open"},
                message=f"Opened URL via open: {cleaned}",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="open_url_failed",
            message=res.stderr.strip() or f"open exited with code {res.returncode}.",
        )

    async def clipboard_read(self) -> BackendResult:
        if not self._runner.which("pbpaste"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="pbpaste is not available.",
            )
        res = await self._runner.run(["pbpaste"], timeout_seconds=5.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"text": res.stdout, "tool": "pbpaste"},
                message="Clipboard read succeeded via pbpaste.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="clipboard_read_failed",
            message=res.stderr.strip() or f"pbpaste exited with code {res.returncode}.",
        )

    async def clipboard_write(self, text: str) -> BackendResult:
        if not self._runner.which("pbcopy"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="pbcopy is not available.",
            )
        res = await self._runner.run(["pbcopy"], timeout_seconds=5.0, stdin_text=text)
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="clipboard_write_failed",
                message=res.stderr.strip() or f"pbcopy exited with code {res.returncode}.",
            )

        readback_verified = False
        if self._runner.which("pbpaste"):
            read_res = await self.clipboard_read()
            if read_res.ok and read_res.data.get("text") == text:
                readback_verified = True
            elif read_res.ok:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="clipboard_verification_failed",
                    message="Clipboard readback did not match written text.",
                )

        return BackendResult(
            ok=True,
            supported=True,
            data={"length": len(text), "tool": "pbcopy", "readback_verified": readback_verified},
            message=f"Wrote {len(text)} characters to clipboard via pbcopy.",
            verified=True,
        )

    async def volume_get(self) -> BackendResult:
        if not self._runner.which("osascript"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="osascript is not available.",
            )
        res = await self._runner.run(
            ["osascript", "-e", "get volume settings"],
            timeout_seconds=5.0,
        )
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_get_failed",
                message=res.stderr.strip() or f"osascript exited with code {res.returncode}.",
            )
        vol_match = _VOL_RE.search(res.stdout)
        mute_match = _MUTE_RE.search(res.stdout)
        if vol_match is None or mute_match is None:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_parse_failed",
                message="Could not parse osascript volume settings output.",
            )
        level = max(0, min(100, int(vol_match.group(1))))
        muted = mute_match.group(1).lower() == "true"
        return BackendResult(
            ok=True,
            supported=True,
            data={"level": level, "muted": muted, "tool": "osascript"},
            message=f"Volume is {level}% ({'muted' if muted else 'unmuted'}).",
            verified=True,
        )

    async def volume_set(
        self,
        level: int | None = None,
        mute: bool | None = None,
    ) -> BackendResult:
        if level is None and mute is None:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="invalid_arguments",
                message="At least one of level or mute must be provided.",
            )
        if level is not None and not (0 <= level <= 100):
            return BackendResult(
                ok=False,
                supported=True,
                error_code="invalid_arguments",
                message="Volume level must be between 0 and 100.",
            )
        if not self._runner.which("osascript"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="osascript is not available.",
            )

        statements: list[str] = []
        if level is not None:
            statements.append(f"set volume output volume {level}")
        if mute is not None:
            statements.append(f"set volume output muted {'true' if mute else 'false'}")

        argv = ["osascript"]
        for stmt in statements:
            argv.extend(["-e", stmt])

        res = await self._runner.run(argv, timeout_seconds=5.0)
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_set_failed",
                message=res.stderr.strip() or f"osascript exited with code {res.returncode}.",
            )

        readback = await self.volume_get()
        if not readback.ok:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_verification_failed",
                message=f"Volume command ran, but readback failed: {readback.message}",
            )
        actual_level = readback.data.get("level")
        actual_muted = readback.data.get("muted")
        if level is not None and actual_level != level:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_verification_failed",
                message=f"Expected volume {level}%, observed {actual_level}%.",
            )
        if mute is not None and actual_muted is not mute:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_verification_failed",
                message=f"Expected mute={mute}, observed mute={actual_muted}.",
            )

        state_label = "muted" if actual_muted else "unmuted"
        return BackendResult(
            ok=True,
            supported=True,
            data={"level": actual_level, "muted": actual_muted, "tool": "osascript"},
            message=f"Volume verified at {actual_level}% ({state_label}).",
            verified=True,
        )

    async def media_control(self, action: str) -> BackendResult:
        if action not in _VALID_MEDIA_ACTIONS:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="invalid_action",
                message=f"Unsupported media action: {action!r}.",
            )
        if not self._runner.which("osascript"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="osascript is not available.",
            )
        key_code = _MEDIA_KEY_CODES.get(action)
        if key_code is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_action",
                message=f"macOS generic media key helper does not support action {action!r}.",
            )
        jxa = (
            "ObjC.import('Cocoa');"
            f"var k={key_code};"
            "for (var s of [0xa00, 0xb00]) {"
            "var ev = $.NSEvent.otherEventWithTypeLocationModifierFlagsTimestamp"
            "WindowNumberContextSubtypeData1Data2("
            "14, {x:0,y:0}, s, 0, 0, null, 8, (k << 16) | s, -1);"
            "$.CGEventPost(0, ev.CGEvent);"
            "}"
        )
        res = await self._runner.run(
            ["osascript", "-l", "JavaScript", "-e", jxa],
            timeout_seconds=5.0,
        )
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"action": action, "tool": "osascript"},
                message=f"Sent macOS media key event for {action!r}.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="media_control_failed",
            message=res.stderr.strip() or f"osascript exited with code {res.returncode}.",
        )

    async def notify(self, title: str, body: str) -> BackendResult:
        if not self._runner.which("osascript"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="osascript is not available.",
            )
        argv = [
            "osascript",
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            title,
            body,
        ]
        res = await self._runner.run(argv, timeout_seconds=5.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"title": title, "tool": "osascript"},
                message="Desktop notification sent via osascript.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="notify_failed",
            message=res.stderr.strip() or f"osascript exited with code {res.returncode}.",
        )


__all__ = ["MacOSDesktopBackend"]
