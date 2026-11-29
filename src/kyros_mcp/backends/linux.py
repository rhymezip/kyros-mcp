"""Linux desktop adapter using Freedesktop XDG entries and standard CLI utilities."""

from __future__ import annotations

import configparser
import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path

from kyros_mcp.backends.base import (
    BackendResult,
    CommandRunner,
    DesktopApp,
    SubprocessCommandRunner,
    spawn_or_run,
    validate_http_url,
)

_FIELD_CODE_RE = re.compile(r"^%[a-zA-Z]$")
_VALID_MEDIA_ACTIONS: frozenset[str] = frozenset({"play", "pause", "stop", "next", "previous"})
_WPCTL_VOL_RE = re.compile(r"Volume:\s*([0-9]+(?:\.[0-9]+)?)")
_PACTL_PCT_RE = re.compile(r"([0-9]{1,3})%")


def _default_xdg_app_dirs() -> tuple[Path, ...]:
    dirs: list[Path] = []
    data_home = os.environ.get("XDG_DATA_HOME")
    if data_home:
        dirs.append(Path(data_home) / "applications")
    else:
        dirs.append(Path.home() / ".local" / "share" / "applications")

    data_dirs = os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share")
    for raw in data_dirs.split(":"):
        cleaned = raw.strip()
        if cleaned:
            dirs.append(Path(cleaned) / "applications")
    return tuple(dict.fromkeys(dirs))


def _strip_field_codes(exec_value: str) -> list[str]:
    try:
        tokens = shlex.split(exec_value)
    except ValueError:
        return []
    return [tok for tok in tokens if not _FIELD_CODE_RE.match(tok)]


def _parse_desktop_file(path: Path) -> DesktopApp | None:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except (OSError, configparser.Error):
        return None

    if not parser.has_section("Desktop Entry"):
        return None

    section = parser["Desktop Entry"]
    entry_type = section.get("Type", "").strip()
    if entry_type and entry_type != "Application":
        return None
    if section.get("NoDisplay", "").strip().lower() == "true":
        return None
    if section.get("Hidden", "").strip().lower() == "true":
        return None

    name = section.get("Name", "").strip()
    if not name:
        return None

    exec_raw = section.get("Exec", "").strip()
    argv = _strip_field_codes(exec_raw) if exec_raw else []
    executable = shlex.join(argv) if argv else ""

    aliases_list: list[str] = []
    for key in ("GenericName", "X-GNOME-FullName"):
        val = section.get(key, "").strip()
        if val and val != name and val not in aliases_list:
            aliases_list.append(val)
    keywords_raw = section.get("Keywords", "").strip()
    if keywords_raw:
        for kw in keywords_raw.split(";"):
            cleaned_kw = kw.strip()
            if cleaned_kw and cleaned_kw != name and cleaned_kw not in aliases_list:
                aliases_list.append(cleaned_kw)
    if path.stem and path.stem != name and path.stem not in aliases_list:
        aliases_list.append(path.stem)

    return DesktopApp(
        app_id=path.name,
        name=name,
        aliases=tuple(aliases_list[:10]),
        executable=executable,
        platform="linux",
    )


class LinuxDesktopBackend:
    """Linux DesktopBackend implementation backed by XDG .desktop files and CLI utilities."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        app_dirs: Sequence[Path] | None = None,
    ) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._app_dirs: tuple[Path, ...] | None = tuple(app_dirs) if app_dirs is not None else None
        self._desktop_paths: dict[str, Path] = {}

    @property
    def platform_name(self) -> str:
        return "linux"

    def _resolve_app_dirs(self) -> tuple[Path, ...]:
        if self._app_dirs is not None:
            return self._app_dirs
        return _default_xdg_app_dirs()

    async def capabilities_probe(self) -> BackendResult:
        tools = {
            "gtk-launch": self._runner.which("gtk-launch") is not None,
            "gio": self._runner.which("gio") is not None,
            "xdg-open": self._runner.which("xdg-open") is not None,
            "wl-paste": self._runner.which("wl-paste") is not None,
            "wl-copy": self._runner.which("wl-copy") is not None,
            "xclip": self._runner.which("xclip") is not None,
            "xsel": self._runner.which("xsel") is not None,
            "wpctl": self._runner.which("wpctl") is not None,
            "pactl": self._runner.which("pactl") is not None,
            "playerctl": self._runner.which("playerctl") is not None,
            "notify-send": self._runner.which("notify-send") is not None,
        }
        capabilities = {
            "list_apps": True,
            "open_app": tools["gtk-launch"] or tools["gio"] or True,
            "open_url": tools["xdg-open"],
            "clipboard_read": tools["wl-paste"] or tools["xclip"] or tools["xsel"],
            "clipboard_write": tools["wl-copy"] or tools["xclip"] or tools["xsel"],
            "volume_get": tools["wpctl"] or tools["pactl"],
            "volume_set": tools["wpctl"] or tools["pactl"],
            "media_control": tools["playerctl"],
            "notify": tools["notify-send"],
        }
        return BackendResult(
            ok=True,
            supported=True,
            data={"platform": self.platform_name, "tools": tools, "capabilities": capabilities},
            message="Linux desktop capabilities probed.",
            verified=True,
        )

    async def list_apps(self) -> BackendResult:
        discovered: dict[str, DesktopApp] = {}
        self._desktop_paths.clear()

        for directory in self._resolve_app_dirs():
            if not directory.is_dir():
                continue
            try:
                entries = sorted(directory.glob("*.desktop"))
            except OSError:
                continue
            for path in entries:
                app = _parse_desktop_file(path)
                if app is None:
                    continue
                if app.app_id not in discovered:
                    discovered[app.app_id] = app
                    self._desktop_paths[app.app_id] = path

        apps = sorted(discovered.values(), key=lambda item: (item.name.lower(), item.app_id))
        return BackendResult(
            ok=True,
            supported=True,
            data={"apps": [app.to_dict() for app in apps], "app_objects": apps},
            message=f"Discovered {len(apps)} desktop applications.",
            verified=True,
        )

    async def open_app(self, app: DesktopApp) -> BackendResult:
        desktop_id = app.app_id
        if self._runner.which("gtk-launch"):
            res = await self._runner.run(["gtk-launch", desktop_id], timeout_seconds=10.0)
            if res.returncode == 0 and not res.timed_out:
                return BackendResult(
                    ok=True,
                    supported=True,
                    data={"app_id": app.app_id, "name": app.name, "launcher": "gtk-launch"},
                    message=f"Launched {app.name} via gtk-launch.",
                    verified=True,
                )
            return BackendResult(
                ok=False,
                supported=True,
                error_code="launch_failed",
                message=res.stderr.strip() or f"gtk-launch exited with code {res.returncode}.",
            )

        desktop_path = self._desktop_paths.get(desktop_id)
        if self._runner.which("gio") and desktop_path is not None:
            res = await self._runner.run(["gio", "launch", str(desktop_path)], timeout_seconds=10.0)
            if res.returncode == 0 and not res.timed_out:
                return BackendResult(
                    ok=True,
                    supported=True,
                    data={"app_id": app.app_id, "name": app.name, "launcher": "gio"},
                    message=f"Launched {app.name} via gio.",
                    verified=True,
                )
            return BackendResult(
                ok=False,
                supported=True,
                error_code="launch_failed",
                message=res.stderr.strip() or f"gio launch exited with code {res.returncode}.",
            )

        if app.executable:
            argv = _strip_field_codes(app.executable)
            if argv and (self._runner.which(argv[0]) is not None or Path(argv[0]).is_file()):
                res = await spawn_or_run(self._runner, argv)
                if res.returncode == 0 and not res.timed_out:
                    return BackendResult(
                        ok=True,
                        supported=True,
                        data={"app_id": app.app_id, "name": app.name, "launcher": "exec"},
                        message=f"Launched {app.name} directly.",
                        verified=True,
                    )
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="launch_failed",
                    message=res.stderr.strip() or f"Executable exited with code {res.returncode}.",
                )

        return BackendResult(
            ok=False,
            supported=False,
            error_code="unsupported_tool",
            message="No Linux launcher (gtk-launch, gio, or runnable executable) is available.",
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

        if not self._runner.which("xdg-open"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="xdg-open is not installed.",
            )

        res = await self._runner.run(["xdg-open", cleaned], timeout_seconds=10.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"url": cleaned, "launcher": "xdg-open"},
                message=f"Opened URL via xdg-open: {cleaned}",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="open_url_failed",
            message=res.stderr.strip() or f"xdg-open exited with code {res.returncode}.",
        )

    def _clipboard_read_cmd(self) -> tuple[str, list[str]] | None:
        if self._runner.which("wl-paste"):
            return "wl-paste", ["wl-paste", "--no-newline"]
        if self._runner.which("xclip"):
            return "xclip", ["xclip", "-selection", "clipboard", "-o"]
        if self._runner.which("xsel"):
            return "xsel", ["xsel", "--clipboard", "--output"]
        return None

    def _clipboard_write_cmd(self) -> tuple[str, list[str]] | None:
        if self._runner.which("wl-copy"):
            return "wl-copy", ["wl-copy"]
        if self._runner.which("xclip"):
            return "xclip", ["xclip", "-selection", "clipboard"]
        if self._runner.which("xsel"):
            return "xsel", ["xsel", "--clipboard", "--input"]
        return None

    async def clipboard_read(self) -> BackendResult:
        cmd = self._clipboard_read_cmd()
        if cmd is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="No Linux clipboard reader (wl-paste, xclip, or xsel) is installed.",
            )
        tool_name, argv = cmd
        res = await self._runner.run(argv, timeout_seconds=5.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"text": res.stdout, "tool": tool_name},
                message="Clipboard read succeeded.",
                verified=True,
            )
        if tool_name == "wl-paste" and "nothing is copied" in res.stderr.lower():
            return BackendResult(
                ok=True,
                supported=True,
                data={"text": "", "tool": tool_name},
                message="Clipboard is empty.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="clipboard_read_failed",
            message=res.stderr.strip() or f"{tool_name} exited with code {res.returncode}.",
        )

    async def clipboard_write(self, text: str) -> BackendResult:
        cmd = self._clipboard_write_cmd()
        if cmd is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="No Linux clipboard writer (wl-copy, xclip, or xsel) is installed.",
            )
        tool_name, argv = cmd
        res = await self._runner.run(argv, timeout_seconds=5.0, stdin_text=text)
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="clipboard_write_failed",
                message=res.stderr.strip() or f"{tool_name} exited with code {res.returncode}.",
            )

        read_verified = False
        if self._clipboard_read_cmd() is not None:
            read_res = await self.clipboard_read()
            if read_res.ok and read_res.data.get("text") == text:
                read_verified = True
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
            data={"length": len(text), "tool": tool_name, "readback_verified": read_verified},
            message=f"Wrote {len(text)} characters to clipboard via {tool_name}.",
            verified=True,
        )

    async def volume_get(self) -> BackendResult:
        if self._runner.which("wpctl"):
            res = await self._runner.run(
                ["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
                timeout_seconds=5.0,
            )
            if res.returncode != 0 or res.timed_out:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="volume_get_failed",
                    message=res.stderr.strip() or f"wpctl exited with code {res.returncode}.",
                )
            match = _WPCTL_VOL_RE.search(res.stdout)
            if match is None:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="volume_parse_failed",
                    message="Could not parse wpctl volume output.",
                )
            level = max(0, min(100, round(float(match.group(1)) * 100)))
            muted = "[MUTED]" in res.stdout
            return BackendResult(
                ok=True,
                supported=True,
                data={"level": level, "muted": muted, "tool": "wpctl"},
                message=f"Volume is {level}% ({'muted' if muted else 'unmuted'}).",
                verified=True,
            )

        if self._runner.which("pactl"):
            vol_res = await self._runner.run(
                ["pactl", "get-sink-volume", "@DEFAULT_SINK@"],
                timeout_seconds=5.0,
            )
            mute_res = await self._runner.run(
                ["pactl", "get-sink-mute", "@DEFAULT_SINK@"],
                timeout_seconds=5.0,
            )
            if vol_res.returncode != 0 or mute_res.returncode != 0:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="volume_get_failed",
                    message=vol_res.stderr.strip() or mute_res.stderr.strip() or "pactl failed.",
                )
            pct_match = _PACTL_PCT_RE.search(vol_res.stdout)
            if pct_match is None:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="volume_parse_failed",
                    message="Could not parse pactl sink volume output.",
                )
            level = max(0, min(100, int(pct_match.group(1))))
            muted = "yes" in mute_res.stdout.lower()
            return BackendResult(
                ok=True,
                supported=True,
                data={"level": level, "muted": muted, "tool": "pactl"},
                message=f"Volume is {level}% ({'muted' if muted else 'unmuted'}).",
                verified=True,
            )

        return BackendResult(
            ok=False,
            supported=False,
            error_code="unsupported_tool",
            message="Neither wpctl nor pactl is installed.",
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

        if self._runner.which("wpctl"):
            tool_name = "wpctl"
            if level is not None:
                res = await self._runner.run(
                    ["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{level}%"],
                    timeout_seconds=5.0,
                )
                if res.returncode != 0 or res.timed_out:
                    msg = res.stderr.strip() or f"wpctl set-volume failed ({res.returncode})."
                    return BackendResult(
                        ok=False,
                        supported=True,
                        error_code="volume_set_failed",
                        message=msg,
                    )
            if mute is not None:
                res = await self._runner.run(
                    ["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "1" if mute else "0"],
                    timeout_seconds=5.0,
                )
                if res.returncode != 0 or res.timed_out:
                    return BackendResult(
                        ok=False,
                        supported=True,
                        error_code="volume_set_failed",
                        message=res.stderr.strip() or f"wpctl set-mute failed ({res.returncode}).",
                    )
        elif self._runner.which("pactl"):
            tool_name = "pactl"
            if level is not None:
                res = await self._runner.run(
                    ["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{level}%"],
                    timeout_seconds=5.0,
                )
                if res.returncode != 0 or res.timed_out:
                    return BackendResult(
                        ok=False,
                        supported=True,
                        error_code="volume_set_failed",
                        message=res.stderr.strip() or "pactl set-sink-volume failed.",
                    )
            if mute is not None:
                res = await self._runner.run(
                    ["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1" if mute else "0"],
                    timeout_seconds=5.0,
                )
                if res.returncode != 0 or res.timed_out:
                    return BackendResult(
                        ok=False,
                        supported=True,
                        error_code="volume_set_failed",
                        message=res.stderr.strip() or "pactl set-sink-mute failed.",
                    )
        else:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither wpctl nor pactl is installed.",
            )

        readback = await self.volume_get()
        if not readback.ok:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_verification_failed",
                message=(
                    f"Volume command ran via {tool_name}, but readback failed: {readback.message}"
                ),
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
            data={"level": actual_level, "muted": actual_muted, "tool": tool_name},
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
        if not self._runner.which("playerctl"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="playerctl is not installed.",
            )
        res = await self._runner.run(["playerctl", action], timeout_seconds=5.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"action": action, "tool": "playerctl"},
                message=f"Executed media action {action!r} via playerctl.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="media_control_failed",
            message=res.stderr.strip() or f"playerctl exited with code {res.returncode}.",
        )

    async def notify(self, title: str, body: str) -> BackendResult:
        if not self._runner.which("notify-send"):
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="notify-send is not installed.",
            )
        res = await self._runner.run(["notify-send", "--", title, body], timeout_seconds=5.0)
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"title": title, "tool": "notify-send"},
                message="Desktop notification sent via notify-send.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="notify_failed",
            message=res.stderr.strip() or f"notify-send exited with code {res.returncode}.",
        )


__all__ = ["LinuxDesktopBackend"]
