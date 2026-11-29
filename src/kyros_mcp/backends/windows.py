"""Windows desktop adapter using Start Menu shortcuts and guarded PowerShell helpers."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from kyros_mcp.backends.base import (
    BackendResult,
    CommandRunner,
    DesktopApp,
    SubprocessCommandRunner,
    validate_http_url,
)

_VALID_MEDIA_ACTIONS: frozenset[str] = frozenset({"play", "pause", "stop", "next", "previous"})

_MEDIA_VK_CODES: dict[str, int] = {
    "play": 0xB3,
    "pause": 0xB3,
    "stop": 0xB2,
    "next": 0xB0,
    "previous": 0xB1,
}

_VOLUME_HELPER_CS = (
    "using System;"
    "using System.Runtime.InteropServices;"
    '[Guid("5CDF2C82-841E-4546-9722-0CF74078229A"),'
    "InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]"
    "interface IAudioEndpointVolume{"
    "int _0();int _1();int _2();int _3();"
    "int SetMasterVolumeLevelScalar(float fLevel,Guid pguidEventContext);"
    "int _5();int GetMasterVolumeLevelScalar(out float pfLevel);"
    "int _7();int _8();"
    "int SetMute([MarshalAs(UnmanagedType.Bool)] bool bMute,Guid pguidEventContext);"
    "int GetMute(out bool pbMute);}"
    '[Guid("D666063F-1587-4E43-81F1-B948E807363F"),'
    "InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]"
    "interface IMMDevice{"
    "int Activate(ref Guid id,int clsCtx,IntPtr p,out IAudioEndpointVolume vol);}"
    '[Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"),'
    "InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]"
    "interface IMMDeviceEnumerator{"
    "int _0();int GetDefaultAudioEndpoint(int dataFlow,int role,out IMMDevice dev);}"
    '[ComImport,Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")]'
    "class MMDeviceEnumeratorCom{}"
    "public class KyrosAudio{"
    "static IAudioEndpointVolume Vol(){"
    "var en=(IMMDeviceEnumerator)new MMDeviceEnumeratorCom();"
    "IMMDevice d;en.GetDefaultAudioEndpoint(0,1,out d);"
    "Guid g=typeof(IAudioEndpointVolume).GUID;"
    "IAudioEndpointVolume v;d.Activate(ref g,23,IntPtr.Zero,out v);return v;}"
    "public static int GetPct(){"
    "float f;Vol().GetMasterVolumeLevelScalar(out f);return (int)Math.Round(f*100);}"
    "public static bool GetMute(){bool m;Vol().GetMute(out m);return m;}"
    "public static void SetPct(int p){Vol().SetMasterVolumeLevelScalar(p/100.0f,Guid.Empty);}"
    "public static void SetMute(bool m){Vol().SetMute(m,Guid.Empty);}}"
)


def _ps_quote(value: str) -> str:
    """Safely single-quote a string literal for PowerShell."""
    cleaned = value.replace("\x00", "")
    return "'" + cleaned.replace("'", "''") + "'"


def _default_start_menu_dirs() -> tuple[Path, ...]:
    dirs: list[Path] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        dirs.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
    programdata = os.environ.get("PROGRAMDATA")
    if programdata:
        dirs.append(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
    return tuple(dict.fromkeys(dirs))


class WindowsDesktopBackend:
    """Windows DesktopBackend using Start Menu .lnk discovery and PowerShell helpers."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        start_menu_dirs: Sequence[Path] | None = None,
    ) -> None:
        self._runner: CommandRunner = runner or SubprocessCommandRunner()
        self._start_menu_dirs: tuple[Path, ...] | None = (
            tuple(start_menu_dirs) if start_menu_dirs is not None else None
        )

    @property
    def platform_name(self) -> str:
        return "windows"

    def _find_powershell(self) -> str | None:
        return self._runner.which("pwsh") or self._runner.which("powershell")

    def _resolve_start_menu_dirs(self) -> tuple[Path, ...]:
        if self._start_menu_dirs is not None:
            return self._start_menu_dirs
        return _default_start_menu_dirs()

    async def capabilities_probe(self) -> BackendResult:
        pwsh = self._runner.which("pwsh") is not None
        powershell = self._runner.which("powershell") is not None
        has_ps = pwsh or powershell
        startfile_avail = callable(getattr(os, "startfile", None))
        tools = {
            "pwsh": pwsh,
            "powershell": powershell,
            "os.startfile": startfile_avail,
        }
        capabilities = {
            "list_apps": has_ps or any(d.is_dir() for d in self._resolve_start_menu_dirs()),
            "open_app": has_ps or startfile_avail,
            "open_url": has_ps,
            "clipboard_read": has_ps,
            "clipboard_write": has_ps,
            "volume_get": has_ps,
            "volume_set": has_ps,
            "media_control": has_ps,
            "notify": has_ps,
        }
        return BackendResult(
            ok=True,
            supported=True,
            data={"platform": self.platform_name, "tools": tools, "capabilities": capabilities},
            message="Windows desktop capabilities probed.",
            verified=True,
        )

    async def list_apps(self) -> BackendResult:
        discovered: dict[str, DesktopApp] = {}

        for directory in self._resolve_start_menu_dirs():
            if not directory.is_dir():
                continue
            try:
                links = sorted(directory.rglob("*.lnk"))
            except OSError:
                continue
            for lnk in links:
                stem = lnk.stem.strip()
                if not stem:
                    continue
                app_id = stem.lower().replace(" ", "_")
                if app_id not in discovered:
                    discovered[app_id] = DesktopApp(
                        app_id=app_id,
                        name=stem,
                        aliases=(lnk.name,),
                        executable=str(lnk),
                        platform="windows",
                    )

        ps = self._find_powershell()
        if ps is not None:
            res = await self._runner.run(
                [
                    ps,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-StartApps | Select-Object Name,AppID | ConvertTo-Json -Compress",
                ],
                timeout_seconds=10.0,
            )
            if res.returncode == 0 and not res.timed_out and res.stdout.strip():
                try:
                    raw = json.loads(res.stdout)
                except json.JSONDecodeError:
                    raw = []
                if isinstance(raw, list):
                    entries: list[Any] = raw
                elif isinstance(raw, dict):
                    entries = [raw]
                else:
                    entries = []
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("Name", "")).strip()
                    app_id = str(item.get("AppID", "")).strip()
                    if not name or not app_id:
                        continue
                    if app_id not in discovered:
                        discovered[app_id] = DesktopApp(
                            app_id=app_id,
                            name=name,
                            aliases=(),
                            executable="",
                            platform="windows",
                        )

        apps = sorted(discovered.values(), key=lambda item: (item.name.lower(), item.app_id))
        return BackendResult(
            ok=True,
            supported=True,
            data={"apps": [app.to_dict() for app in apps], "app_objects": apps},
            message=f"Discovered {len(apps)} Windows applications.",
            verified=True,
        )

    async def open_app(self, app: DesktopApp) -> BackendResult:
        ps = self._find_powershell()
        if ps is not None:
            if app.executable:
                cmd = f"Start-Process -FilePath {_ps_quote(app.executable)}"
            elif app.app_id:
                shell_uri = f"shell:AppsFolder\\{app.app_id}"
                cmd = f"Start-Process -FilePath 'explorer.exe' -ArgumentList {_ps_quote(shell_uri)}"
            else:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="invalid_app",
                    message="Application has neither executable nor AppID.",
                )
            res = await self._runner.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", cmd],
                timeout_seconds=10.0,
            )
            if res.returncode == 0 and not res.timed_out:
                return BackendResult(
                    ok=True,
                    supported=True,
                    data={"app_id": app.app_id, "name": app.name, "launcher": "powershell"},
                    message=f"Launched {app.name} via PowerShell Start-Process.",
                    verified=True,
                )
            return BackendResult(
                ok=False,
                supported=True,
                error_code="launch_failed",
                message=res.stderr.strip() or f"PowerShell exited with code {res.returncode}.",
            )

        startfile_fn = getattr(os, "startfile", None)
        if callable(startfile_fn) and app.executable:
            try:
                startfile_fn(app.executable)
            except OSError as exc:
                return BackendResult(
                    ok=False,
                    supported=True,
                    error_code="launch_failed",
                    message=f"{type(exc).__name__}: {exc}",
                )
            return BackendResult(
                ok=True,
                supported=True,
                data={"app_id": app.app_id, "name": app.name, "launcher": "os.startfile"},
                message=f"Launched {app.name} via os.startfile.",
                verified=True,
            )

        return BackendResult(
            ok=False,
            supported=False,
            error_code="unsupported_tool",
            message="No Windows launcher (pwsh, powershell, or os.startfile) is available.",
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
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        res = await self._runner.run(
            [
                ps,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"Start-Process -FilePath {_ps_quote(cleaned)}",
            ],
            timeout_seconds=10.0,
        )
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"url": cleaned, "launcher": "powershell"},
                message=f"Opened URL via Start-Process: {cleaned}",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="open_url_failed",
            message=res.stderr.strip() or f"Start-Process exited with code {res.returncode}.",
        )

    async def clipboard_read(self) -> BackendResult:
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        res = await self._runner.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard -Raw"],
            timeout_seconds=5.0,
        )
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"text": res.stdout, "tool": ps},
                message="Clipboard read succeeded via Get-Clipboard.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="clipboard_read_failed",
            message=res.stderr.strip() or f"Get-Clipboard exited with code {res.returncode}.",
        )

    async def clipboard_write(self, text: str) -> BackendResult:
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        res = await self._runner.run(
            [
                ps,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$raw = [Console]::In.ReadToEnd(); Set-Clipboard -Value $raw",
            ],
            timeout_seconds=5.0,
            stdin_text=text,
        )
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="clipboard_write_failed",
                message=res.stderr.strip() or f"Set-Clipboard exited with code {res.returncode}.",
            )

        read_res = await self.clipboard_read()
        if read_res.ok and read_res.data.get("text") != text:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="clipboard_verification_failed",
                message="Clipboard readback did not match written text.",
            )

        return BackendResult(
            ok=True,
            supported=True,
            data={"length": len(text), "tool": ps, "readback_verified": read_res.ok},
            message=f"Wrote {len(text)} characters to clipboard via Set-Clipboard.",
            verified=True,
        )

    async def volume_get(self) -> BackendResult:
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        script = (
            f"Add-Type -TypeDefinition {_ps_quote(_VOLUME_HELPER_CS)} -ErrorAction Stop;"
            "@{level=[KyrosAudio]::GetPct();muted=[KyrosAudio]::GetMute()} | "
            "ConvertTo-Json -Compress"
        )
        res = await self._runner.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout_seconds=8.0,
        )
        if res.returncode != 0 or res.timed_out:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_get_failed",
                message=res.stderr.strip() or f"PowerShell volume query exited ({res.returncode}).",
            )
        try:
            payload = json.loads(res.stdout.strip())
        except json.JSONDecodeError:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_parse_failed",
                message="Could not parse PowerShell volume JSON output.",
            )
        if not isinstance(payload, dict) or "level" not in payload or "muted" not in payload:
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_parse_failed",
                message="Missing expected volume fields in PowerShell output.",
            )
        level = max(0, min(100, int(payload["level"])))
        muted = bool(payload["muted"])
        return BackendResult(
            ok=True,
            supported=True,
            data={"level": level, "muted": muted, "tool": ps},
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
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )

        ops: list[str] = [
            f"Add-Type -TypeDefinition {_ps_quote(_VOLUME_HELPER_CS)} -ErrorAction Stop"
        ]
        if level is not None:
            ops.append(f"[KyrosAudio]::SetPct({level})")
        if mute is not None:
            ops.append(f"[KyrosAudio]::SetMute(${'true' if mute else 'false'})")
        script = ";".join(ops)

        res = await self._runner.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout_seconds=8.0,
        )
        if res.returncode != 0 or res.timed_out:
            msg = res.stderr.strip() or f"PowerShell volume update failed ({res.returncode})."
            return BackendResult(
                ok=False,
                supported=True,
                error_code="volume_set_failed",
                message=msg,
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
            data={"level": actual_level, "muted": actual_muted, "tool": ps},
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
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        vk = _MEDIA_VK_CODES[action]
        cs = (
            "using System.Runtime.InteropServices;"
            "public class KyrosMedia{"
            '[DllImport("user32.dll")]'
            "public static extern void keybd_event("
            "byte bVk,byte bScan,uint dwFlags,int dwExtraInfo);}"
        )
        script = (
            f"Add-Type -TypeDefinition {_ps_quote(cs)} -ErrorAction Stop;"
            f"[KyrosMedia]::keybd_event({vk},0,0,0);"
            f"[KyrosMedia]::keybd_event({vk},0,2,0)"
        )
        res = await self._runner.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout_seconds=8.0,
        )
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"action": action, "tool": ps},
                message=f"Sent Windows media key for {action!r}.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="media_control_failed",
            message=res.stderr.strip() or f"PowerShell media control failed ({res.returncode}).",
        )

    async def notify(self, title: str, body: str) -> BackendResult:
        ps = self._find_powershell()
        if ps is None:
            return BackendResult(
                ok=False,
                supported=False,
                error_code="unsupported_tool",
                message="Neither pwsh nor powershell is available.",
            )
        safe_title = xml_escape(title)
        safe_body = xml_escape(body)
        xml_payload = (
            "<toast><visual><binding template='ToastGeneric'>"
            f"<text>{safe_title}</text><text>{safe_body}</text>"
            "</binding></visual></toast>"
        )
        script = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, "
            "ContentType = WindowsRuntime] | Out-Null;"
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, "
            "ContentType = WindowsRuntime] | Out-Null;"
            "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; "
            f"$xml.LoadXml({_ps_quote(xml_payload)});"
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);"
            "[Windows.UI.Notifications.ToastNotificationManager]::"
            "CreateToastNotifier('Kyros').Show($toast)"
        )
        res = await self._runner.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout_seconds=8.0,
        )
        if res.returncode == 0 and not res.timed_out:
            return BackendResult(
                ok=True,
                supported=True,
                data={"title": title, "tool": ps},
                message="Windows toast notification sent.",
                verified=True,
            )
        return BackendResult(
            ok=False,
            supported=True,
            error_code="notify_failed",
            message=res.stderr.strip() or f"PowerShell notification failed ({res.returncode}).",
        )


__all__ = ["WindowsDesktopBackend"]
