"""Isolated unit and McpHub integration tests for cross-platform desktop backends and server."""

from __future__ import annotations

import json
import plistlib
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from kyros_mcp.backends import (
    BackendResult,
    CommandResult,
    DesktopApp,
    LinuxDesktopBackend,
    MacOSDesktopBackend,
    WindowsDesktopBackend,
    create_desktop_backend,
    fold_text,
    match_app,
    phonetic_skeleton,
    validate_http_url,
)
from kyros_mcp.core import ExecutionContext
from kyros_mcp.hub import BuiltInServersConfig, HubConfig, McpHub
from kyros_mcp.security import Permissions
from kyros_mcp.servers.desktop import build_desktop_server


class FakeCommandRunner:
    """Deterministic argv-recording command runner for testing OS backends without side effects."""

    def __init__(
        self,
        available_tools: set[str] | None = None,
        handler: Callable[[Sequence[str], str | None], CommandResult] | None = None,
    ) -> None:
        self.available_tools = set(available_tools or ())
        self.handler = handler
        self.calls: list[tuple[tuple[str, ...], str | None]] = []

    def which(self, executable: str) -> str | None:
        if executable in self.available_tools:
            return f"/fake/bin/{executable}"
        return None

    async def run(
        self,
        argv: Sequence[str],
        *,
        timeout_seconds: float = 10.0,
        stdin_text: str | None = None,
    ) -> CommandResult:
        _ = timeout_seconds
        cmd = tuple(argv)
        self.calls.append((cmd, stdin_text))
        if self.handler is not None:
            return self.handler(cmd, stdin_text)
        return CommandResult(returncode=0, stdout="", stderr="")


def _sample_apps() -> list[DesktopApp]:
    return [
        DesktopApp(
            app_id="org.example.MusicPlayer.desktop",
            name="Müzik Çalar",
            aliases=("Audio Player", "music-player"),
            executable="/usr/bin/music-player",
            platform="linux",
        ),
        DesktopApp(
            app_id="org.example.PhotoViewer.desktop",
            name="Fotoğraf Görüntüleyici",
            aliases=("Image Viewer",),
            executable="/usr/bin/photo-viewer",
            platform="linux",
        ),
        DesktopApp(
            app_id="org.example.Calculator.desktop",
            name="Hesap Makinesi",
            aliases=("Calculator",),
            executable="/usr/bin/calculator",
            platform="linux",
        ),
        DesktopApp(
            app_id="org.example.TextEditor.desktop",
            name="Text Editor",
            aliases=("Plain Text",),
            executable="/usr/bin/text-editor",
            platform="linux",
        ),
        DesktopApp(
            app_id="org.example.CodeEditor.desktop",
            name="Code Editor",
            aliases=("Source Editor",),
            executable="/usr/bin/code-editor",
            platform="linux",
        ),
    ]


def test_factory_selects_platform_and_rejects_unknown() -> None:
    linux = create_desktop_backend("linux")
    win = create_desktop_backend("win32")
    mac = create_desktop_backend("darwin")

    assert linux.platform_name == "linux"
    assert win.platform_name == "windows"
    assert mac.platform_name == "macos"

    with pytest.raises(ValueError, match="Unsupported desktop platform"):
        create_desktop_backend("plan9")


def test_matching_multilingual_phonetic_and_ambiguity() -> None:
    apps = _sample_apps()

    assert fold_text("Müzik Çalar - İletişim") == "muzik calar iletisim"
    assert phonetic_skeleton("Hesap Makinesi") == phonetic_skeleton("Hesap Makinasi")

    exact_tr = match_app("muzik calar", apps)
    assert exact_tr.status == "resolved"
    assert exact_tr.selected is not None
    assert exact_tr.selected.app_id == "org.example.MusicPlayer.desktop"

    suffix_res = match_app("Hesap Makinesi App", apps)
    assert suffix_res.status == "resolved"
    assert suffix_res.selected is not None
    assert suffix_res.selected.app_id == "org.example.Calculator.desktop"

    phonetic_res = match_app("fotograf goruntuluyucu", apps)
    assert phonetic_res.status == "resolved"
    assert phonetic_res.selected is not None
    assert phonetic_res.selected.app_id == "org.example.PhotoViewer.desktop"

    tied = match_app("Editor", apps)
    assert tied.status == "ambiguous"
    assert tied.selected is None
    candidate_ids = {cand.app.app_id for cand in tied.candidates}
    assert {"org.example.TextEditor.desktop", "org.example.CodeEditor.desktop"} <= candidate_ids

    missing = match_app("quantum-telemetry-workbench", apps)
    assert missing.status == "not_found"
    assert missing.selected is None


def test_validate_http_url_rules() -> None:
    ok, cleaned, _ = validate_http_url("https://example.org/docs?q=1&lang=tr")
    assert ok and cleaned == "https://example.org/docs?q=1&lang=tr"

    for bad in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.org/file",
        "https://example.org;rm -rf /",
        "https://example.org/$(whoami)",
        "https://example.org/`id`",
        "https://example.org|cat",
        "not-a-url",
    ):
        valid, _, reason = validate_http_url(bad)
        assert not valid, f"Expected rejection for {bad!r}, got valid ({reason})"


@pytest.mark.asyncio
async def test_linux_backend_discovery_and_safe_argv(tmp_path: Path) -> None:
    desktop_dir = tmp_path / "applications"
    desktop_dir.mkdir()
    (desktop_dir / "note-pad.desktop").write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Note Pad\n"
        "GenericName=Text Editor\n"
        "Keywords=notes;writing;\n"
        "Exec=/usr/bin/note-pad %U\n",
        encoding="utf-8",
    )
    (desktop_dir / "hidden.desktop").write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Hidden Helper\n"
        "NoDisplay=true\n"
        "Exec=/usr/bin/hidden-helper\n",
        encoding="utf-8",
    )

    state: dict[str, Any] = {"clipboard": "hello", "vol": 45, "muted": False}

    def handler(argv: Sequence[str], stdin_text: str | None) -> CommandResult:
        tool = argv[0]
        if tool == "wl-paste":
            return CommandResult(returncode=0, stdout=str(state["clipboard"]))
        if tool == "wl-copy":
            state["clipboard"] = stdin_text or ""
            return CommandResult(returncode=0)
        if tool == "wpctl":
            if argv[1] == "get-volume":
                suffix = " [MUTED]" if state["muted"] else ""
                vol_str = f"Volume: {state['vol'] / 100:.2f}{suffix}\n"
                return CommandResult(returncode=0, stdout=vol_str)
            if argv[1] == "set-volume":
                state["vol"] = int(str(argv[3]).rstrip("%"))
                return CommandResult(returncode=0)
            if argv[1] == "set-mute":
                state["muted"] = argv[3] == "1"
                return CommandResult(returncode=0)
        return CommandResult(returncode=0)

    runner = FakeCommandRunner(
        available_tools={
            "gtk-launch",
            "xdg-open",
            "wl-paste",
            "wl-copy",
            "wpctl",
            "playerctl",
            "notify-send",
        },
        handler=handler,
    )
    backend = LinuxDesktopBackend(runner=runner, app_dirs=[desktop_dir])

    probe = await backend.capabilities_probe()
    assert probe.ok
    assert probe.data["capabilities"]["open_url"] is True

    listed = await backend.list_apps()
    assert listed.ok
    apps: list[DesktopApp] = listed.data["app_objects"]
    assert [a.name for a in apps] == ["Note Pad"]
    assert apps[0].executable == "/usr/bin/note-pad"

    opened = await backend.open_app(apps[0])
    assert opened.ok and opened.verified
    assert runner.calls[-1][0] == ("gtk-launch", "note-pad.desktop")

    url_res = await backend.open_url("https://example.com")
    assert url_res.ok and url_res.verified
    assert runner.calls[-1][0] == ("xdg-open", "https://example.com")

    clip_w = await backend.clipboard_write("updated text")
    assert clip_w.ok and clip_w.verified and clip_w.data["readback_verified"] is True
    assert state["clipboard"] == "updated text"

    clip_r = await backend.clipboard_read()
    assert clip_r.ok and clip_r.data["text"] == "updated text"

    vol_set = await backend.volume_set(70, True)
    assert vol_set.ok and vol_set.verified
    assert vol_set.data["level"] == 70 and vol_set.data["muted"] is True

    media = await backend.media_control("next")
    assert media.ok and media.verified
    assert runner.calls[-1][0] == ("playerctl", "next")

    notif = await backend.notify("-alert", "body text")
    assert notif.ok and notif.verified
    assert runner.calls[-1][0] == ("notify-send", "--", "-alert", "body text")


@pytest.mark.asyncio
async def test_linux_backend_unsupported_when_tools_missing(tmp_path: Path) -> None:
    runner = FakeCommandRunner(available_tools=set())
    backend = LinuxDesktopBackend(runner=runner, app_dirs=[tmp_path])

    for res in (
        await backend.open_app(DesktopApp(app_id="a.desktop", name="AppA")),
        await backend.open_url("https://example.com"),
        await backend.clipboard_read(),
        await backend.clipboard_write("x"),
        await backend.volume_get(),
        await backend.volume_set(50, None),
        await backend.media_control("play"),
        await backend.notify("Hi", "There"),
    ):
        assert not res.ok
        assert res.supported is False
        assert res.error_code == "unsupported_tool"


@pytest.mark.asyncio
async def test_windows_backend_commands_and_missing_tools(tmp_path: Path) -> None:
    start_menu = tmp_path / "StartMenu"
    start_menu.mkdir()
    (start_menu / "Note Pad.lnk").write_bytes(b"lnk")

    win_state: dict[str, Any] = {"clipboard": "win-clip", "level": 30, "muted": False}

    def handler(argv: Sequence[str], stdin_text: str | None) -> CommandResult:
        cmd_str = argv[-1]
        if "Get-StartApps" in cmd_str:
            return CommandResult(
                returncode=0,
                stdout=json.dumps([{"Name": "Sound Mixer", "AppID": "Vendor.SoundMixer!App"}]),
            )
        if "Get-Clipboard" in cmd_str:
            return CommandResult(returncode=0, stdout=str(win_state["clipboard"]))
        if "Set-Clipboard" in cmd_str:
            win_state["clipboard"] = stdin_text or ""
            return CommandResult(returncode=0)
        if "[KyrosAudio]::SetPct" in cmd_str or "[KyrosAudio]::SetMute" in cmd_str:
            if "SetPct(80)" in cmd_str:
                win_state["level"] = 80
            if "SetMute($true)" in cmd_str:
                win_state["muted"] = True
            return CommandResult(returncode=0)
        if "[KyrosAudio]::GetPct()" in cmd_str:
            return CommandResult(
                returncode=0,
                stdout=json.dumps({"level": win_state["level"], "muted": win_state["muted"]}),
            )
        return CommandResult(returncode=0)

    runner = FakeCommandRunner(available_tools={"pwsh"}, handler=handler)
    backend = WindowsDesktopBackend(runner=runner, start_menu_dirs=[start_menu])

    probe = await backend.capabilities_probe()
    assert probe.ok and probe.data["tools"]["pwsh"] is True

    listed = await backend.list_apps()
    assert listed.ok
    names = {app.name for app in listed.data["app_objects"]}
    assert {"Note Pad", "Sound Mixer"} <= names

    app_open = await backend.open_app(listed.data["app_objects"][0])
    assert app_open.ok and app_open.verified
    assert runner.calls[-1][0][:3] == ("/fake/bin/pwsh", "-NoProfile", "-NonInteractive")

    url_res = await backend.open_url("https://example.org")
    assert url_res.ok and url_res.verified
    assert "Start-Process -FilePath 'https://example.org'" in runner.calls[-1][0][4]

    cw = await backend.clipboard_write("win-new")
    assert cw.ok and cw.verified
    assert win_state["clipboard"] == "win-new"

    vs = await backend.volume_set(80, True)
    assert vs.ok and vs.verified and vs.data["level"] == 80 and vs.data["muted"] is True

    mc = await backend.media_control("pause")
    assert mc.ok and mc.verified

    nt = await backend.notify("Build", "Done <ok>")
    assert nt.ok and nt.verified
    assert "&lt;ok&gt;" in runner.calls[-1][0][4]

    no_ps = WindowsDesktopBackend(
        runner=FakeCommandRunner(available_tools=set()),
        start_menu_dirs=[],
    )
    assert (await no_ps.clipboard_read()).supported is False
    assert (await no_ps.open_url("https://example.org")).supported is False
    assert (await no_ps.volume_get()).supported is False
    assert (await no_ps.media_control("play")).supported is False
    assert (await no_ps.notify("A", "B")).supported is False


@pytest.mark.asyncio
async def test_macos_backend_commands_and_missing_tools(tmp_path: Path) -> None:
    apps_dir = tmp_path / "Applications"
    bundle = apps_dir / "NotePad.app" / "Contents"
    bundle.mkdir(parents=True)
    (bundle / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleDisplayName": "Note Pad",
                "CFBundleIdentifier": "org.example.NotePad",
            }
        )
    )

    mac_state: dict[str, Any] = {"clipboard": "mac-clip", "level": 40, "muted": False}

    def handler(argv: Sequence[str], stdin_text: str | None) -> CommandResult:
        tool = argv[0]
        if tool == "pbpaste":
            return CommandResult(returncode=0, stdout=str(mac_state["clipboard"]))
        if tool == "pbcopy":
            mac_state["clipboard"] = stdin_text or ""
            return CommandResult(returncode=0)
        if tool == "osascript":
            joined = " ".join(argv)
            if "get volume settings" in joined:
                muted_s = "true" if mac_state["muted"] else "false"
                out = (
                    f"output volume:{mac_state['level']}, "
                    f"input volume:50, alert volume:100, output muted:{muted_s}"
                )
                return CommandResult(returncode=0, stdout=out)
            if "set volume output volume 55" in joined:
                mac_state["level"] = 55
            if "set volume output muted true" in joined:
                mac_state["muted"] = True
            return CommandResult(returncode=0)
        return CommandResult(returncode=0)

    runner = FakeCommandRunner(
        available_tools={"open", "pbpaste", "pbcopy", "osascript"},
        handler=handler,
    )
    backend = MacOSDesktopBackend(runner=runner, app_dirs=[apps_dir])

    listed = await backend.list_apps()
    assert listed.ok
    apps: list[DesktopApp] = listed.data["app_objects"]
    assert len(apps) == 1
    assert apps[0].app_id == "org.example.NotePad"
    assert apps[0].name == "Note Pad"

    opened = await backend.open_app(apps[0])
    assert opened.ok and opened.verified
    assert runner.calls[-1][0] == ("open", "-a", str(apps_dir / "NotePad.app"))

    url_res = await backend.open_url("https://example.net")
    assert url_res.ok and url_res.verified
    assert runner.calls[-1][0] == ("open", "https://example.net")

    cw = await backend.clipboard_write("mac-new")
    assert cw.ok and cw.verified

    vs = await backend.volume_set(55, True)
    assert vs.ok and vs.verified and vs.data["level"] == 55 and vs.data["muted"] is True

    mc = await backend.media_control("next")
    assert mc.ok and mc.verified
    assert runner.calls[-1][0][:3] == ("osascript", "-l", "JavaScript")

    nt = await backend.notify("Title", "Body")
    assert nt.ok and nt.verified
    assert runner.calls[-1][0][-2:] == ("Title", "Body")

    empty_mac = MacOSDesktopBackend(runner=FakeCommandRunner(available_tools=set()), app_dirs=[])
    assert (await empty_mac.open_app(apps[0])).supported is False
    assert (await empty_mac.clipboard_read()).supported is False
    assert (await empty_mac.volume_get()).supported is False
    assert (await empty_mac.notify("T", "B")).supported is False


class _FakeDesktopBackend:
    """In-memory DesktopBackend for testing all 9 MCP tools through McpHub."""

    def __init__(self) -> None:
        self.apps = _sample_apps()
        self.clipboard = "secret-token-xyz"
        self.volume = 35
        self.muted = False
        self.opened_apps: list[str] = []
        self.opened_urls: list[str] = []
        self.media_actions: list[str] = []
        self.notifications: list[tuple[str, str]] = []

    @property
    def platform_name(self) -> str:
        return "linux"

    async def capabilities_probe(self) -> BackendResult:
        return BackendResult(ok=True, supported=True, data={"platform": "linux"}, verified=True)

    async def list_apps(self) -> BackendResult:
        return BackendResult(
            ok=True,
            supported=True,
            data={"apps": [a.to_dict() for a in self.apps], "app_objects": self.apps},
            verified=True,
        )

    async def open_app(self, app: DesktopApp) -> BackendResult:
        self.opened_apps.append(app.app_id)
        return BackendResult(
            ok=True,
            supported=True,
            data={"app_id": app.app_id, "launcher": "fake"},
            message=f"Launched {app.name}",
            verified=True,
        )

    async def open_url(self, url: str) -> BackendResult:
        self.opened_urls.append(url)
        return BackendResult(
            ok=True,
            supported=True,
            data={"url": url, "launcher": "fake"},
            message=f"Opened {url}",
            verified=True,
        )

    async def clipboard_read(self) -> BackendResult:
        return BackendResult(
            ok=True,
            supported=True,
            data={"text": self.clipboard},
            verified=True,
        )

    async def clipboard_write(self, text: str) -> BackendResult:
        self.clipboard = text
        return BackendResult(
            ok=True,
            supported=True,
            data={"length": len(text), "readback_verified": True, "tool": "fake"},
            verified=True,
        )

    async def volume_get(self) -> BackendResult:
        return BackendResult(
            ok=True,
            supported=True,
            data={"level": self.volume, "muted": self.muted, "tool": "fake"},
            verified=True,
        )

    async def volume_set(
        self,
        level: int | None = None,
        mute: bool | None = None,
    ) -> BackendResult:
        if level is not None:
            self.volume = level
        if mute is not None:
            self.muted = mute
        return BackendResult(
            ok=True,
            supported=True,
            data={"level": self.volume, "muted": self.muted, "tool": "fake"},
            verified=True,
        )

    async def media_control(self, action: str) -> BackendResult:
        self.media_actions.append(action)
        return BackendResult(
            ok=True,
            supported=True,
            data={"action": action, "tool": "fake"},
            verified=True,
        )

    async def notify(self, title: str, body: str) -> BackendResult:
        self.notifications.append((title, body))
        return BackendResult(
            ok=True,
            supported=True,
            data={"title": title, "tool": "fake"},
            verified=True,
        )


def _make_hub(
    backend: _FakeDesktopBackend,
    *,
    permissions: Permissions | None = None,
) -> McpHub:
    cfg = HubConfig(
        builtins=BuiltInServersConfig(system=False, workspace=False, web=False, desktop=True),
        permissions=permissions or Permissions.permissive(),
    )
    return McpHub.from_config(
        cfg,
        builtin_factories={"desktop": lambda c: build_desktop_server(c, backend=backend)},
    )


@pytest.mark.asyncio
async def test_hub_desktop_tools_end_to_end() -> None:
    backend = _FakeDesktopBackend()
    ctx = ExecutionContext(session_id="sess-1")

    async with _make_hub(backend) as hub:
        tools = await hub.list_tools(server="desktop")
        assert {t.tool_name for t in tools} == {
            "desktop__list_apps",
            "desktop__open_app",
            "desktop__open_url",
            "desktop__clipboard_read",
            "desktop__clipboard_write",
            "desktop__volume_get",
            "desktop__volume_set",
            "desktop__media_control",
            "desktop__notify",
        }

        # 1. list_apps with query + limit
        listed = await hub.call_tool(
            "desktop__list_apps",
            {"query": "muzik", "limit": 5},
            context=ctx,
        )
        assert listed.status == "succeeded"
        assert listed.data["count"] == 1
        assert listed.data["apps"][0]["app_id"] == "org.example.MusicPlayer.desktop"

        # 2. open_app: ambiguous, not_found, resolved
        ambig = await hub.call_tool("desktop__open_app", {"app_name": "Editor"}, context=ctx)
        assert ambig.status == "needs_clarification"
        assert ambig.error_code == "ambiguous_app"
        assert len(ambig.options) >= 2

        missing = await hub.call_tool(
            "desktop__open_app",
            {"app_name": "NoSuchAppXYZ"},
            context=ctx,
        )
        assert missing.status == "failed"
        assert missing.error_code == "app_not_found"

        opened = await hub.call_tool("desktop__open_app", {"app_name": "muzik calar"}, context=ctx)
        assert opened.status == "succeeded"
        assert opened.effect_state == "verified"
        assert any(ev.verified for ev in opened.evidence)
        assert backend.opened_apps == ["org.example.MusicPlayer.desktop"]

        # 3. open_url: invalid scheme rejected before confirmation, valid requires confirmation
        for bad_url in ("file:///etc/passwd", "javascript:alert(1)", "https://x.com;rm -rf /"):
            bad_res = await hub.call_tool("desktop__open_url", {"url": bad_url}, context=ctx)
            assert bad_res.status == "failed"
            assert bad_res.error_code == "invalid_arguments"

        challenge = await hub.call_tool(
            "desktop__open_url",
            {"url": "https://example.com/guide"},
            context=ctx,
        )
        assert challenge.status == "confirmation_required"
        assert challenge.confirmation_id is not None

        confirmed = await hub.call_tool(
            "desktop__open_url",
            {"url": "https://example.com/guide"},
            context=ctx,
            confirmation_id=challenge.confirmation_id,
        )
        assert confirmed.status == "succeeded"
        assert confirmed.effect_state == "verified"
        assert any(ev.verified for ev in confirmed.evidence)
        assert backend.opened_urls == ["https://example.com/guide"]

        # 4 & 5. clipboard_read (bounded) and clipboard_write
        clip_r = await hub.call_tool("desktop__clipboard_read", {"max_chars": 6}, context=ctx)
        assert clip_r.status == "succeeded"
        assert clip_r.data["text"] == "secret"
        assert clip_r.data["truncated"] is True

        clip_w = await hub.call_tool(
            "desktop__clipboard_write",
            {"text": "hello world"},
            context=ctx,
        )
        assert clip_w.status == "succeeded"
        assert clip_w.effect_state == "verified"
        assert backend.clipboard == "hello world"

        # 6 & 7. volume_get and volume_set (verified with before/after)
        vg = await hub.call_tool("desktop__volume_get", {}, context=ctx)
        assert vg.status == "succeeded"
        assert vg.data["level"] == 35 and vg.data["muted"] is False

        vs_bad = await hub.call_tool("desktop__volume_set", {}, context=ctx)
        assert vs_bad.status == "failed"
        assert vs_bad.error_code == "invalid_arguments"

        vs = await hub.call_tool("desktop__volume_set", {"level": 60, "mute": True}, context=ctx)
        assert vs.status == "succeeded"
        assert vs.before == {"level": 35, "muted": False}
        assert vs.after == {"level": 60, "muted": True}
        assert vs.effect_state == "verified"
        assert any(ev.verified for ev in vs.evidence)

        # 8. media_control
        mc = await hub.call_tool("desktop__media_control", {"action": "play"}, context=ctx)
        assert mc.status == "succeeded"
        assert mc.effect_state == "verified"
        assert backend.media_actions == ["play"]

        # 9. notify
        nt = await hub.call_tool(
            "desktop__notify",
            {"title": "Reminder", "body": "Meeting in 5 minutes."},
            context=ctx,
        )
        assert nt.status == "succeeded"
        assert nt.effect_state == "verified"
        assert backend.notifications == [("Reminder", "Meeting in 5 minutes.")]


@pytest.mark.asyncio
async def test_hub_desktop_policy_enforcement() -> None:
    backend = _FakeDesktopBackend()
    restricted = Permissions(
        allow_write=True,
        allow_network=False,
        allow_private_data=False,
        allow_external_servers=False,
        max_risk="high",
    )

    async with _make_hub(backend, permissions=restricted) as hub:
        clip_r = await hub.call_tool("desktop__clipboard_read", {})
        assert clip_r.status == "unsupported"
        assert clip_r.error_code == "private_data_not_allowed"

        clip_w = await hub.call_tool("desktop__clipboard_write", {"text": "blocked"})
        assert clip_w.status == "unsupported"
        assert clip_w.error_code == "private_data_not_allowed"

        url_res = await hub.call_tool("desktop__open_url", {"url": "https://example.com"})
        assert url_res.status == "unsupported"
        assert url_res.error_code == "network_not_allowed"
        assert backend.opened_urls == []

    read_only = Permissions.read_only()
    async with _make_hub(backend, permissions=read_only) as hub:
        list_res = await hub.call_tool("desktop__list_apps", {})
        assert list_res.status == "succeeded"

        vol_res = await hub.call_tool("desktop__volume_set", {"level": 50})
        assert vol_res.status == "unsupported"
        assert vol_res.error_code == "write_not_allowed"
