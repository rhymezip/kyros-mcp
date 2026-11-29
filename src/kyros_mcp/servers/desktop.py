"""Built-in Desktop MCP server (`desktop__*` tools) over the cross-platform backend layer."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from kyros_mcp.backends import (
    BackendResult,
    DesktopApp,
    DesktopBackend,
    create_desktop_backend,
    fold_text,
    match_app,
    validate_http_url,
)
from kyros_mcp.core import (
    BuiltInServer,
    Evidence,
    ExecutionContext,
    ToolOutcome,
    Uncertainty,
    is_effectful_side_effect,
)
from kyros_mcp.core.contracts import SideEffectKind
from kyros_mcp.hub.config import HubConfig


class ListAppsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str | None = Field(default=None, max_length=120)
    limit: int = Field(default=50, ge=1, le=200)


class OpenAppArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    app_name: str = Field(min_length=1, max_length=160)


class OpenUrlArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        valid, cleaned, reason = validate_http_url(value)
        if not valid:
            raise ValueError(reason)
        return cleaned


class ClipboardReadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_chars: int = Field(default=4096, ge=1, le=32768)


class ClipboardWriteArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=0, max_length=32768)


class VolumeGetArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class VolumeSetArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: int | None = Field(default=None, ge=0, le=100)
    mute: bool | None = None

    @model_validator(mode="after")
    def _require_at_least_one(self) -> VolumeSetArgs:
        if self.level is None and self.mute is None:
            raise ValueError("At least one of 'level' or 'mute' must be provided.")
        return self


class MediaControlArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["play", "pause", "stop", "next", "previous"]


class NotifyArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=500)


def _extract_apps(result: BackendResult) -> list[DesktopApp]:
    raw_objects = result.data.get("app_objects")
    if isinstance(raw_objects, list) and all(isinstance(x, DesktopApp) for x in raw_objects):
        return list(raw_objects)

    raw_dicts = result.data.get("apps")
    apps: list[DesktopApp] = []
    if isinstance(raw_dicts, list):
        for item in raw_dicts:
            if isinstance(item, DesktopApp):
                apps.append(item)
            elif isinstance(item, dict):
                aliases_raw = item.get("aliases", ())
                aliases = (
                    tuple(str(a) for a in aliases_raw)
                    if isinstance(aliases_raw, (list, tuple))
                    else ()
                )
                apps.append(
                    DesktopApp(
                        app_id=str(item.get("app_id", "")),
                        name=str(item.get("name", "")),
                        aliases=aliases,
                        executable=str(item.get("executable", "")),
                        platform=str(item.get("platform", "")),
                    )
                )
    return apps


def _backend_failure_outcome(
    tool_name: str,
    res: BackendResult,
    *,
    side_effect: SideEffectKind,
) -> ToolOutcome:
    effectful = is_effectful_side_effect(side_effect)
    if not res.supported:
        return ToolOutcome(
            status="unsupported",
            tool_name=tool_name,
            error_code=res.error_code or "unsupported",
            effect_state="none" if effectful else None,
            message=res.message or "Operation is not supported on this host.",
        )
    return ToolOutcome(
        status="failed",
        tool_name=tool_name,
        error_code=res.error_code or "backend_error",
        effect_state="failed" if effectful else None,
        message=res.message or "Desktop backend operation failed.",
    )


def _unverified_effect_outcome(
    tool_name: str,
    *,
    data: dict[str, Any],
    message: str,
) -> ToolOutcome:
    return ToolOutcome(
        status="partial",
        tool_name=tool_name,
        data=data,
        error_code="verification_unconfirmed",
        effect_state="unknown",
        message=message,
        uncertainty=Uncertainty(
            kind="unverified",
            reason="Backend completed without verifiable confirmation.",
            effect_state="unknown",
        ),
    )


def build_desktop_server(
    config: HubConfig,
    *,
    backend: DesktopBackend | None = None,
) -> BuiltInServer:
    """Construct the built-in `desktop` MCP server with 9 cross-platform tools."""
    _ = config
    active_backend: DesktopBackend = backend if backend is not None else create_desktop_backend()
    server = BuiltInServer(
        "desktop",
        version="0.1.0",
        description=(
            "Cross-platform desktop applications, URLs, clipboard, audio, and notifications."
        ),
    )
    source_tag = f"desktop:{active_backend.platform_name}"

    @server.tool(
        "list_apps",
        description="List installed desktop applications (optionally filtered by query).",
        input_model=ListAppsArgs,
        access="read",
        risk="low",
        side_effect="none",
    )
    async def list_apps(args: ListAppsArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.list_apps()
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__list_apps", res, side_effect="none")

        apps = _extract_apps(res)
        if args.query is not None and args.query.strip():
            folded_query = fold_text(args.query)
            filtered: list[DesktopApp] = []
            for app in apps:
                haystacks = (app.name, app.app_id, *app.aliases)
                if folded_query and any(folded_query in fold_text(h) for h in haystacks):
                    filtered.append(app)
            if not filtered:
                fuzzy = match_app(args.query, apps, min_score=0.55, max_candidates=args.limit)
                filtered = [cand.app for cand in fuzzy.candidates]
            apps = filtered

        total = len(apps)
        sliced = apps[: args.limit]
        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__list_apps",
            data={
                "platform": active_backend.platform_name,
                "apps": [app.to_dict() for app in sliced],
                "count": len(sliced),
                "total": total,
                "truncated": total > len(sliced),
            },
            message=f"Found {total} desktop application(s) on {active_backend.platform_name}.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="observation",
                    data={"total": total, "returned": len(sliced)},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "open_app",
        description="Resolve an installed desktop application by name and launch it.",
        input_model=OpenAppArgs,
        access="write",
        risk="medium",
        side_effect="system",
    )
    async def open_app(args: OpenAppArgs, _ctx: ExecutionContext) -> ToolOutcome:
        list_res = await active_backend.list_apps()
        if not list_res.supported or not list_res.ok:
            return _backend_failure_outcome("desktop__open_app", list_res, side_effect="system")

        apps = _extract_apps(list_res)
        match = match_app(args.app_name, apps)

        if match.status == "not_found":
            return ToolOutcome(
                status="failed",
                tool_name="desktop__open_app",
                error_code="app_not_found",
                effect_state="failed",
                data={"query": args.app_name, "platform": active_backend.platform_name},
                message=f"No installed application matched {args.app_name!r}.",
            )

        if match.status == "ambiguous":
            options = [
                {
                    "app_id": cand.app.app_id,
                    "name": cand.app.name,
                    "score": cand.score,
                    "reason": cand.reason,
                }
                for cand in match.candidates
            ]
            return ToolOutcome(
                status="needs_clarification",
                tool_name="desktop__open_app",
                error_code="ambiguous_app",
                effect_state="none",
                options=options,
                data={
                    "query": args.app_name,
                    "platform": active_backend.platform_name,
                    "candidates": options,
                },
                message=f"Multiple applications matched {args.app_name!r}; please clarify.",
            )

        selected = match.selected
        assert selected is not None
        open_res = await active_backend.open_app(selected)
        if not open_res.supported or not open_res.ok:
            return _backend_failure_outcome("desktop__open_app", open_res, side_effect="system")

        payload = {
            "platform": active_backend.platform_name,
            "app": selected.to_dict(),
            "match_score": match.score,
            "launcher": open_res.data.get("launcher"),
        }
        if not open_res.verified:
            return _unverified_effect_outcome(
                "desktop__open_app",
                data=payload,
                message=(
                    f"Launch requested for {selected.name}, but verification was not confirmed."
                ),
            )

        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__open_app",
            data=payload,
            after={"launched_app_id": selected.app_id, "launched_name": selected.name},
            effect_state="verified",
            message=open_res.message or f"Launched {selected.name}.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="command",
                    reference=selected.app_id,
                    data={"name": selected.name, "launcher": open_res.data.get("launcher")},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "open_url",
        description="Open a validated http/https URL in the system default browser.",
        input_model=OpenUrlArgs,
        access="write",
        risk="medium",
        network=True,
        requires_confirmation=True,
        side_effect="external",
    )
    async def open_url(args: OpenUrlArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.open_url(args.url)
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__open_url", res, side_effect="external")

        payload = {
            "platform": active_backend.platform_name,
            "url": res.data.get("url", args.url),
            "launcher": res.data.get("launcher"),
        }
        if not res.verified:
            return _unverified_effect_outcome(
                "desktop__open_url",
                data=payload,
                message=f"URL open requested for {args.url}, but verification was not confirmed.",
            )

        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__open_url",
            data=payload,
            after={"opened_url": payload["url"]},
            effect_state="verified",
            message=res.message or f"Opened {args.url}.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="network",
                    reference=str(payload["url"]),
                    data={"launcher": payload["launcher"]},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "clipboard_read",
        description="Read text from the system clipboard (bounded length, private data).",
        input_model=ClipboardReadArgs,
        access="read",
        risk="medium",
        private_data=True,
        side_effect="none",
    )
    async def clipboard_read(args: ClipboardReadArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.clipboard_read()
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__clipboard_read", res, side_effect="none")

        raw_text = str(res.data.get("text", ""))
        truncated = len(raw_text) > args.max_chars
        bounded = raw_text[: args.max_chars]
        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__clipboard_read",
            data={
                "platform": active_backend.platform_name,
                "text": bounded,
                "length": len(raw_text),
                "returned_length": len(bounded),
                "truncated": truncated,
            },
            message=f"Read {len(bounded)} character(s) from clipboard.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="observation",
                    data={"length": len(raw_text), "truncated": truncated},
                    verified=bool(res.verified),
                )
            ],
        )

    @server.tool(
        "clipboard_write",
        description="Write bounded text to the system clipboard and verify.",
        input_model=ClipboardWriteArgs,
        access="write",
        risk="medium",
        private_data=True,
        side_effect="local",
    )
    async def clipboard_write(args: ClipboardWriteArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.clipboard_write(args.text)
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__clipboard_write", res, side_effect="local")

        payload = {
            "platform": active_backend.platform_name,
            "length": len(args.text),
            "readback_verified": bool(res.data.get("readback_verified", False)),
            "tool": res.data.get("tool"),
        }
        if not res.verified:
            return _unverified_effect_outcome(
                "desktop__clipboard_write",
                data=payload,
                message="Clipboard write completed without verification.",
            )

        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__clipboard_write",
            data=payload,
            after={"clipboard_length": len(args.text)},
            effect_state="verified",
            message=f"Wrote {len(args.text)} character(s) to clipboard.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="command",
                    data={
                        "length": len(args.text),
                        "readback_verified": payload["readback_verified"],
                    },
                    verified=True,
                )
            ],
        )

    @server.tool(
        "volume_get",
        description="Get the current system audio output volume percentage and mute state.",
        input_model=VolumeGetArgs,
        access="read",
        risk="low",
        side_effect="none",
    )
    async def volume_get(_args: VolumeGetArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.volume_get()
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__volume_get", res, side_effect="none")

        level = res.data.get("level")
        muted = res.data.get("muted")
        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__volume_get",
            data={
                "platform": active_backend.platform_name,
                "level": level,
                "muted": muted,
                "tool": res.data.get("tool"),
            },
            message=res.message or f"Volume is {level}% ({'muted' if muted else 'unmuted'}).",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="measurement",
                    data={"level": level, "muted": muted},
                    verified=bool(res.verified),
                )
            ],
        )

    @server.tool(
        "volume_set",
        description="Set system audio output volume level (0-100) and/or mute state with readback.",
        input_model=VolumeSetArgs,
        access="write",
        risk="low",
        side_effect="system",
    )
    async def volume_set(args: VolumeSetArgs, _ctx: ExecutionContext) -> ToolOutcome:
        before_state: dict[str, Any] | None = None
        before_res = await active_backend.volume_get()
        if before_res.supported and before_res.ok:
            before_state = {
                "level": before_res.data.get("level"),
                "muted": before_res.data.get("muted"),
            }

        res = await active_backend.volume_set(args.level, args.mute)
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__volume_set", res, side_effect="system")

        after_state = {
            "level": res.data.get("level"),
            "muted": res.data.get("muted"),
        }
        payload = {
            "platform": active_backend.platform_name,
            **after_state,
            "tool": res.data.get("tool"),
        }
        if not res.verified:
            return _unverified_effect_outcome(
                "desktop__volume_set",
                data=payload,
                message="Volume command executed, but readback verification was not confirmed.",
            )

        state_label = "muted" if after_state["muted"] else "unmuted"
        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__volume_set",
            before=before_state,
            after=after_state,
            data=payload,
            effect_state="verified",
            message=res.message or f"Volume set to {after_state['level']}% ({state_label}).",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="measurement",
                    data=after_state,
                    verified=True,
                )
            ],
        )

    @server.tool(
        "media_control",
        description="Control active desktop media playback (play, pause, stop, next, previous).",
        input_model=MediaControlArgs,
        access="write",
        risk="low",
        side_effect="system",
    )
    async def media_control(args: MediaControlArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.media_control(args.action)
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__media_control", res, side_effect="system")

        payload = {
            "platform": active_backend.platform_name,
            "action": args.action,
            "tool": res.data.get("tool"),
        }
        if not res.verified:
            return _unverified_effect_outcome(
                "desktop__media_control",
                data=payload,
                message=f"Media action {args.action!r} dispatched without verification.",
            )

        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__media_control",
            data=payload,
            after={"action": args.action},
            effect_state="verified",
            message=res.message or f"Media action {args.action!r} executed.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="command",
                    reference=args.action,
                    data={"tool": payload["tool"]},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "notify",
        description="Send a desktop notification with a bounded title and body.",
        input_model=NotifyArgs,
        access="write",
        risk="low",
        side_effect="local",
    )
    async def notify(args: NotifyArgs, _ctx: ExecutionContext) -> ToolOutcome:
        res = await active_backend.notify(args.title, args.body)
        if not res.supported or not res.ok:
            return _backend_failure_outcome("desktop__notify", res, side_effect="local")

        payload = {
            "platform": active_backend.platform_name,
            "title": args.title,
            "tool": res.data.get("tool"),
        }
        if not res.verified:
            return _unverified_effect_outcome(
                "desktop__notify",
                data=payload,
                message="Notification dispatched without verification.",
            )

        return ToolOutcome(
            status="succeeded",
            tool_name="desktop__notify",
            data=payload,
            after={"notified_title": args.title},
            effect_state="verified",
            message=res.message or "Desktop notification sent.",
            evidence=[
                Evidence(
                    source=source_tag,
                    kind="command",
                    data={"title": args.title, "tool": payload["tool"]},
                    verified=True,
                )
            ],
        )

    return server


__all__ = [
    "ClipboardReadArgs",
    "ClipboardWriteArgs",
    "ListAppsArgs",
    "MediaControlArgs",
    "NotifyArgs",
    "OpenAppArgs",
    "OpenUrlArgs",
    "VolumeGetArgs",
    "VolumeSetArgs",
    "build_desktop_server",
]
