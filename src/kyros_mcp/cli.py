"""Command-line interface and standalone stdio MCP server runner for kyros-mcp."""

from __future__ import annotations

import argparse
import asyncio
import codecs
import contextlib
import importlib.metadata
import json
import os
import platform
import signal
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from mcp.server.stdio import stdio_server

from kyros_mcp.core.audit import REDACTED, redact_secrets, redact_text
from kyros_mcp.core.contracts import ExecutionContext, ToolOutcome, is_finite_json_value
from kyros_mcp.core.specs import BuiltInServer
from kyros_mcp.hub.config import ExternalServerConfig, HubConfig
from kyros_mcp.hub.hub import McpHub, NamespaceCollisionError, RegisteredTool
from kyros_mcp.security.workspace_guard import ChangeLedger
from kyros_mcp.servers import BUILTIN_SERVER_NAMES, get_builtin_server_factory


class _AsyncStdinLines:
    """Daemon-thread-backed async UTF-8 line stream for clean signal/EOF shutdown."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._queue: asyncio.Queue[str | None] = asyncio.Queue()
        self._closed = False
        self._dup_fd: int | None = None
        try:
            fd = sys.stdin.fileno()
            self._dup_fd = os.dup(fd)
        except (AttributeError, OSError, ValueError):
            self._dup_fd = None
        self._thread = threading.Thread(
            target=self._reader_loop,
            name="kyros-mcp-stdio-stdin",
            daemon=True,
        )
        self._thread.start()

    def _enqueue(self, item: str | None) -> None:
        with contextlib.suppress(RuntimeError):
            self._loop.call_soon_threadsafe(self._queue.put_nowait, item)

    def _reader_loop(self) -> None:
        try:
            if self._dup_fd is not None:
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                buf = ""
                while not self._closed:
                    chunk = os.read(self._dup_fd, 65536)
                    if not chunk:
                        buf += decoder.decode(b"", final=True)
                        if buf:
                            self._enqueue(buf)
                        break
                    buf += decoder.decode(chunk, final=False)
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        self._enqueue(line + "\n")
            else:
                for line in sys.stdin:
                    if self._closed:
                        break
                    self._enqueue(line)
        except OSError:
            pass
        finally:
            self._enqueue(None)
            # Only close the dup fd after the reader thread has exited its read loop.
            if self._dup_fd is not None:
                fd_to_close = self._dup_fd
                self._dup_fd = None
                with contextlib.suppress(OSError):
                    os.close(fd_to_close)

    def close(self) -> None:
        """Signal EOF to async consumers without closing an fd under an active read."""
        if not self._closed:
            self._closed = True
            self._enqueue(None)

    def __aiter__(self) -> _AsyncStdinLines:
        return self

    async def __anext__(self) -> str:
        item = await self._queue.get()
        if item is None:
            raise StopAsyncIteration
        return item


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argparse parser for `kyros-mcp`."""
    shared_parser = argparse.ArgumentParser(add_help=False)
    shared_parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="Path to a kyros-mcp .toml or mcp_servers.json config file.",
    )
    shared_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output.",
    )

    parser = argparse.ArgumentParser(
        prog="kyros-mcp",
        description="Kyros MCP host, diagnostic CLI, and standalone stdio server runner.",
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Path to a kyros-mcp .toml or mcp_servers.json config file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    subparsers.add_parser(
        "doctor",
        parents=[shared_parser],
        help="Check Python/OS/MCP SDK versions, server health, and desktop backend status.",
    )

    list_parser = subparsers.add_parser(
        "list",
        parents=[shared_parser],
        help="Discover and print tools across all configured built-in and external servers.",
    )
    list_parser.add_argument(
        "--format",
        choices=["table", "openai", "anthropic", "json"],
        default=None,
        help="Output format (default: table, or json when --json is set).",
    )
    list_parser.add_argument(
        "--server",
        default=None,
        metavar="NAME",
        help="Optional server name filter.",
    )

    call_parser = subparsers.add_parser(
        "call",
        parents=[shared_parser],
        help="Execute a canonical <server>__<tool> call through McpHub.",
    )
    call_parser.add_argument("tool_name", help="Canonical tool name (<server>__<tool>).")
    call_parser.add_argument(
        "--args",
        default=None,
        metavar="JSON",
        help="JSON object of arguments for the tool (default: '{}').",
    )
    call_parser.add_argument(
        "--confirm",
        action="store_true",
        default=False,
        help="Complete the one-time confirmation_id flow if confirmation is required.",
    )
    call_parser.add_argument(
        "--session",
        default=None,
        metavar="ID",
        help="Explicit ExecutionContext session_id.",
    )
    call_parser.add_argument(
        "--workspace",
        default=None,
        metavar="PATH",
        help="Workspace root directory override.",
    )
    call_parser.add_argument(
        "--writable",
        action="store_true",
        default=False,
        help="Enable write permissions (permissions.allow_write=True).",
    )
    call_parser.add_argument(
        "--allow-private-data",
        action="store_true",
        default=False,
        help="Allow tools accessing private local data (permissions.allow_private_data=True).",
    )
    call_parser.add_argument(
        "--ledger-file",
        default=None,
        metavar="PATH",
        help="Optional JSON file path to persist workspace change records across CLI calls.",
    )

    serve_parser = subparsers.add_parser(
        "serve",
        parents=[shared_parser],
        help="Run a built-in server as a standalone MCP stdio server.",
    )
    serve_parser.add_argument(
        "server",
        choices=list(BUILTIN_SERVER_NAMES),
        help="Built-in MCP server to expose over stdio.",
    )
    serve_parser.add_argument(
        "--workspace",
        default=None,
        metavar="PATH",
        help="Workspace root directory override.",
    )
    serve_parser.add_argument(
        "--writable",
        action="store_true",
        default=False,
        help="Enable write permissions (permissions.allow_write=True).",
    )

    return parser


def _get_mcp_sdk_version() -> str:
    try:
        return importlib.metadata.version("mcp")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _load_hub_config(
    config_path: str | None,
    *,
    workspace: str | None = None,
    writable: bool = False,
    allow_private_data: bool = False,
) -> HubConfig:
    config = HubConfig.from_file(config_path) if config_path is not None else HubConfig()
    updates: dict[str, Any] = {}
    if workspace is not None:
        updates["workspace_root"] = Path(workspace)
    perm_updates: dict[str, Any] = {}
    if writable:
        perm_updates["allow_write"] = True
    if allow_private_data:
        perm_updates["allow_private_data"] = True
    if perm_updates:
        updates["permissions"] = config.permissions.model_copy(update=perm_updates)
    if updates:
        config = config.model_copy(update=updates)
    return config


def _build_hub_gracefully(
    config: HubConfig,
    *,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> tuple[McpHub, dict[str, str]]:
    """Build an McpHub while isolating unavailable or unimplemented built-in servers."""
    resolved_factories: dict[str, Callable[[HubConfig], BuiltInServer]] = {}
    unavailable: dict[str, str] = {}

    for name in config.builtins.enabled_names():
        try:
            factory = (
                builtin_factories[name]
                if builtin_factories is not None and name in builtin_factories
                else get_builtin_server_factory(name)
            )
            resolved_factories[name] = factory
        except (NotImplementedError, ImportError, RuntimeError, ValueError) as exc:
            unavailable[name] = redact_text(f"{type(exc).__name__}: {exc}")

    if not unavailable:
        try:
            hub = McpHub.from_config(config, builtin_factories=resolved_factories)
            return hub, unavailable
        except Exception:
            # Fall back to per-server registration so one broken server does not block others.
            pass

    hub = McpHub(config)
    for name, factory in resolved_factories.items():
        try:
            server = factory(config)
            hub.register_builtin(server)
        except Exception as exc:
            unavailable[name] = redact_text(f"{type(exc).__name__}: {exc}")

    for ext_name, ext_cfg in config.external_servers.items():
        if ext_cfg.enabled:
            hub.register_external(ext_name, ext_cfg)

    return hub, unavailable


def _redact_external_config_summary(cfg: ExternalServerConfig) -> dict[str, Any]:
    """Summarize an external server configuration without leaking env/header secrets."""
    summary: dict[str, Any] = {
        "transport": cfg.transport,
        "enabled": cfg.enabled,
        "risk": cfg.risk,
        "allow_write": cfg.allow_write,
        "allow_network": cfg.allow_network,
        "private_data": cfg.private_data,
        "requires_confirmation": cfg.requires_confirmation,
    }
    if cfg.transport == "stdio":
        summary["command"] = cfg.command
        summary["args"] = [redact_text(arg) for arg in cfg.args]
        summary["cwd"] = cfg.cwd
        summary["env_keys"] = sorted(cfg.env.keys())
        if cfg.env:
            summary["env"] = {key: REDACTED for key in sorted(cfg.env.keys())}
    else:
        summary["url"] = redact_text(cfg.url) if cfg.url is not None else None
        summary["header_keys"] = sorted(cfg.headers.keys())
        if cfg.headers:
            summary["headers"] = {key: REDACTED for key in sorted(cfg.headers.keys())}
    return summary


async def _probe_desktop_backend(config: HubConfig) -> dict[str, Any]:
    """Check optional desktop backend availability without failing if desktop is absent."""
    if not config.builtins.desktop:
        return {
            "enabled": False,
            "available": False,
            "reason": "disabled_in_config",
        }

    try:
        from kyros_mcp.backends import create_desktop_backend
    except Exception as exc:
        return {
            "enabled": True,
            "available": False,
            "error": redact_text(f"{type(exc).__name__}: {exc}"),
        }

    try:
        backend = create_desktop_backend()
        probe = await backend.capabilities_probe()
        data = redact_secrets(probe.data)
        return {
            "enabled": True,
            "available": bool(probe.ok and probe.supported),
            "supported": probe.supported,
            "platform": backend.platform_name,
            "message": redact_text(probe.message),
            "error_code": probe.error_code,
            "capabilities": data if isinstance(data, dict) else {},
        }
    except Exception as exc:
        return {
            "enabled": True,
            "available": False,
            "error": redact_text(f"{type(exc).__name__}: {exc}"),
        }


def _print_json(payload: Any, *, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    sanitized = redact_secrets(payload)
    target.write(json.dumps(sanitized, indent=2, ensure_ascii=False) + "\n")
    target.flush()


def _print_error(message: str, *, as_json: bool, error_code: str = "cli_error") -> None:
    safe_message = redact_text(message)
    if as_json:
        _print_json({"ok": False, "error_code": error_code, "message": safe_message})
    else:
        sys.stderr.write(f"error: {safe_message}\n")
        sys.stderr.flush()


def _format_doctor_table(report: Mapping[str, Any]) -> str:
    py_info = report["python"]
    plat_info = report["platform"]
    sdk_info = report["mcp_sdk"]
    cfg_info = report["config"]
    desktop_info = report["desktop_backend"]
    hub_info = report["hub"]
    servers: Mapping[str, Mapping[str, Any]] = hub_info.get("servers", {})
    unavailable: Mapping[str, str] = report.get("unavailable_builtins", {})

    lines = [
        "kyros-mcp doctor",
        f"  Python      : {py_info['version']} ({py_info['implementation']})",
        f"  Platform    : {plat_info['system']} {plat_info['release']} ({plat_info['machine']})",
        f"  MCP SDK     : {sdk_info['version']}",
        f"  Config      : {cfg_info['source']}",
        f"  Workspace   : {cfg_info['workspace_root'] or '(not set)'}",
        f"  Hub Healthy : {report['healthy']}",
    ]

    if desktop_info.get("enabled"):
        lines.append(
            f"  Desktop     : available={desktop_info.get('available')} "
            f"(platform={desktop_info.get('platform', 'unknown')})"
        )
    else:
        lines.append("  Desktop     : disabled")

    lines.append("")
    if servers or unavailable:
        headers = ("SERVER", "KIND", "TRANSPORT", "CONNECTED", "TOOLS", "ERROR")
        rows: list[tuple[str, str, str, str, str, str]] = []
        for name, item in servers.items():
            kind = "external" if item.get("is_external") else "builtin"
            err = str(item.get("last_error") or "-")
            rows.append(
                (
                    name,
                    kind,
                    str(item.get("transport", "-")),
                    "yes" if item.get("connected") else "no",
                    str(item.get("tool_count", 0)),
                    err,
                )
            )
        for name, reason in unavailable.items():
            rows.append((name, "builtin", "-", "no", "0", reason))

        widths = [
            max(len(headers[i]), *(len(row[i]) for row in rows))
            for i in range(len(headers))
        ]
        fmt_row = "  ".join(f"{{:<{w}}}" for w in widths)
        lines.append(fmt_row.format(*headers))
        lines.append(fmt_row.format(*("-" * w for w in widths)))
        for row in rows:
            lines.append(fmt_row.format(*row))
    else:
        lines.append("No servers configured.")

    if report.get("catalog_error"):
        lines.append(f"\nCatalog error: {report['catalog_error']}")

    return "\n".join(lines)


def _format_tools_table(tools: Sequence[RegisteredTool]) -> str:
    if not tools:
        return "(no tools discovered)"

    headers = ("TOOL", "SERVER", "ACCESS", "RISK", "CONFIRM", "DESCRIPTION")
    rows: list[tuple[str, str, str, str, str, str]] = []
    for tool in tools:
        desc = tool.description.replace("\n", " ").strip()
        if len(desc) > 72:
            desc = desc[:69] + "..."
        rows.append(
            (
                tool.tool_name,
                tool.server_name,
                tool.metadata.access,
                tool.metadata.risk,
                "yes" if tool.metadata.requires_confirmation else "no",
                desc,
            )
        )

    widths = [
        max(len(headers[i]), *(len(row[i]) for row in rows))
        for i in range(len(headers))
    ]
    fmt_row = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [
        fmt_row.format(*headers),
        fmt_row.format(*("-" * w for w in widths)),
        *(fmt_row.format(*row) for row in rows),
    ]
    return "\n".join(lines)


async def _run_doctor(
    config: HubConfig,
    *,
    config_source: str | None,
    as_json: bool,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> int:
    hub, unavailable_builtins = _build_hub_gracefully(
        config,
        builtin_factories=builtin_factories,
    )
    desktop_backend = await _probe_desktop_backend(config)

    catalog_error: str | None = None
    async with hub:
        try:
            await hub.list_tools()
        except Exception as exc:
            catalog_error = redact_text(f"{type(exc).__name__}: {exc}")
        hub_health = await hub.health()
        hub_status = await hub.status()

    ext_summary = {
        name: _redact_external_config_summary(cfg)
        for name, cfg in config.external_servers.items()
    }
    healthy = bool(hub_status.get("healthy", False)) and catalog_error is None

    report: dict[str, Any] = {
        "healthy": healthy,
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
        },
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "platform": platform.platform(),
        },
        "mcp_sdk": {
            "version": _get_mcp_sdk_version(),
        },
        "config": {
            "source": config_source or "default",
            "workspace_root": str(config.workspace_root) if config.workspace_root else None,
            "builtins_enabled": list(config.builtins.enabled_names()),
            "permissions": config.permissions.model_dump(mode="json"),
            "external_servers": ext_summary,
        },
        "desktop_backend": desktop_backend,
        "unavailable_builtins": unavailable_builtins,
        "catalog_error": catalog_error,
        "hub": {
            **hub_status,
            "health": {name: item.model_dump(mode="json") for name, item in hub_health.items()},
        },
    }
    redacted_report = redact_secrets(report)
    if as_json:
        _print_json(redacted_report)
    else:
        assert isinstance(redacted_report, dict)
        sys.stdout.write(_format_doctor_table(redacted_report) + "\n")
        sys.stdout.flush()
    return 0 if healthy else 1


async def _run_list(
    config: HubConfig,
    *,
    fmt: str,
    server_filter: str | None,
    as_json: bool,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> int:
    hub, _unavailable = _build_hub_gracefully(config, builtin_factories=builtin_factories)
    try:
        async with hub:
            if fmt == "openai":
                _print_json(await hub.list_openai_tools(server=server_filter))
                return 0
            if fmt == "anthropic":
                _print_json(await hub.list_anthropic_tools(server=server_filter))
                return 0
            tools = await hub.list_tools(server=server_filter)
            if fmt == "json":
                payload = [
                    {
                        "tool_name": tool.tool_name,
                        "server_name": tool.server_name,
                        "remote_name": tool.remote_name,
                        "description": tool.description,
                        "access": tool.metadata.access,
                        "risk": tool.metadata.risk,
                        "requires_confirmation": tool.metadata.requires_confirmation,
                        "network": tool.metadata.network,
                        "private_data": tool.metadata.private_data,
                        "side_effect": tool.metadata.side_effect,
                        "is_external": tool.is_external,
                        "input_schema": tool.input_schema,
                    }
                    for tool in tools
                ]
                _print_json(payload)
                return 0

            sys.stdout.write(_format_tools_table(tools) + "\n")
            sys.stdout.flush()
            return 0
    except NamespaceCollisionError as exc:
        _print_error(str(exc), as_json=as_json or fmt != "table", error_code="namespace_collision")
        return 1


def _parse_call_arguments(raw_args: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw_args is None:
        return {}, None
    try:
        parsed = json.loads(raw_args)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON for --args: {exc.msg}"
    if not isinstance(parsed, dict) or not is_finite_json_value(parsed):
        return None, "--args must be a finite JSON object"
    return parsed, None


async def _run_call(
    config: HubConfig,
    *,
    tool_name: str,
    raw_args: str | None,
    confirm: bool,
    session_id: str | None,
    ledger_file: str | None = None,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> int:
    parsed_args, args_error = _parse_call_arguments(raw_args)
    if args_error is not None or parsed_args is None:
        invalid_outcome = ToolOutcome(
            status="failed",
            tool_name=tool_name,
            error_code="invalid_arguments",
            retryable=False,
            message=args_error or "Invalid arguments.",
        )
        _print_json(invalid_outcome.wire_projection())
        return 2

    try:
        ctx = (
            ExecutionContext(session_id=session_id, caller="kyros-mcp-cli")
            if session_id is not None
            else ExecutionContext(caller="kyros-mcp-cli")
        )
    except Exception as exc:
        invalid_ctx = ToolOutcome(
            status="failed",
            tool_name=tool_name,
            error_code="invalid_context",
            retryable=False,
            message=f"Invalid execution context: {exc}",
        )
        _print_json(invalid_ctx.wire_projection())
        return 2

    effective_factories = dict(builtin_factories) if builtin_factories is not None else None
    if ledger_file is not None:
        if effective_factories is None:
            effective_factories = {}
        if "workspace" not in effective_factories:
            from kyros_mcp.servers.workspace import build_workspace_server

            ledger_path = Path(ledger_file)
            effective_factories["workspace"] = lambda cfg: build_workspace_server(
                cfg,
                ledger=ChangeLedger(storage_path=ledger_path),
            )

    hub, _unavailable = _build_hub_gracefully(config, builtin_factories=effective_factories)
    async with hub:
        outcome = await hub.call_tool(tool_name, parsed_args, context=ctx)
        if (
            outcome.status == "confirmation_required"
            and confirm
            and outcome.confirmation_id is not None
        ):
            confirmed_args = (
                outcome.pending_arguments if outcome.pending_arguments is not None else parsed_args
            )
            outcome = await hub.call_tool(
                tool_name,
                confirmed_args,
                context=ctx,
                confirmation_id=outcome.confirmation_id,
            )

    _print_json(outcome.wire_projection())
    return 0 if outcome.status == "succeeded" else 1


async def _serve_builtin_stdio(server: BuiltInServer) -> int:
    """Run *server* over MCP stdio until EOF, SIGINT, or SIGTERM."""
    mcp_server = server.build_mcp_server()
    loop = asyncio.get_running_loop()
    async_stdin = _AsyncStdinLines(loop)
    registered_signals: list[signal.Signals] = []

    def _on_shutdown_signal() -> None:
        async_stdin.close()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, _on_shutdown_signal)
            registered_signals.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass

    try:
        async with stdio_server(stdin=cast(Any, async_stdin)) as (read_stream, write_stream):
            await mcp_server.run(
                read_stream,
                write_stream,
                mcp_server.create_initialization_options(),
            )
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        async_stdin.close()
        for sig in registered_signals:
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(sig)
    return 0


def _run_serve(
    config: HubConfig,
    *,
    server_name: str,
    as_json: bool,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> int:
    try:
        factory = (
            builtin_factories[server_name]
            if builtin_factories is not None and server_name in builtin_factories
            else get_builtin_server_factory(server_name)
        )
        server = factory(config)
    except Exception as exc:
        _print_error(
            f"Unable to initialize built-in server {server_name!r}: {exc}",
            as_json=as_json,
            error_code="server_unavailable",
        )
        return 1

    try:
        return asyncio.run(_serve_builtin_stdio(server))
    except KeyboardInterrupt:
        return 0


def main(
    argv: list[str] | None = None,
    *,
    builtin_factories: Mapping[str, Callable[[HubConfig], BuiltInServer]] | None = None,
) -> int:
    """Entry point for the `kyros-mcp` CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    config_path: str | None = getattr(args, "config", None)
    as_json = bool(getattr(args, "json", False))
    workspace: str | None = getattr(args, "workspace", None)
    writable = bool(getattr(args, "writable", False))
    allow_private_data = bool(getattr(args, "allow_private_data", False)) or (
        args.command == "call" and workspace is not None
    )

    try:
        config = _load_hub_config(
            config_path,
            workspace=workspace,
            writable=writable,
            allow_private_data=allow_private_data,
        )
    except Exception as exc:
        _print_error(
            f"Failed to load config: {exc}",
            as_json=as_json,
            error_code="invalid_config",
        )
        return 2

    if args.command == "doctor":
        return asyncio.run(
            _run_doctor(
                config,
                config_source=config_path,
                as_json=as_json,
                builtin_factories=builtin_factories,
            )
        )

    if args.command == "list":
        fmt = args.format if args.format is not None else ("json" if as_json else "table")
        return asyncio.run(
            _run_list(
                config,
                fmt=fmt,
                server_filter=args.server,
                as_json=as_json,
                builtin_factories=builtin_factories,
            )
        )

    if args.command == "call":
        return asyncio.run(
            _run_call(
                config,
                tool_name=args.tool_name,
                raw_args=args.args,
                confirm=bool(args.confirm),
                session_id=args.session,
                ledger_file=args.ledger_file,
                builtin_factories=builtin_factories,
            )
        )

    if args.command == "serve":
        return _run_serve(
            config,
            server_name=args.server,
            as_json=as_json,
            builtin_factories=builtin_factories,
        )

    _print_error(f"Unknown command: {args.command}", as_json=as_json)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
