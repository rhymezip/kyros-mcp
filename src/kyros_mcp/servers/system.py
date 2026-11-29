"""Cross-platform System MCP Server (`system__*`) for kyros-mcp."""

from __future__ import annotations

import asyncio
import math
import platform
import socket
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import psutil  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field

from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome
from kyros_mcp.hub.config import HubConfig

_BYTES_PER_MB = 1024 * 1024
_BYTES_PER_GB = 1024 * 1024 * 1024
_MAX_PROCESS_NAME_LEN = 200


class GetTimeInput(BaseModel):
    """Input arguments for `system__get_time`."""

    model_config = ConfigDict(extra="forbid")

    tz: str | None = Field(
        default=None,
        max_length=128,
        description=(
            "Optional IANA timezone name (e.g. 'UTC', 'America/New_York', 'Europe/Istanbul'). "
            "Defaults to the local system timezone."
        ),
    )


class GetInfoInput(BaseModel):
    """Input arguments for `system__get_info`."""

    model_config = ConfigDict(extra="forbid")


class GetCpuMemoryInput(BaseModel):
    """Input arguments for `system__get_cpu_memory`."""

    model_config = ConfigDict(extra="forbid")

    sample_interval_seconds: float = Field(
        default=0.0,
        ge=0.0,
        le=0.1,
        description=(
            "Optional CPU sampling interval in seconds (0.0 for non-blocking snapshot, max 0.1)."
        ),
    )


class GetDiskUsageInput(BaseModel):
    """Input arguments for `system__get_disk_usage`."""

    model_config = ConfigDict(extra="forbid")

    path: str | None = Field(
        default=None,
        max_length=1024,
        description=(
            "Optional filesystem path to inspect. "
            "Defaults to configured workspace root or current working directory."
        ),
    )
    include_partitions: bool = Field(
        default=True,
        description="Whether to include a bounded summary of accessible mounted partitions.",
    )
    max_partitions: int = Field(
        default=20,
        ge=1,
        le=50,
        description="Maximum number of accessible partitions to return.",
    )


class GetBatteryInput(BaseModel):
    """Input arguments for `system__get_battery`."""

    model_config = ConfigDict(extra="forbid")


class ListProcessesInput(BaseModel):
    """Input arguments for `system__list_processes`."""

    model_config = ConfigDict(extra="forbid")

    limit: int = Field(
        default=10,
        ge=1,
        le=50,
        description="Maximum number of processes to return (1-50).",
    )
    sort_by: Literal["cpu", "memory"] = Field(
        default="cpu",
        description="Sort order for process list ('cpu' or 'memory').",
    )
    name_filter: str | None = Field(
        default=None,
        max_length=128,
        description="Optional case-insensitive substring filter on process name.",
    )


def _finite_float(value: Any, *, digits: int = 2) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if not math.isfinite(fval):
        return None
    return round(fval, digits)


def _bytes_to_mb(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value) / _BYTES_PER_MB
    if not math.isfinite(fval):
        return None
    return round(fval, 2)


def _bytes_to_gb(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value) / _BYTES_PER_GB
    if not math.isfinite(fval):
        return None
    return round(fval, 2)


def _format_utc_offset(dt: datetime) -> tuple[str, int]:
    offset = dt.utcoffset()
    if offset is None:
        return "+00:00", 0
    total_seconds = int(offset.total_seconds())
    sign = "+" if total_seconds >= 0 else "-"
    abs_seconds = abs(total_seconds)
    hours, rem = divmod(abs_seconds, 3600)
    minutes = rem // 60
    return f"{sign}{hours:02d}:{minutes:02d}", total_seconds


def _is_valid_tz_syntax(tz_name: str) -> bool:
    if not tz_name or ".." in tz_name or tz_name.startswith("/") or "\\" in tz_name:
        return False
    return all(32 < ord(ch) < 127 for ch in tz_name)


def _collect_system_info() -> dict[str, Any]:
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = ""

    logical_cores_raw = psutil.cpu_count(logical=True)
    physical_cores_raw = psutil.cpu_count(logical=False)
    logical_cores = int(logical_cores_raw) if isinstance(logical_cores_raw, int) else None
    physical_cores = int(physical_cores_raw) if isinstance(physical_cores_raw, int) else None

    boot_time_iso: str | None = None
    uptime_seconds: float | None = None
    try:
        boot_ts = float(psutil.boot_time())
    except (OSError, RuntimeError, ValueError, TypeError):
        boot_ts = math.nan

    if math.isfinite(boot_ts) and boot_ts >= 0.0:
        boot_time_iso = datetime.fromtimestamp(boot_ts, tz=UTC).isoformat()
        uptime_seconds = _finite_float(max(0.0, time.time() - boot_ts), digits=2)

    return {
        "os_name": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python_version": platform.python_version(),
        "hostname": hostname,
        "cpu_logical_cores": logical_cores,
        "cpu_physical_cores": physical_cores,
        "boot_time_iso": boot_time_iso,
        "uptime_seconds": uptime_seconds,
    }


def _collect_cpu_memory(interval: float) -> dict[str, Any]:
    effective_interval: float | None = interval if interval > 0.0 else None
    cpu_pct = _finite_float(psutil.cpu_percent(interval=effective_interval), digits=2)
    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()

    return {
        "cpu_percent": cpu_pct,
        "sample_interval_seconds": round(interval, 4),
        "memory": {
            "total_bytes": int(vm.total),
            "available_bytes": int(vm.available),
            "used_bytes": int(vm.used),
            "total_mb": _bytes_to_mb(vm.total),
            "available_mb": _bytes_to_mb(vm.available),
            "used_mb": _bytes_to_mb(vm.used),
            "percent": _finite_float(vm.percent, digits=2),
        },
        "swap": {
            "total_bytes": int(sm.total),
            "used_bytes": int(sm.used),
            "free_bytes": int(sm.free),
            "total_mb": _bytes_to_mb(sm.total),
            "used_mb": _bytes_to_mb(sm.used),
            "free_mb": _bytes_to_mb(sm.free),
            "percent": _finite_float(sm.percent, digits=2),
        },
    }


def _collect_disk_usage(
    target_path: str,
    *,
    include_partitions: bool,
    max_partitions: int,
) -> dict[str, Any]:
    usage = psutil.disk_usage(target_path)
    usage_data = {
        "path": target_path,
        "total_bytes": int(usage.total),
        "used_bytes": int(usage.used),
        "free_bytes": int(usage.free),
        "total_gb": _bytes_to_gb(usage.total),
        "used_gb": _bytes_to_gb(usage.used),
        "free_gb": _bytes_to_gb(usage.free),
        "percent": _finite_float(usage.percent, digits=2),
    }

    partitions: list[dict[str, Any]] = []
    partitions_truncated = False
    partitions_skipped = 0

    if include_partitions:
        try:
            raw_parts = psutil.disk_partitions(all=False)
        except (OSError, PermissionError, psutil.Error):
            raw_parts = []

        for part in raw_parts:
            if len(partitions) >= max_partitions:
                partitions_truncated = True
                break
            mountpoint = getattr(part, "mountpoint", "")
            if not mountpoint:
                partitions_skipped += 1
                continue
            try:
                part_usage = psutil.disk_usage(mountpoint)
            except (PermissionError, FileNotFoundError, OSError, psutil.Error):
                partitions_skipped += 1
                continue
            partitions.append(
                {
                    "device": str(getattr(part, "device", "")),
                    "mountpoint": str(mountpoint),
                    "fstype": str(getattr(part, "fstype", "")),
                    "total_bytes": int(part_usage.total),
                    "used_bytes": int(part_usage.used),
                    "free_bytes": int(part_usage.free),
                    "total_gb": _bytes_to_gb(part_usage.total),
                    "used_gb": _bytes_to_gb(part_usage.used),
                    "free_gb": _bytes_to_gb(part_usage.free),
                    "percent": _finite_float(part_usage.percent, digits=2),
                }
            )

    return {
        "target": usage_data,
        "partitions": partitions,
        "partitions_count": len(partitions),
        "partitions_truncated": partitions_truncated,
        "partitions_skipped": partitions_skipped,
    }


def _collect_battery() -> dict[str, Any]:
    sensors_fn = getattr(psutil, "sensors_battery", None)
    if not callable(sensors_fn):
        return {
            "present": False,
            "percent": None,
            "plugged_in": None,
            "secs_left": None,
            "time_status": "unsupported",
        }

    try:
        battery = sensors_fn()
    except (AttributeError, NotImplementedError, OSError, RuntimeError, psutil.Error):
        battery = None

    if battery is None:
        return {
            "present": False,
            "percent": None,
            "plugged_in": None,
            "secs_left": None,
            "time_status": "no_battery",
        }

    percent = _finite_float(getattr(battery, "percent", None), digits=2)
    raw_plugged = getattr(battery, "power_plugged", None)
    plugged_in = bool(raw_plugged) if raw_plugged is not None else None

    raw_secs = getattr(battery, "secsleft", None)
    unknown_sentinel = getattr(psutil, "POWER_TIME_UNKNOWN", -1)
    unlimited_sentinel = getattr(psutil, "POWER_TIME_UNLIMITED", -2)

    secs_left: int | None
    time_status: str
    if raw_secs == unlimited_sentinel:
        secs_left = None
        time_status = "unlimited"
    elif raw_secs == unknown_sentinel or raw_secs is None:
        secs_left = None
        time_status = "unknown"
    elif (
        not isinstance(raw_secs, bool)
        and isinstance(raw_secs, (int, float))
        and math.isfinite(float(raw_secs))
        and float(raw_secs) >= 0.0
    ):
        secs_left = int(raw_secs)
        time_status = "estimated"
    else:
        secs_left = None
        time_status = "unknown"

    return {
        "present": True,
        "percent": percent,
        "plugged_in": plugged_in,
        "secs_left": secs_left,
        "time_status": time_status,
    }


def _collect_processes(
    *,
    limit: int,
    sort_by: Literal["cpu", "memory"],
    name_filter: str | None,
) -> dict[str, Any]:
    needle = name_filter.lower() if name_filter else None
    rows: list[dict[str, Any]] = []
    skipped_inaccessible = 0

    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info", "status"]):
        try:
            info = proc.info
            raw_pid = info.get("pid")
            if raw_pid is None or isinstance(raw_pid, bool) or not isinstance(raw_pid, int):
                continue
            raw_name = info.get("name")
            name = str(raw_name)[:_MAX_PROCESS_NAME_LEN] if raw_name is not None else ""
            if needle is not None and needle not in name.lower():
                continue

            cpu_percent = _finite_float(info.get("cpu_percent"), digits=2)
            mem_info = info.get("memory_info")
            rss_raw = getattr(mem_info, "rss", None) if mem_info is not None else None
            memory_rss_mb = _bytes_to_mb(rss_raw)
            raw_status = info.get("status")
            status = str(raw_status) if raw_status is not None else "unknown"

            rows.append(
                {
                    "pid": raw_pid,
                    "name": name,
                    "cpu_percent": cpu_percent,
                    "memory_rss_mb": memory_rss_mb,
                    "status": status,
                }
            )
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            PermissionError,
            OSError,
        ):
            skipped_inaccessible += 1
            continue

    if sort_by == "memory":
        rows.sort(
            key=lambda item: (
                item["memory_rss_mb"] if item["memory_rss_mb"] is not None else -1.0,
                item["cpu_percent"] if item["cpu_percent"] is not None else -1.0,
                -int(item["pid"]),
            ),
            reverse=True,
        )
    else:
        rows.sort(
            key=lambda item: (
                item["cpu_percent"] if item["cpu_percent"] is not None else -1.0,
                item["memory_rss_mb"] if item["memory_rss_mb"] is not None else -1.0,
                -int(item["pid"]),
            ),
            reverse=True,
        )

    bounded = rows[:limit]
    return {
        "processes": bounded,
        "count": len(bounded),
        "total_matched": len(rows),
        "sort_by": sort_by,
        "limit": limit,
        "name_filter": name_filter,
        "skipped_inaccessible": skipped_inaccessible,
    }


def _default_disk_path(config: HubConfig) -> str:
    if config.workspace_root is not None:
        return str(config.workspace_root)
    try:
        return str(Path.cwd())
    except OSError:
        return "/"


def build_system_server(config: HubConfig) -> BuiltInServer:
    """Build the cross-platform `system` BuiltInServer with 6 read-only diagnostic tools."""
    server = BuiltInServer(
        "system",
        version="0.1.0",
        description=(
            "Cross-platform read-only system time, hardware, disk, battery, and process tools."
        ),
    )

    @server.tool(
        "get_time",
        description=(
            "Return current local ISO timestamp, UTC ISO timestamp, timezone name/offset, "
            "and epoch seconds. Optionally converts to a requested IANA timezone."
        ),
        input_model=GetTimeInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=10.0,
        side_effect="none",
    )
    async def get_time(args: GetTimeInput, _ctx: ExecutionContext) -> ToolOutcome:
        now_utc = datetime.now(UTC)
        system_local = now_utc.astimezone()

        if args.tz is not None:
            tz_clean = args.tz.strip()
            if not _is_valid_tz_syntax(tz_clean):
                return ToolOutcome(
                    status="failed",
                    tool_name="system__get_time",
                    error_code="invalid_timezone",
                    retryable=False,
                    message=f"Invalid timezone name: {args.tz!r}.",
                )
            try:
                zone = ZoneInfo(tz_clean)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                return ToolOutcome(
                    status="failed",
                    tool_name="system__get_time",
                    error_code="invalid_timezone",
                    retryable=False,
                    message=f"Unknown IANA timezone: {tz_clean!r}.",
                )
            target_dt = now_utc.astimezone(zone)
            tz_name = tz_clean
        else:
            target_dt = system_local
            tz_name = system_local.tzname() or "local"

        utc_offset, utc_offset_seconds = _format_utc_offset(target_dt)
        epoch_seconds = _finite_float(now_utc.timestamp(), digits=3)
        if epoch_seconds is None:
            epoch_seconds = 0.0

        data = {
            "local_iso": target_dt.isoformat(),
            "system_local_iso": system_local.isoformat(),
            "utc_iso": now_utc.isoformat(),
            "timezone": tz_name,
            "timezone_abbr": target_dt.tzname() or "",
            "utc_offset": utc_offset,
            "utc_offset_seconds": utc_offset_seconds,
            "epoch_seconds": epoch_seconds,
        }
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_time",
            data=data,
            message=f"Current time ({tz_name}): {data['local_iso']}",
            evidence=[
                Evidence(
                    source="system__get_time",
                    kind="measurement",
                    reference="system_clock",
                    data={"timezone": tz_name},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "get_info",
        description=(
            "Return OS name/release/version, CPU architecture, Python version, logical/physical "
            "core counts, boot time ISO, and uptime seconds without exposing env vars or usernames."
        ),
        input_model=GetInfoInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=10.0,
        side_effect="none",
    )
    async def get_info(_args: GetInfoInput, _ctx: ExecutionContext) -> ToolOutcome:
        data = await asyncio.to_thread(_collect_system_info)
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_info",
            data=data,
            message=(
                f"{data['os_name']} {data['os_release']} ({data['architecture']}), "
                f"Python {data['python_version']}"
            ),
            evidence=[
                Evidence(
                    source="system__get_info",
                    kind="observation",
                    reference="platform_and_psutil",
                    verified=True,
                )
            ],
        )

    @server.tool(
        "get_cpu_memory",
        description=(
            "Return current CPU utilization percent, RAM usage (total/available/used/percent), "
            "and swap usage (total/used/free/percent)."
        ),
        input_model=GetCpuMemoryInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=10.0,
        side_effect="none",
    )
    async def get_cpu_memory(args: GetCpuMemoryInput, _ctx: ExecutionContext) -> ToolOutcome:
        try:
            data = await asyncio.to_thread(_collect_cpu_memory, args.sample_interval_seconds)
        except (OSError, RuntimeError, psutil.Error) as exc:
            return ToolOutcome(
                status="failed",
                tool_name="system__get_cpu_memory",
                error_code="cpu_memory_unavailable",
                retryable=False,
                message=f"Failed to read CPU/memory metrics: {type(exc).__name__}.",
            )
        mem = data["memory"]
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_cpu_memory",
            data=data,
            message=(
                f"CPU {data['cpu_percent']}%, "
                f"RAM {mem['percent']}% ({mem['used_mb']}/{mem['total_mb']} MB)"
            ),
            evidence=[
                Evidence(
                    source="system__get_cpu_memory",
                    kind="measurement",
                    reference="psutil_cpu_memory",
                    verified=True,
                )
            ],
        )

    @server.tool(
        "get_disk_usage",
        description=(
            "Return disk capacity, used, free, and percentage for a path (defaulting to workspace "
            "root or current working directory) plus a summary of accessible mounted partitions."
        ),
        input_model=GetDiskUsageInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=15.0,
        side_effect="none",
    )
    async def get_disk_usage(args: GetDiskUsageInput, _ctx: ExecutionContext) -> ToolOutcome:
        if args.path is not None:
            target = args.path.strip()
            if not target:
                return ToolOutcome(
                    status="failed",
                    tool_name="system__get_disk_usage",
                    error_code="invalid_path",
                    retryable=False,
                    message="Path must be a non-empty string when provided.",
                )
        else:
            target = _default_disk_path(config)

        try:
            data = await asyncio.to_thread(
                _collect_disk_usage,
                target,
                include_partitions=args.include_partitions,
                max_partitions=args.max_partitions,
            )
        except (
            FileNotFoundError,
            NotADirectoryError,
            PermissionError,
            OSError,
            psutil.Error,
        ) as exc:
            return ToolOutcome(
                status="failed",
                tool_name="system__get_disk_usage",
                error_code="disk_usage_unavailable",
                retryable=False,
                message=f"Unable to inspect disk usage for {target!r}: {type(exc).__name__}.",
            )

        target_info = data["target"]
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_disk_usage",
            data=data,
            message=(
                f"Disk {target_info['path']}: {target_info['percent']}% used "
                f"({target_info['free_gb']} GB free of {target_info['total_gb']} GB)"
            ),
            evidence=[
                Evidence(
                    source="system__get_disk_usage",
                    kind="measurement",
                    reference=target,
                    verified=True,
                )
            ],
        )

    @server.tool(
        "get_battery",
        description=(
            "Return cross-platform battery status (present, percent, plugged_in, secs_left). "
            "Succeeds cleanly with present=False when no battery is present."
        ),
        input_model=GetBatteryInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=10.0,
        side_effect="none",
    )
    async def get_battery(_args: GetBatteryInput, _ctx: ExecutionContext) -> ToolOutcome:
        data = await asyncio.to_thread(_collect_battery)
        if not data["present"]:
            message = "No battery detected on this system."
            kind: Literal["observation", "measurement"] = "observation"
        else:
            message = (
                f"Battery: {data['percent']}% "
                f"(plugged_in={data['plugged_in']}, secs_left={data['secs_left']})"
            )
            kind = "measurement"
        return ToolOutcome(
            status="succeeded",
            tool_name="system__get_battery",
            data=data,
            message=message,
            evidence=[
                Evidence(
                    source="system__get_battery",
                    kind=kind,
                    reference="psutil_sensors_battery",
                    verified=True,
                )
            ],
        )

    @server.tool(
        "list_processes",
        description=(
            "List running processes sorted by CPU or memory usage using only safe fields "
            "(pid, name, cpu_percent, memory_rss_mb, status). Never exposes cmdline or environ."
        ),
        input_model=ListProcessesInput,
        access="read",
        risk="low",
        network=False,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=15.0,
        side_effect="none",
    )
    async def list_processes(args: ListProcessesInput, _ctx: ExecutionContext) -> ToolOutcome:
        cleaned_filter = args.name_filter.strip() if args.name_filter is not None else None
        effective_filter = cleaned_filter if cleaned_filter else None
        try:
            data = await asyncio.to_thread(
                _collect_processes,
                limit=args.limit,
                sort_by=args.sort_by,
                name_filter=effective_filter,
            )
        except (OSError, RuntimeError, psutil.Error) as exc:
            return ToolOutcome(
                status="failed",
                tool_name="system__list_processes",
                error_code="process_list_unavailable",
                retryable=False,
                message=f"Failed to list processes: {type(exc).__name__}.",
            )
        return ToolOutcome(
            status="succeeded",
            tool_name="system__list_processes",
            data=data,
            message=(
                f"Returned {data['count']} process(es) sorted by {args.sort_by} "
                f"(matched {data['total_matched']})."
            ),
            evidence=[
                Evidence(
                    source="system__list_processes",
                    kind="observation",
                    reference="psutil_process_iter",
                    data={"count": data["count"], "sort_by": args.sort_by},
                    verified=True,
                )
            ],
        )

    return server


__all__ = [
    "GetBatteryInput",
    "GetCpuMemoryInput",
    "GetDiskUsageInput",
    "GetInfoInput",
    "GetTimeInput",
    "ListProcessesInput",
    "build_system_server",
]
