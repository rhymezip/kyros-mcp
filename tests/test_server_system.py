"""Unit and McpHub integration tests for the cross-platform System MCP server."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psutil
import pytest

from kyros_mcp.core import ExecutionContext, is_finite_json_value
from kyros_mcp.hub import BuiltInServersConfig, HubConfig, McpHub
from kyros_mcp.security import Permissions
from kyros_mcp.servers import get_builtin_server_factory
from kyros_mcp.servers.system import build_system_server

_EXPECTED_TOOLS = [
    "system__get_time",
    "system__get_info",
    "system__get_cpu_memory",
    "system__get_disk_usage",
    "system__get_battery",
    "system__list_processes",
]


def _make_system_hub(
    *,
    workspace_root: Path | None = None,
    permissions: Permissions | None = None,
) -> McpHub:
    config = HubConfig(
        builtins=BuiltInServersConfig(system=True, workspace=False, web=False, desktop=False),
        permissions=permissions or Permissions.read_only(),
        workspace_root=workspace_root,
    )
    return McpHub.from_config(config)


def test_system_server_registration_and_cross_platform_imports() -> None:
    factory = get_builtin_server_factory("system")
    server = factory(HubConfig())
    assert server.name == "system"
    metadata = server.tool_metadata()
    assert [item.name for item in metadata] == _EXPECTED_TOOLS

    for item in metadata:
        assert item.access == "read"
        assert item.risk == "low"
        assert item.network is False
        assert item.private_data is False
        assert item.requires_confirmation is False
        assert item.side_effect == "none"
        schema = item.json_schema()
        assert schema.get("additionalProperties") is False

    # Static check: zero POSIX-only imports or calls in servers/system.py
    system_path = (
        Path(__file__).resolve().parents[1] / "src" / "kyros_mcp" / "servers" / "system.py"
    )
    source = system_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden_modules = {"pwd", "grp", "fcntl", "termios", "resource", "pty", "posix"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in forbidden_modules
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"getuid", "geteuid", "getgid", "getegid"}


async def test_hub_schema_parity_and_read_only_execution(tmp_path: Path) -> None:
    async with _make_system_hub(
        workspace_root=tmp_path,
        permissions=Permissions.read_only(),
    ) as hub:
        tools = await hub.list_tools()
        assert [t.tool_name for t in tools] == _EXPECTED_TOOLS

        openai_tools = await hub.list_openai_tools()
        anthropic_tools = await hub.list_anthropic_tools()
        assert [t["function"]["name"] for t in openai_tools] == _EXPECTED_TOOLS
        assert [t["name"] for t in anthropic_tools] == _EXPECTED_TOOLS

        for reg, oa, ant in zip(tools, openai_tools, anthropic_tools, strict=True):
            assert oa["function"]["parameters"] == reg.input_schema
            assert ant["input_schema"] == reg.input_schema
            assert reg.input_schema == reg.metadata.json_schema()

        # Verify wire_projection and MCP server list_tools parity
        server = build_system_server(HubConfig(workspace_root=tmp_path))
        mcp_srv = server.build_mcp_server()
        assert mcp_srv.name == "system"

        # End-to-end calls under strict read-only permissions
        for tool_name in _EXPECTED_TOOLS:
            outcome = await hub.call_tool(tool_name, {})
            assert outcome.status == "succeeded", (tool_name, outcome.message)
            assert outcome.retryable is False
            assert outcome.tool_name == tool_name
            assert any(
                ev.verified and ev.kind in {"measurement", "observation"}
                for ev in outcome.evidence
            )
            wire = outcome.wire_projection()
            assert is_finite_json_value(wire)
            json.dumps(wire, allow_nan=False)

        assert len(hub.audit_logger.events()) == len(_EXPECTED_TOOLS)


async def test_get_time_valid_and_invalid_timezones() -> None:
    async with _make_system_hub() as hub:
        utc_res = await hub.call_tool("system__get_time", {"tz": "UTC"})
        assert utc_res.status == "succeeded"
        assert utc_res.data["timezone"] == "UTC"
        assert utc_res.data["utc_offset"] == "+00:00"
        assert utc_res.data["utc_offset_seconds"] == 0
        assert isinstance(utc_res.data["epoch_seconds"], float)

        ny_res = await hub.call_tool("system__get_time", {"tz": "America/New_York"})
        assert ny_res.status == "succeeded"
        assert ny_res.data["timezone"] == "America/New_York"
        assert ny_res.data["local_iso"] != ""
        assert ny_res.data["utc_iso"].endswith("+00:00")

        for bad_tz in ["Invalid/Timezone", "", "   ", "../etc/passwd", "/UTC"]:
            bad_res = await hub.call_tool("system__get_time", {"tz": bad_tz})
            assert bad_res.status == "failed"
            assert bad_res.error_code == "invalid_timezone"
            assert bad_res.retryable is False

        extra_res = await hub.call_tool("system__get_time", {"tz": "UTC", "extra": 1})
        assert extra_res.status == "failed"
        assert extra_res.error_code == "invalid_arguments"


async def test_get_info_no_secret_leak_and_graceful_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = "sk-ant-super-secret-value-1234567890"
    monkeypatch.setenv("KYROS_SENSITIVE_API_KEY", secret_val)

    async with _make_system_hub() as hub:
        res = await hub.call_tool("system__get_info", {})
        assert res.status == "succeeded"
        assert res.data["os_name"]
        assert res.data["python_version"]
        serialized = json.dumps(res.wire_projection(), allow_nan=False)
        assert secret_val not in serialized
        assert "KYROS_SENSITIVE_API_KEY" not in serialized

        # Graceful fallback if cpu_count is None and boot_time raises OSError
        monkeypatch.setattr(psutil, "cpu_count", lambda logical=True: None)

        def _raise_boot() -> float:
            raise OSError("boot_time unavailable")

        monkeypatch.setattr(psutil, "boot_time", _raise_boot)
        fallback_res = await hub.call_tool("system__get_info", {})
        assert fallback_res.status == "succeeded"
        assert fallback_res.data["cpu_logical_cores"] is None
        assert fallback_res.data["cpu_physical_cores"] is None
        assert fallback_res.data["boot_time_iso"] is None
        assert fallback_res.data["uptime_seconds"] is None


async def test_get_cpu_memory_bounds_and_non_finite_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _make_system_hub() as hub:
        # Valid bounded interval
        ok_res = await hub.call_tool("system__get_cpu_memory", {"sample_interval_seconds": 0.01})
        assert ok_res.status == "succeeded"
        assert isinstance(ok_res.data["memory"]["total_bytes"], int)
        assert isinstance(ok_res.data["swap"]["total_bytes"], int)

        # Out-of-bounds intervals rejected by schema
        for bad_interval in [-0.01, 0.11, 1.0]:
            bad_res = await hub.call_tool(
                "system__get_cpu_memory",
                {"sample_interval_seconds": bad_interval},
            )
            assert bad_res.status == "failed"
            assert bad_res.error_code == "invalid_arguments"

        # Non-finite float returned by psutil is sanitized cleanly
        monkeypatch.setattr(psutil, "cpu_percent", lambda interval=None: float("nan"))
        nan_res = await hub.call_tool("system__get_cpu_memory", {})
        assert nan_res.status == "succeeded"
        assert nan_res.data["cpu_percent"] is None
        assert is_finite_json_value(nan_res.wire_projection())

        # OSError from psutil returns failed outcome cleanly
        def _fail_vm() -> Any:
            raise OSError("vm unavailable")

        monkeypatch.setattr(psutil, "virtual_memory", _fail_vm)
        err_res = await hub.call_tool("system__get_cpu_memory", {})
        assert err_res.status == "failed"
        assert err_res.error_code == "cpu_memory_unavailable"


async def test_get_disk_usage_skips_inaccessible_mounts_and_handles_missing_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    async with _make_system_hub(workspace_root=tmp_path) as hub:
        default_res = await hub.call_tool("system__get_disk_usage", {})
        assert default_res.status == "succeeded"
        assert default_res.data["target"]["path"] == str(tmp_path)
        assert default_res.data["target"]["total_bytes"] > 0

        missing_res = await hub.call_tool(
            "system__get_disk_usage",
            {"path": str(tmp_path / "does_not_exist_12345")},
        )
        assert missing_res.status == "failed"
        assert missing_res.error_code == "disk_usage_unavailable"

        empty_res = await hub.call_tool("system__get_disk_usage", {"path": "   "})
        assert empty_res.status == "failed"
        assert empty_res.error_code == "invalid_path"

        # Mock partitions with an inaccessible mount, an accessible mount, and one extra mount
        fake_parts = [
            SimpleNamespace(device="D:\\", mountpoint="/inaccessible/cdrom", fstype=""),
            SimpleNamespace(device="/dev/sda1", mountpoint=str(tmp_path), fstype="ext4"),
            SimpleNamespace(device="/dev/sdb1", mountpoint="/extra/mount", fstype="ext4"),
        ]
        real_disk_usage = psutil.disk_usage

        def _mock_disk_usage(path: str) -> Any:
            if path == "/inaccessible/cdrom":
                raise PermissionError("mount inaccessible")
            if path == "/extra/mount":
                return SimpleNamespace(total=2000, used=500, free=1500, percent=25.0)
            return real_disk_usage(path)

        monkeypatch.setattr(psutil, "disk_partitions", lambda all=False: fake_parts)
        monkeypatch.setattr(psutil, "disk_usage", _mock_disk_usage)

        part_res = await hub.call_tool(
            "system__get_disk_usage",
            {"path": str(tmp_path), "max_partitions": 1},
        )
        assert part_res.status == "succeeded"
        assert part_res.data["partitions_skipped"] == 1
        assert part_res.data["partitions_truncated"] is True
        assert part_res.data["partitions_count"] == 1
        assert part_res.data["partitions"][0]["mountpoint"] == str(tmp_path)


async def test_get_battery_cross_platform_edge_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _make_system_hub() as hub:
        # Desktop without battery
        monkeypatch.setattr(psutil, "sensors_battery", lambda: None)
        no_bat = await hub.call_tool("system__get_battery", {})
        assert no_bat.status == "succeeded"
        assert no_bat.data["present"] is False
        assert no_bat.data["percent"] is None
        assert no_bat.data["plugged_in"] is None
        assert no_bat.data["secs_left"] is None

        # Platform raises NotImplementedError -> still succeeds with present=False
        def _unsupported_battery() -> Any:
            raise NotImplementedError("battery sensor not supported")

        monkeypatch.setattr(psutil, "sensors_battery", _unsupported_battery)
        unsup_bat = await hub.call_tool("system__get_battery", {})
        assert unsup_bat.status == "succeeded"
        assert unsup_bat.data["present"] is False

        # Battery plugged in with POWER_TIME_UNLIMITED
        monkeypatch.setattr(
            psutil,
            "sensors_battery",
            lambda: SimpleNamespace(
                percent=88.5,
                power_plugged=True,
                secsleft=psutil.POWER_TIME_UNLIMITED,
            ),
        )
        plugged_bat = await hub.call_tool("system__get_battery", {})
        assert plugged_bat.status == "succeeded"
        assert plugged_bat.data["present"] is True
        assert plugged_bat.data["percent"] == 88.5
        assert plugged_bat.data["plugged_in"] is True
        assert plugged_bat.data["secs_left"] is None
        assert plugged_bat.data["time_status"] == "unlimited"

        # Battery discharging with finite secsleft
        monkeypatch.setattr(
            psutil,
            "sensors_battery",
            lambda: SimpleNamespace(percent=42.0, power_plugged=False, secsleft=3600),
        )
        discharging = await hub.call_tool("system__get_battery", {})
        assert discharging.status == "succeeded"
        assert discharging.data["present"] is True
        assert discharging.data["plugged_in"] is False
        assert discharging.data["secs_left"] == 3600
        assert discharging.data["time_status"] == "estimated"


async def test_list_processes_safety_filtering_sorting_and_permission_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requested_attrs: list[list[str] | None] = []

    class _FakeProc:
        def __init__(
            self,
            info: dict[str, Any] | None = None,
            exc: Exception | None = None,
        ) -> None:
            self._info = info or {}
            self._exc = exc

        @property
        def info(self) -> dict[str, Any]:
            if self._exc is not None:
                raise self._exc
            return self._info

    fake_procs = [
        _FakeProc(exc=psutil.AccessDenied(pid=1)),
        _FakeProc(exc=psutil.NoSuchProcess(pid=2)),
        _FakeProc(exc=psutil.ZombieProcess(pid=3)),
        _FakeProc(
            info={
                "pid": 100,
                "name": "python3",
                "cpu_percent": 15.5,
                "memory_info": SimpleNamespace(rss=50 * 1024 * 1024),
                "status": "running",
            }
        ),
        _FakeProc(
            info={
                "pid": 200,
                "name": "kyros-worker",
                "cpu_percent": 5.0,
                "memory_info": SimpleNamespace(rss=250 * 1024 * 1024),
                "status": "sleeping",
            }
        ),
        _FakeProc(
            info={
                "pid": 300,
                "name": "Python-Helper",
                "cpu_percent": 25.0,
                "memory_info": SimpleNamespace(rss=10 * 1024 * 1024),
                "status": "running",
            }
        ),
    ]

    def _mock_process_iter(attrs: list[str] | None = None) -> list[_FakeProc]:
        requested_attrs.append(attrs)
        return fake_procs

    monkeypatch.setattr(psutil, "process_iter", _mock_process_iter)

    async with _make_system_hub() as hub:
        # Invalid limits rejected by schema
        for bad_limit in [0, -5, 51, 999]:
            bad_res = await hub.call_tool("system__list_processes", {"limit": bad_limit})
            assert bad_res.status == "failed"
            assert bad_res.error_code == "invalid_arguments"

        bad_sort = await hub.call_tool("system__list_processes", {"sort_by": "pid"})
        assert bad_sort.status == "failed"
        assert bad_sort.error_code == "invalid_arguments"

        # Sort by CPU with limit=2
        cpu_res = await hub.call_tool("system__list_processes", {"limit": 2, "sort_by": "cpu"})
        assert cpu_res.status == "succeeded"
        assert cpu_res.data["skipped_inaccessible"] == 3
        assert cpu_res.data["total_matched"] == 3
        assert [p["pid"] for p in cpu_res.data["processes"]] == [300, 100]

        # Never request cmdline or environ
        assert requested_attrs
        for attrs in requested_attrs:
            assert attrs is not None
            assert "cmdline" not in attrs
            assert "environ" not in attrs
            assert "username" not in attrs

        # Every returned row contains only the 5 safe keys
        for proc_row in cpu_res.data["processes"]:
            assert set(proc_row.keys()) == {"pid", "name", "cpu_percent", "memory_rss_mb", "status"}

        # Sort by memory + case-insensitive name filter
        mem_res = await hub.call_tool(
            "system__list_processes",
            {"sort_by": "memory", "name_filter": "python"},
        )
        assert mem_res.status == "succeeded"
        assert [p["pid"] for p in mem_res.data["processes"]] == [100, 300]
        assert mem_res.data["processes"][0]["memory_rss_mb"] == 50.0


async def test_execution_context_information_purpose_still_denied_by_hub() -> None:
    async with _make_system_hub() as hub:
        ctx = ExecutionContext(purpose="information")
        res = await hub.call_tool("system__get_time", {}, context=ctx)
        assert res.status == "unsupported"
        assert res.error_code == "purpose_not_executable"
