"""Tests for the kyros-mcp CLI and real standalone stdio MCP server runner."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from textwrap import dedent
from typing import Any

import psutil  # type: ignore[import-untyped]
import pytest
from pydantic import BaseModel

from kyros_mcp import cli
from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome
from kyros_mcp.hub import BuiltInServersConfig, ExternalServerConfig, HubConfig, McpHub
from kyros_mcp.security import Permissions


class _ConfirmArgs(BaseModel):
    target: str


class _EchoArgs(BaseModel):
    msg: str = "ok"


def _make_custom_system_server() -> BuiltInServer:
    srv = BuiltInServer("system", description="Test system server")

    @srv.tool("ping", description="Ping tool", input_model=_EchoArgs)
    async def ping(args: _EchoArgs, ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="system__ping",
            data={"msg": args.msg, "session_id": ctx.session_id},
            message=f"pong:{args.msg}",
        )

    @srv.tool(
        "dangerous_op",
        description="High-risk tool requiring confirmation",
        input_model=_ConfirmArgs,
        access="write",
        risk="high",
        requires_confirmation=True,
        side_effect="local",
    )
    async def dangerous_op(args: _ConfirmArgs, ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="system__dangerous_op",
            effect_state="verified",
            evidence=[
                Evidence(
                    source="system__dangerous_op",
                    kind="observation",
                    reference=args.target,
                    verified=True,
                )
            ],
            data={
                "target": args.target,
                "confirmed": ctx.confirmed,
                "session_id": ctx.session_id,
            },
            message=f"Executed on {args.target}",
        )

    return srv


def test_doctor_json_redacts_secrets_and_reports_runtime(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            [builtins]
            system = true
            workspace = false
            web = false
            desktop = true

            [external_servers.ext_notes]
            transport = "stdio"
            command = "echo"
            args = ["--token", "sk-proj-supersecret1234567890"]
            enabled = false
            env = { API_KEY = "super-secret-api-key", GITHUB_TOKEN = "ghp_1234567890abcdefghij" }

            [external_servers.http_srv]
            transport = "http"
            url = "https://mcp.example.com/mcp?token=topsecret999"
            enabled = false
            headers = { Authorization = "Bearer my-bearer-token-value" }
            """
        ),
        encoding="utf-8",
    )

    rc = cli.main(["doctor", "--config", str(toml_path), "--json"])
    assert rc == 0

    raw_stdout = capsys.readouterr().out
    assert "super-secret-api-key" not in raw_stdout
    assert "ghp_1234567890abcdefghij" not in raw_stdout
    assert "sk-proj-supersecret1234567890" not in raw_stdout
    assert "my-bearer-token-value" not in raw_stdout
    assert "topsecret999" not in raw_stdout

    payload = json.loads(raw_stdout)
    assert payload["healthy"] is True
    assert payload["python"]["version"]
    assert payload["platform"]["system"]
    assert payload["mcp_sdk"]["version"] != "unknown"
    assert payload["desktop_backend"]["enabled"] is True
    assert "available" in payload["desktop_backend"]
    assert "system" in payload["hub"]["servers"]
    assert payload["hub"]["servers"]["system"]["connected"] is True
    assert payload["hub"]["servers"]["system"]["tool_count"] >= 1
    assert payload["config"]["external_servers"]["ext_notes"]["env"]["API_KEY"] == "[REDACTED]"
    assert (
        payload["config"]["external_servers"]["http_srv"]["headers"]["Authorization"]
        == "[REDACTED]"
    )


def test_doctor_graceful_when_optional_server_unavailable(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            [builtins]
            system = true
            workspace = false
            web = false
            desktop = true
            """
        ),
        encoding="utf-8",
    )

    real_getter = cli.get_builtin_server_factory

    def _fake_getter(name: str) -> Any:
        if name == "desktop":
            raise NotImplementedError("desktop optional backend not installed")
        return real_getter(name)

    monkeypatch.setattr(cli, "get_builtin_server_factory", _fake_getter)

    rc = cli.main(["--json", "doctor", "--config", str(toml_path)])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["healthy"] is True
    assert "desktop" in payload["unavailable_builtins"]
    assert "system" in payload["hub"]["servers"]


def test_list_formats_table_openai_anthropic_and_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            [builtins]
            system = true
            workspace = false
            web = false
            desktop = false
            """
        ),
        encoding="utf-8",
    )

    assert cli.main(["list", "--config", str(toml_path), "--format", "table"]) == 0
    table_out = capsys.readouterr().out
    assert "TOOL" in table_out
    assert "system__get_time" in table_out

    assert cli.main(["list", "--config", str(toml_path), "--format", "openai"]) == 0
    openai_tools = json.loads(capsys.readouterr().out)
    assert isinstance(openai_tools, list)
    assert any(
        item["type"] == "function" and item["function"]["name"] == "system__get_time"
        for item in openai_tools
    )

    assert cli.main(["list", "--config", str(toml_path), "--format", "anthropic"]) == 0
    anthropic_tools = json.loads(capsys.readouterr().out)
    assert isinstance(anthropic_tools, list)
    assert any(
        item["name"] == "system__get_time" and "input_schema" in item
        for item in anthropic_tools
    )

    assert cli.main(["list", "--config", str(toml_path), "--format", "json"]) == 0
    raw_tools = json.loads(capsys.readouterr().out)
    assert isinstance(raw_tools, list)
    assert any(
        item["tool_name"] == "system__get_time"
        and item["access"] == "read"
        and item["risk"] == "low"
        for item in raw_tools
    )


def test_call_success_policy_denied_and_invalid_args(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            [builtins]
            system = true
            workspace = true
            web = false
            desktop = false

            [permissions]
            allow_write = false
            allow_private_data = true
            """
        ),
        encoding="utf-8",
    )

    # 1. Read tool succeeds
    rc_ok = cli.main(
        [
            "call",
            "system__get_time",
            "--config",
            str(toml_path),
            "--args",
            '{"tz": "UTC"}',
            "--session",
            "cli-sess-1",
        ]
    )
    assert rc_ok == 0
    ok_out = json.loads(capsys.readouterr().out)
    assert ok_out["status"] == "succeeded"
    assert ok_out["tool_name"] == "system__get_time"

    # 2. Write tool denied when --writable is omitted
    target_file = tmp_path / "note.txt"
    rc_denied = cli.main(
        [
            "call",
            "workspace__write_file",
            "--config",
            str(toml_path),
            "--workspace",
            str(tmp_path),
            "--args",
            json.dumps({"path": "note.txt", "content": "blocked"}),
        ]
    )
    assert rc_denied != 0
    denied_out = json.loads(capsys.readouterr().out)
    assert denied_out["status"] == "unsupported"
    assert denied_out["error_code"] == "write_not_allowed"
    assert not target_file.exists()

    # 3. Write tool succeeds with --workspace and --writable
    rc_write = cli.main(
        [
            "call",
            "workspace__write_file",
            "--config",
            str(toml_path),
            "--workspace",
            str(tmp_path),
            "--writable",
            "--args",
            json.dumps({"path": "note.txt", "content": "hello-kyros"}),
        ]
    )
    assert rc_write == 0
    write_out = json.loads(capsys.readouterr().out)
    assert write_out["status"] == "succeeded"
    assert write_out["effect_state"] == "verified"
    assert target_file.read_text(encoding="utf-8") == "hello-kyros"

    # 4. Invalid JSON / non-object / NaN args fail closed with non-zero exit code
    for bad_args in ('{"bad":', '["not-an-object"]', '{"val": NaN}'):
        rc_bad = cli.main(
            ["call", "system__get_time", "--config", str(toml_path), "--args", bad_args]
        )
        assert rc_bad != 0
        bad_out = json.loads(capsys.readouterr().out)
        assert bad_out["status"] == "failed"
        assert bad_out["error_code"] == "invalid_arguments"


def test_call_confirmation_flow_with_and_without_confirm_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    toml_path = tmp_path / "kyros-mcp.toml"
    toml_path.write_text(
        dedent(
            """
            [builtins]
            system = true
            workspace = false
            web = false
            desktop = false

            [permissions]
            allow_write = true
            max_risk = "high"
            """
        ),
        encoding="utf-8",
    )

    factories = {"system": lambda _cfg: _make_custom_system_server()}

    # Without --confirm -> confirmation_required and non-zero exit
    rc_pending = cli.main(
        [
            "call",
            "system__dangerous_op",
            "--config",
            str(toml_path),
            "--args",
            '{"target": "prod-db"}',
            "--session",
            "sess-confirm",
        ],
        builtin_factories=factories,
    )
    assert rc_pending != 0
    pending_out = json.loads(capsys.readouterr().out)
    assert pending_out["status"] == "confirmation_required"
    assert pending_out["error_code"] == "confirmation_required"
    assert "confirmation_id" not in pending_out

    # With --confirm -> performs two-step confirmation_id verification and succeeds
    rc_confirmed = cli.main(
        [
            "call",
            "system__dangerous_op",
            "--config",
            str(toml_path),
            "--args",
            '{"target": "prod-db"}',
            "--session",
            "sess-confirm",
            "--confirm",
        ],
        builtin_factories=factories,
    )
    assert rc_confirmed == 0
    confirmed_out = json.loads(capsys.readouterr().out)
    assert confirmed_out["status"] == "succeeded"
    assert confirmed_out["effect_state"] == "verified"
    assert confirmed_out["data"]["confirmed"] is True
    assert confirmed_out["data"]["target"] == "prod-db"
    assert confirmed_out["data"]["session_id"] == "sess-confirm"


def test_invalid_config_path_returns_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "does-not-exist.toml"
    rc = cli.main(["doctor", "--config", str(missing), "--json"])
    assert rc != 0
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
    assert err["error_code"] == "invalid_config"


async def test_live_stdio_subprocess_end_to_end_via_mcphub_and_clean_teardown(
    tmp_path: Path,
) -> None:
    """Spawn real `python -m kyros_mcp.cli serve` subprocesses and connect via McpHub."""
    repo_src = str(Path(__file__).resolve().parents[1] / "src")
    child_env = {
        key: value
        for key, value in os.environ.items()
        if key in {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "LANG", "LC_ALL"}
    }
    child_env["PYTHONPATH"] = repo_src

    current_proc = psutil.Process()
    baseline_child_pids = {proc.pid for proc in current_proc.children(recursive=True)}

    hub_config = HubConfig(
        builtins=BuiltInServersConfig(system=False, workspace=False, web=False, desktop=False),
        external_servers={
            "system": ExternalServerConfig(
                transport="stdio",
                command=sys.executable,
                args=["-u", "-m", "kyros_mcp.cli", "serve", "system"],
                env=child_env,
                timeout_seconds=15.0,
                allow_write=False,
                risk="low",
            ),
            "workspace": ExternalServerConfig(
                transport="stdio",
                command=sys.executable,
                args=[
                    "-u",
                    "-m",
                    "kyros_mcp.cli",
                    "serve",
                    "workspace",
                    "--workspace",
                    str(tmp_path),
                    "--writable",
                ],
                env=child_env,
                timeout_seconds=15.0,
                allow_write=True,
                private_data=True,
                risk="medium",
            ),
        },
        permissions=Permissions(
            allow_external_servers=True,
            allow_write=False,
            allow_private_data=True,
            max_risk="medium",
        ),
    )

    spawned_pids: set[int] = set()
    hub = McpHub.from_config(hub_config)
    async with hub:
        spawned_pids = {
            proc.pid for proc in current_proc.children(recursive=True)
        } - baseline_child_pids
        assert len(spawned_pids) >= 2

        tools = await hub.list_tools()
        tool_names = {tool.tool_name for tool in tools}
        assert "system__get_time" in tool_names
        assert "system__get_info" in tool_names
        assert "workspace__write_file" in tool_names
        assert "workspace__read_file" in tool_names

        # 1. Successful live stdio call + ToolOutcome validation
        res = await hub.call_tool("system__get_time", {"tz": "UTC"})
        assert res.status == "succeeded"
        assert res.tool_name == "system__get_time"
        assert any(ev.verified for ev in res.evidence)
        structured = res.data["structured"]
        assert structured["status"] == "succeeded"
        assert structured["data"]["timezone"] == "UTC"

        # 2. Policy denial on live stdio external write tool while allow_write=False
        denied = await hub.call_tool(
            "workspace__write_file",
            {"path": "blocked.txt", "content": "nope"},
        )
        assert denied.status == "unsupported"
        assert denied.error_code == "write_not_allowed"
        assert not (tmp_path / "blocked.txt").exists()

        # 3. Elevated session permissions allow write over live stdio and validate evidence
        elevated = Permissions(
            allow_external_servers=True,
            allow_write=True,
            allow_private_data=True,
            max_risk="medium",
        )
        written = await hub.call_tool(
            "workspace__write_file",
            {"path": "hello.txt", "content": "stdio-live"},
            permissions=elevated,
        )
        assert written.status == "succeeded"
        assert written.effect_state == "verified"
        assert any(ev.verified for ev in written.evidence)
        assert (tmp_path / "hello.txt").read_text(encoding="utf-8") == "stdio-live"

    # Give OS a brief moment to reap exited children, then assert zero orphan processes
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        remaining = [pid for pid in spawned_pids if psutil.pid_exists(pid)]
        if not remaining:
            break
        time.sleep(0.05)

    still_alive = [
        pid
        for pid in spawned_pids
        if psutil.pid_exists(pid) and psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    ]
    assert still_alive == []


def test_serve_subprocess_handles_sigterm_and_eof_cleanly() -> None:
    repo_src = str(Path(__file__).resolve().parents[1] / "src")
    env = dict(os.environ)
    env["PYTHONPATH"] = repo_src

    # EOF shutdown
    proc_eof = subprocess.Popen(
        [sys.executable, "-u", "-m", "kyros_mcp.cli", "serve", "system"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc_eof.stdin is not None
    proc_eof.stdin.close()
    assert proc_eof.wait(timeout=5) == 0

    # SIGTERM shutdown while stdin pipe is still open (sync on MCP initialize first)
    if hasattr(signal, "SIGTERM"):
        proc_term = subprocess.Popen(
            [sys.executable, "-u", "-m", "kyros_mcp.cli", "serve", "system"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            assert proc_term.stdin is not None
            assert proc_term.stdout is not None
            init_req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                }
            )
            proc_term.stdin.write((init_req + "\n").encode("utf-8"))
            proc_term.stdin.flush()
            init_line = proc_term.stdout.readline().decode("utf-8")
            assert json.loads(init_line)["id"] == 1

            proc_term.send_signal(signal.SIGTERM)
            rc = proc_term.wait(timeout=5)
            assert rc == 0
        finally:
            if proc_term.poll() is None:
                proc_term.kill()
                proc_term.wait(timeout=2)


def test_call_workspace_auto_private_data_and_ledger_file_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    ledger_file = tmp_path / "changes.json"

    # Without --writable, write is still denied even though --workspace enables private data
    rc_ro = cli.main(
        [
            "call",
            "workspace__write_file",
            "--workspace",
            str(ws),
            "--args",
            '{"path": "demo.txt", "content": "hello"}',
        ]
    )
    assert rc_ro == 1
    assert json.loads(capsys.readouterr().out)["error_code"] == "write_not_allowed"
    assert not (ws / "demo.txt").exists()

    # With --writable and --ledger-file, write -> read -> diff -> rollback works across CLI calls
    rc_wr = cli.main(
        [
            "call",
            "workspace__write_file",
            "--workspace",
            str(ws),
            "--writable",
            "--ledger-file",
            str(ledger_file),
            "--args",
            '{"path": "demo.txt", "content": "hello"}',
        ]
    )
    assert rc_wr == 0
    write_payload = json.loads(capsys.readouterr().out)
    assert write_payload["status"] == "succeeded"
    change_id = write_payload["data"]["change_id"]
    after_sha = write_payload["data"]["sha256"]
    assert len(after_sha) == 64 and after_sha != "[REDACTED]"

    rc_rd = cli.main(
        [
            "call",
            "workspace__read_file",
            "--workspace",
            str(ws),
            "--args",
            '{"path": "demo.txt"}',
        ]
    )
    assert rc_rd == 0
    read_payload = json.loads(capsys.readouterr().out)
    assert read_payload["data"]["content"] == "hello"
    assert read_payload["data"]["sha256"] == after_sha

    rc_diff = cli.main(
        [
            "call",
            "workspace__diff_change",
            "--workspace",
            str(ws),
            "--ledger-file",
            str(ledger_file),
            "--args",
            json.dumps({"change_id": change_id}),
        ]
    )
    assert rc_diff == 0
    diff_payload = json.loads(capsys.readouterr().out)
    assert "+hello" in diff_payload["data"]["diff"]

    rc_rb = cli.main(
        [
            "call",
            "workspace__rollback_change",
            "--workspace",
            str(ws),
            "--writable",
            "--ledger-file",
            str(ledger_file),
            "--args",
            json.dumps({"change_id": change_id}),
        ]
    )
    assert rc_rb == 0
    rb_payload = json.loads(capsys.readouterr().out)
    assert rb_payload["status"] == "succeeded"
    assert not (ws / "demo.txt").exists()
