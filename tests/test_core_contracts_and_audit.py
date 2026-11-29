"""Tests for core contracts, BuiltInServer specs, and secret-redacting audit logging."""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from kyros_mcp.core import (
    CONTROL_OUTCOME_FIELDS,
    REDACTED,
    AuditEvent,
    AuditLogger,
    BuiltInServer,
    Evidence,
    ExecutionContext,
    ToolMetadata,
    ToolOutcome,
    canonical_tool_name,
    is_finite_json_value,
    redact_secrets,
    redact_text,
)


class _PingInput(BaseModel):
    target: str


def test_tool_outcome_rejects_non_finite_json_and_projects_wire() -> None:
    with pytest.raises(ValidationError):
        ToolOutcome(status="succeeded", tool_name="sys__ping", data={"bad": math.nan})

    with pytest.raises(ValidationError):
        ToolOutcome(status="succeeded", tool_name="sys__ping", after={"bad": math.inf})

    outcome = ToolOutcome(
        status="confirmation_required",
        tool_name="sys__ping",
        message="Confirm please",
        data={"ok": True},
        operation_id="op-1",
        confirmation_id="conf-1",
        confirmation_expires_at=999.0,
        pending_arguments={"target": "localhost"},
    )
    projected = outcome.wire_projection()
    for field in CONTROL_OUTCOME_FIELDS:
        assert field not in projected
    assert projected["status"] == "confirmation_required"
    assert projected["tool_name"] == "sys__ping"
    assert projected["data"] == {"ok": True}


def test_execution_context_immutable_and_strict() -> None:
    ctx = ExecutionContext(session_id="s1", operation_id="o1", caller="voice")
    with pytest.raises(ValidationError):
        ExecutionContext(session_id="s1", extra_field="bad")  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        ctx.confirmed = True  # type: ignore[misc]

    confirmed_ctx = ctx.with_confirmation("cid-123")
    assert confirmed_ctx.confirmed is True
    assert confirmed_ctx.purpose == "confirmation"
    assert confirmed_ctx.confirmation_id == "cid-123"
    assert confirmed_ctx.session_id == "s1"
    assert confirmed_ctx.operation_id == "o1"

    next_ctx = confirmed_ctx.new_operation()
    assert next_ctx.confirmed is False
    assert next_ctx.purpose == "action"
    assert next_ctx.confirmation_id is None
    assert next_ctx.operation_id != "o1"


def test_tool_metadata_canonical_name_and_schema_exports() -> None:
    assert canonical_tool_name("system", "get_time") == "system__get_time"
    with pytest.raises(ValueError):
        canonical_tool_name("System", "get_time")
    with pytest.raises(ValueError):
        ToolMetadata(
            name="not_canonical",
            description="desc",
            input_model=_PingInput,
        )

    meta = ToolMetadata(
        name="system__ping",
        description="Ping a host",
        input_model=_PingInput,
    )
    assert meta.server_name == "system"
    assert meta.action_name == "ping"
    openai_tool = meta.to_openai_tool()
    assert openai_tool["type"] == "function"
    assert openai_tool["function"]["name"] == "system__ping"
    assert "target" in openai_tool["function"]["parameters"]["properties"]

    anthropic_tool = meta.to_anthropic_tool()
    assert anthropic_tool["name"] == "system__ping"
    assert "target" in anthropic_tool["input_schema"]["properties"]


def test_builtin_server_decorator_and_sync_async_handlers() -> None:
    server = BuiltInServer("demo", version="1.2.3", description="Demo server")

    @server.tool(
        "sync_echo",
        description="Sync echo tool",
        input_model=_PingInput,
    )
    def sync_echo(args: _PingInput, ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="demo__sync_echo",
            data={"target": args.target, "caller": ctx.caller},
            message=args.target,
        )

    @server.tool(
        "async_echo",
        description="Async echo tool",
        input_model=_PingInput,
        access="write",
        risk="medium",
        side_effect="local",
    )
    async def async_echo(args: _PingInput, ctx: ExecutionContext) -> ToolOutcome:
        return ToolOutcome(
            status="succeeded",
            tool_name="demo__async_echo",
            effect_state="verified",
            evidence=[Evidence(source="demo__async_echo", kind="observation", verified=True)],
            message=args.target,
        )

    metas = server.tool_metadata()
    assert [m.name for m in metas] == ["demo__sync_echo", "demo__async_echo"]
    mcp_srv = server.build_mcp_server()
    assert mcp_srv is not None


def test_redact_secrets_and_audit_logger(caplog: pytest.LogCaptureFixture) -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVwIBADANBgkqhkiG9w0B\n-----END PRIVATE KEY-----"
    opaque = "A" * 44 + "=="
    payload: dict[str, Any] = {
        "Authorization": "Bearer super-secret-jwt-value",
        "x-api-key": "anything",
        "nested": {
            "password": "hunter2password",
            "url": "https://alice:topsecret@example.com/api?token=abc123xyz&ok=1",
            "notes": [
                "sk-1234567890abcdef123456",
                "ghp_1234567890abcdef123456",
                pem,
                opaque,
            ],
        },
        "safe": "hello world",
    }

    sanitized = redact_secrets(payload)
    # Must not mutate original payload
    assert payload["Authorization"] == "Bearer super-secret-jwt-value"
    assert sanitized["Authorization"] == REDACTED
    assert sanitized["x-api-key"] == REDACTED
    assert sanitized["nested"]["password"] == REDACTED
    assert "topsecret" not in sanitized["nested"]["url"]
    assert "abc123xyz" not in sanitized["nested"]["url"]
    assert "ok=1" in sanitized["nested"]["url"]
    for item in sanitized["nested"]["notes"]:
        assert "123456" not in item
        assert "PRIVATE KEY" not in item
        assert REDACTED in item
    assert sanitized["safe"] == "hello world"
    assert "Bearer [REDACTED]" in redact_text("Header: Bearer my_secret_token_123")

    sink_events: list[AuditEvent] = []
    py_logger = logging.getLogger("kyros_mcp.test_audit")
    audit = AuditLogger(max_events=2, sinks=[sink_events.append], python_logger=py_logger)

    with caplog.at_level(logging.INFO, logger="kyros_mcp.test_audit"):
        audit.log(
            event_type="tool_call",
            session_id="s1",
            operation_id="o1",
            tool_name="web__fetch",
            server_name="web",
            status="succeeded",
            details={"api_key": "sk-proj-secretvalue123456", "url": "https://u:p@host/x"},
        )
        audit.log(
            event_type="tool_call",
            session_id="s1",
            operation_id="o2",
            tool_name="sys__info",
            server_name="system",
            status="succeeded",
        )
        audit.log(
            event_type="tool_call",
            session_id="s1",
            operation_id="o3",
            tool_name="sys__time",
            server_name="system",
            status="succeeded",
        )

    assert len(sink_events) == 3
    assert sink_events[0].details["api_key"] == REDACTED
    assert "u:p@" not in sink_events[0].details["url"]
    assert "sk-proj-secretvalue123456" not in caplog.text
    buffered = audit.events()
    assert [e.operation_id for e in buffered] == ["o2", "o3"]
    assert [e.operation_id for e in audit.events(limit=1)] == ["o3"]


def test_redact_text_preserves_sha256_digests_while_scrubbing_secrets() -> None:
    digest = "a" * 64
    mixed_secret = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2"
    data = {
        "sha256": digest,
        "before_sha256": digest,
        "message": f"Wrote file sha256={digest}",
        "leak": mixed_secret,
        "api_key": digest,  # sensitive key name must still be redacted even if hex
    }
    sanitized = redact_secrets(data)
    assert sanitized["sha256"] == digest
    assert sanitized["before_sha256"] == digest
    assert digest in sanitized["message"]
    assert sanitized["leak"] == REDACTED
    assert sanitized["api_key"] == REDACTED


def test_no_unguarded_posix_only_imports_in_core_library() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "kyros_mcp"
    forbidden = ("import pwd", "import fcntl", "import termios", "import resource", "os.getuid")
    for py_file in src_root.rglob("*.py"):
        content = py_file.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in content, f"Forbidden POSIX-only pattern {needle!r} in {py_file}"
    assert is_finite_json_value({"a": [1, 2.5, True, None, "x"]})
