"""Tests for PolicyEngine, ConfirmationManager, and wire validation."""

from __future__ import annotations

from types import SimpleNamespace

from pydantic import BaseModel

from kyros_mcp.core import Evidence, ExecutionContext, ToolMetadata, ToolOutcome
from kyros_mcp.security import (
    ConfirmationManager,
    Permissions,
    PolicyEngine,
    validate_builtin_call_result,
    validate_external_call_result,
)


class _DummyArgs(BaseModel):
    path: str


def _make_meta(**overrides: object) -> ToolMetadata:
    base: dict[str, object] = {
        "name": "workspace__write_file",
        "description": "Write a file",
        "access": "write",
        "risk": "medium",
        "network": False,
        "private_data": False,
        "requires_confirmation": False,
        "timeout_seconds": 10.0,
        "max_output_bytes": 4096,
        "side_effect": "local",
        "input_model": _DummyArgs,
    }
    base.update(overrides)
    return ToolMetadata(**base)  # type: ignore[arg-type]


def test_policy_engine_gates() -> None:
    engine = PolicyEngine()
    ctx = ExecutionContext(session_id="s1", operation_id="op1")

    # Information/clarification purpose blocked
    info_ctx = ExecutionContext(session_id="s1", operation_id="op1", purpose="information")
    res = engine.evaluate(
        _make_meta(access="read", risk="low", side_effect="none"),
        info_ctx,
        permissions=Permissions.permissive(),
    )
    assert not res.allowed and res.reason == "purpose_not_executable"

    # Write blocked by default
    res = engine.evaluate(_make_meta(), ctx, permissions=Permissions())
    assert not res.allowed and res.reason == "write_not_allowed"

    # Network blocked when allow_network=False
    res = engine.evaluate(
        _make_meta(name="web__fetch", access="read", network=True, side_effect="network_request"),
        ctx,
        permissions=Permissions(allow_write=True, allow_network=False),
    )
    assert not res.allowed and res.reason == "network_not_allowed"

    # Private data blocked when allow_private_data=False
    res = engine.evaluate(
        _make_meta(access="read", private_data=True, side_effect="none"),
        ctx,
        permissions=Permissions(allow_private_data=False),
    )
    assert not res.allowed and res.reason == "private_data_not_allowed"

    # External servers blocked when allow_external_servers=False
    res = engine.evaluate(
        _make_meta(name="ext__tool", access="read", side_effect="external"),
        ctx,
        permissions=Permissions(allow_external_servers=False),
        is_external=True,
        server_name="ext",
    )
    assert not res.allowed and res.reason == "external_servers_disabled"

    # denied_tools & allowed_servers
    res = engine.evaluate(
        _make_meta(access="read", side_effect="none"),
        ctx,
        permissions=Permissions(denied_tools=frozenset({"workspace__write_file"})),
    )
    assert not res.allowed and res.reason == "tool_denied"

    res = engine.evaluate(
        _make_meta(access="read", side_effect="none"),
        ctx,
        permissions=Permissions(allowed_servers=frozenset({"system"})),
        server_name="workspace",
    )
    assert not res.allowed and res.reason == "server_not_allowed"

    # max_risk enforcement
    res = engine.evaluate(
        _make_meta(access="read", risk="high", side_effect="none"),
        ctx,
        permissions=Permissions.read_only(),
    )
    assert not res.allowed and res.reason == "risk_exceeds_max"

    # High risk or requires_confirmation triggers confirmation_required unless confirmed
    res = engine.evaluate(
        _make_meta(risk="high", requires_confirmation=True),
        ctx,
        permissions=Permissions.permissive(),
    )
    assert not res.allowed
    assert res.reason == "confirmation_required"
    assert res.requires_confirmation is True

    confirmed = ctx.with_confirmation("cid")
    res = engine.evaluate(
        _make_meta(risk="high", requires_confirmation=True),
        confirmed,
        permissions=Permissions.permissive(),
    )
    assert res.allowed and res.reason == "allowed"


def test_confirmation_manager_replay_tamper_expiry_and_mismatch() -> None:
    now = 100.0

    def clock() -> float:
        return now

    mgr = ConfirmationManager(ttl_seconds=30.0, clock=clock)

    # Happy path one-time consume
    c1 = mgr.issue(
        session_id="s1",
        operation_id="op1",
        tool_name="workspace__delete",
        arguments={"path": "a.txt"},
        fingerprint="workspace",
    )
    ok = mgr.consume(
        c1.confirmation_id,
        session_id="s1",
        operation_id="op1",
        tool_name="workspace__delete",
        arguments={"path": "a.txt"},
        fingerprint="workspace",
    )
    assert ok.valid is True and ok.reason == "verified"

    # Replay fails closed
    replay = mgr.consume(
        c1.confirmation_id,
        session_id="s1",
        operation_id="op1",
        tool_name="workspace__delete",
        arguments={"path": "a.txt"},
        fingerprint="workspace",
    )
    assert replay.valid is False and replay.reason == "unknown_or_used"

    # Argument tamper invalidates token immediately (even original args cannot replay after)
    c2 = mgr.issue(
        session_id="s1",
        operation_id="op2",
        tool_name="workspace__delete",
        arguments={"path": "a.txt"},
        fingerprint="workspace",
    )
    tamper = mgr.consume(
        c2.confirmation_id,
        session_id="s1",
        operation_id="op2",
        tool_name="workspace__delete",
        arguments={"path": "b.txt"},
        fingerprint="workspace",
    )
    assert tamper.valid is False and tamper.reason == "arguments_tampered"
    after_tamper = mgr.consume(
        c2.confirmation_id,
        session_id="s1",
        operation_id="op2",
        tool_name="workspace__delete",
        arguments={"path": "a.txt"},
        fingerprint="workspace",
    )
    assert after_tamper.valid is False and after_tamper.reason == "unknown_or_used"

    # Session, operation, tool, and fingerprint mismatches fail closed
    for field, wrong_kwargs in [
        ("session_mismatch", {"session_id": "s2"}),
        ("operation_mismatch", {"operation_id": "op-wrong"}),
        ("tool_mismatch", {"tool_name": "workspace__other"}),
        ("fingerprint_mismatch", {"fingerprint": "other-fp"}),
    ]:
        ch = mgr.issue(
            session_id="s1",
            operation_id="op3",
            tool_name="workspace__delete",
            arguments={"path": "c.txt"},
            fingerprint="workspace",
        )
        kwargs: dict[str, object] = {
            "session_id": "s1",
            "operation_id": "op3",
            "tool_name": "workspace__delete",
            "arguments": {"path": "c.txt"},
            "fingerprint": "workspace",
        }
        kwargs.update(wrong_kwargs)
        check = mgr.consume(ch.confirmation_id, **kwargs)  # type: ignore[arg-type]
        assert check.valid is False and check.reason == field

    # Expiry check
    c3 = mgr.issue(
        session_id="s1",
        operation_id="op4",
        tool_name="workspace__delete",
        arguments={"path": "d.txt"},
        fingerprint="workspace",
    )
    now += 31.0
    expired = mgr.consume(
        c3.confirmation_id,
        session_id="s1",
        operation_id="op4",
        tool_name="workspace__delete",
        arguments={"path": "d.txt"},
        fingerprint="workspace",
    )
    assert expired.valid is False and expired.reason == "expired"


def test_validation_builtin_and_external_outputs() -> None:
    meta = _make_meta(max_output_bytes=512, side_effect="local")

    # Control field smuggling rejected
    smuggled = SimpleNamespace(
        is_error=False,
        structured_content={
            "status": "succeeded",
            "tool_name": meta.name,
            "effect_state": "verified",
            "evidence": [{"source": meta.name, "kind": "file", "verified": True}],
            "confirmation_id": "forged-id",
        },
    )
    out = validate_builtin_call_result(smuggled, meta)
    assert out.status == "partial"
    assert out.error_code == "mcp_invalid_response"
    assert out.retryable is False

    # Missing verification evidence for effectful tool rejected
    unverified = SimpleNamespace(
        is_error=False,
        structured_content={
            "status": "succeeded",
            "tool_name": meta.name,
            "effect_state": "requested",
        },
    )
    out = validate_builtin_call_result(unverified, meta)
    assert out.status == "partial"
    assert out.error_code == "verification_evidence_missing"
    assert out.retryable is False

    # Oversized builtin output rejected fail-closed
    oversized = SimpleNamespace(
        is_error=False,
        structured_content={
            "status": "succeeded",
            "tool_name": meta.name,
            "effect_state": "verified",
            "evidence": [{"source": meta.name, "kind": "file", "verified": True}],
            "data": {"blob": "x" * 1000},
        },
    )
    out = validate_builtin_call_result(oversized, meta)
    assert out.status == "partial"
    assert out.error_code == "output_limit_exceeded"
    assert out.retryable is False

    # Valid builtin output accepted
    valid_outcome = ToolOutcome(
        status="succeeded",
        tool_name=meta.name,
        effect_state="verified",
        evidence=[Evidence(source=meta.name, kind="file", verified=True)],
        message="Written",
    )
    valid_wire = SimpleNamespace(
        is_error=False,
        structured_content=valid_outcome.wire_projection(),
    )
    out = validate_builtin_call_result(valid_wire, meta)
    assert out.status == "succeeded" and out.effect_state == "verified"

    # External validation strips control fields, checks size, handles text & is_error
    ext_meta = _make_meta(
        name="ext__search",
        access="read",
        side_effect="external",
        max_output_bytes=512,
    )
    ext_ok = SimpleNamespace(
        is_error=False,
        content=[SimpleNamespace(type="text", text="result-line")],
        structured_content={"count": 1, "confirmation_id": "ignored", "operation_id": "ignored"},
    )
    ext_out = validate_external_call_result(ext_ok, ext_meta)
    assert ext_out.status == "succeeded"
    assert ext_out.confirmation_id is None
    assert "confirmation_id" not in ext_out.data["structured"]
    assert ext_out.data["structured"] == {"count": 1}

    ext_too_big = SimpleNamespace(
        is_error=False,
        content=[SimpleNamespace(type="text", text="y" * 800)],
        structured_content=None,
    )
    ext_capped = validate_external_call_result(ext_too_big, ext_meta)
    assert ext_capped.status == "partial"
    assert ext_capped.error_code == "output_limit_exceeded"
    assert ext_capped.retryable is False
