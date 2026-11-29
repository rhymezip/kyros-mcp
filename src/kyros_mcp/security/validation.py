"""Strict JSON-finite and fail-closed wire validation for built-in and external MCP outputs."""

from __future__ import annotations

import json
from copy import deepcopy
from typing import Any

from pydantic import ValidationError

from kyros_mcp.core.contracts import (
    CONTROL_OUTCOME_FIELDS,
    Evidence,
    SideEffectKind,
    ToolOutcome,
    ToolStatus,
    is_effectful_side_effect,
    is_finite_json_value,
)
from kyros_mcp.core.specs import ToolMetadata


def canonical_json(value: Any) -> str:
    """Serialize *value* as strict finite canonical JSON."""
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def fail_closed_outcome(
    tool_name: str,
    error_code: str,
    *,
    side_effect: SideEffectKind = "none",
    dispatched: bool = True,
    message: str | None = None,
) -> ToolOutcome:
    """Construct a fail-closed ToolOutcome with retryable=False and uncertain state tracking."""
    uncertain = dispatched and is_effectful_side_effect(side_effect)
    if message is None:
        if error_code == "output_limit_exceeded":
            message = "Tool output exceeded max_output_bytes limit."
        elif error_code == "mcp_timeout":
            message = "Tool call timed out."
        elif error_code == "tool_cancelled":
            message = "Tool call was cancelled."
        else:
            message = "Tool execution failed or returned an invalid response."

    status: ToolStatus
    if error_code == "tool_cancelled":
        status = "cancelled"
    elif uncertain:
        status = "partial"
    else:
        status = "failed"
    return ToolOutcome(
        status=status,
        tool_name=tool_name,
        error_code=error_code,
        retryable=False,
        effect_state="unknown" if uncertain else None,
        message=message,
    )


def validate_builtin_call_result(
    result: Any,
    metadata: ToolMetadata,
    *,
    dispatched: bool = True,
) -> ToolOutcome:
    """Strictly validate an in-process built-in MCP CallToolResult into a ToolOutcome."""
    if result is None:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    is_error = getattr(result, "is_error", False)
    if type(is_error) is not bool or is_error:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    raw = getattr(result, "structured_content", None)
    if type(raw) is not dict or not is_finite_json_value(raw):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    # Wire payloads must never smuggle host-owned control fields.
    if any(field in raw for field in CONTROL_OUTCOME_FIELDS):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    try:
        wire_bytes = len(canonical_json(raw).encode("utf-8"))
    except (TypeError, ValueError):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    if wire_bytes > metadata.max_output_bytes:
        return fail_closed_outcome(
            metadata.name,
            "output_limit_exceeded",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    try:
        outcome = ToolOutcome.model_validate(deepcopy(raw))
    except (ValidationError, TypeError, ValueError):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    if outcome.tool_name != metadata.name or outcome.retryable is not False:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    if (
        is_effectful_side_effect(metadata.side_effect)
        and outcome.status == "succeeded"
        and (
            outcome.effect_state != "verified"
            or not any(item.verified for item in outcome.evidence)
        )
    ):
        return fail_closed_outcome(
            metadata.name,
            "verification_evidence_missing",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    normalized = outcome.model_copy(deep=True, update={"retryable": False})
    try:
        total_bytes = len(normalized.model_dump_json().encode("utf-8"))
    except (TypeError, ValueError):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )
    if total_bytes > metadata.max_output_bytes:
        return fail_closed_outcome(
            metadata.name,
            "output_limit_exceeded",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )
    return normalized


def _extract_content_items(content: Any) -> tuple[list[dict[str, Any]], str] | None:
    if content is None:
        return [], ""
    if not isinstance(content, list):
        return None
    items: list[dict[str, Any]] = []
    texts: list[str] = []
    for block in content:
        block_type = getattr(block, "type", None)
        if block_type == "text":
            text = getattr(block, "text", None)
            if type(text) is not str:
                return None
            items.append({"type": "text", "text": text})
            texts.append(text)
        elif isinstance(block, dict):
            if not is_finite_json_value(block):
                return None
            items.append(deepcopy(block))
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                texts.append(block["text"])
        elif hasattr(block, "model_dump"):
            dumped = block.model_dump(mode="json", exclude_none=True)
            if not is_finite_json_value(dumped):
                return None
            items.append(dumped)
        else:
            return None
    return items, "\n".join(part for part in texts if part)


def validate_external_call_result(
    result: Any,
    metadata: ToolMetadata,
    *,
    dispatched: bool = True,
) -> ToolOutcome:
    """Validate untrusted external MCP CallToolResult into a bounded, fail-closed ToolOutcome."""
    if result is None:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    is_error = getattr(result, "is_error", False)
    if type(is_error) is not bool:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    raw_structured = getattr(result, "structured_content", None)
    if raw_structured is not None:
        if type(raw_structured) is not dict or not is_finite_json_value(raw_structured):
            return fail_closed_outcome(
                metadata.name,
                "mcp_invalid_response",
                side_effect=metadata.side_effect,
                dispatched=dispatched,
            )
        sanitized_structured: dict[str, Any] | None = {
            k: deepcopy(v) for k, v in raw_structured.items() if k not in CONTROL_OUTCOME_FIELDS
        }
    else:
        sanitized_structured = None

    extracted = _extract_content_items(getattr(result, "content", None))
    if extracted is None:
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )
    content_items, combined_text = extracted

    payload: dict[str, Any] = {}
    if sanitized_structured is not None:
        payload["structured"] = sanitized_structured
    if content_items:
        payload["content"] = content_items

    try:
        wire_bytes = len(
            canonical_json({"payload": payload, "message": combined_text}).encode("utf-8")
        )
    except (TypeError, ValueError):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    if wire_bytes > metadata.max_output_bytes:
        return fail_closed_outcome(
            metadata.name,
            "output_limit_exceeded",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )

    if is_error:
        return ToolOutcome(
            status="failed",
            tool_name=metadata.name,
            data=payload,
            error_code="external_tool_error",
            retryable=False,
            effect_state="failed" if is_effectful_side_effect(metadata.side_effect) else None,
            message=combined_text or "External MCP tool reported an error.",
        )

    outcome = ToolOutcome(
        status="succeeded",
        tool_name=metadata.name,
        data=payload,
        retryable=False,
        effect_state="verified" if is_effectful_side_effect(metadata.side_effect) else None,
        message=combined_text,
        evidence=[
            Evidence(
                source=metadata.name,
                kind="observation",
                reference="external_mcp_result",
                verified=True,
            )
        ],
    )
    try:
        total_bytes = len(outcome.model_dump_json().encode("utf-8"))
    except (TypeError, ValueError):
        return fail_closed_outcome(
            metadata.name,
            "mcp_invalid_response",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )
    if total_bytes > metadata.max_output_bytes:
        return fail_closed_outcome(
            metadata.name,
            "output_limit_exceeded",
            side_effect=metadata.side_effect,
            dispatched=dispatched,
        )
    return outcome


__all__ = [
    "canonical_json",
    "fail_closed_outcome",
    "validate_builtin_call_result",
    "validate_external_call_result",
]
