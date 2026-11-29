"""Core contracts, outcome types, and trusted host execution context for kyros-mcp."""

from __future__ import annotations

import math
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

RiskLevel = Literal["low", "medium", "high"]
AccessMode = Literal["read", "write"]
ToolStatus = Literal[
    "succeeded",
    "failed",
    "partial",
    "cancelled",
    "needs_clarification",
    "confirmation_required",
    "unsupported",
]
EffectState = Literal["none", "requested", "verified", "failed", "unknown"]
SideEffectKind = Literal["none", "local", "system", "network_request", "external"]
EvidenceKind = Literal["observation", "command", "file", "measurement", "network"]
UncertaintyKind = Literal["none", "unverified", "unknown", "incomplete"]
ExecutionPurpose = Literal["action", "confirmation", "information", "clarification"]

CONTROL_OUTCOME_FIELDS: frozenset[str] = frozenset(
    {
        "operation_id",
        "confirmation_id",
        "confirmation_expires_at",
        "pending_arguments",
    }
)


def is_finite_json_value(value: Any, *, _depth: int = 0, _max_depth: int = 32) -> bool:
    """Return True if *value* is strictly finite JSON (no NaN/Inf, no non-str dict keys)."""
    if _depth > _max_depth:
        return False
    if value is None or type(value) in (bool, str, int):
        return True
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is list:
        return all(
            is_finite_json_value(item, _depth=_depth + 1, _max_depth=_max_depth)
            for item in value
        )
    if type(value) is dict:
        return all(
            type(k) is str
            and is_finite_json_value(v, _depth=_depth + 1, _max_depth=_max_depth)
            for k, v in value.items()
        )
    return False


def is_effectful_side_effect(side_effect: SideEffectKind) -> bool:
    """Return True for side-effect kinds that mutate local, system, or external state."""
    return side_effect in {"local", "system", "external"}


class Evidence(BaseModel):
    """Structured observation or proof supporting a tool outcome."""

    model_config = ConfigDict(extra="forbid")

    source: str
    kind: EvidenceKind = "observation"
    reference: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    verified: bool = False

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Evidence.source must be non-empty")
        return value

    @field_validator("data")
    @classmethod
    def _validate_data(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not is_finite_json_value(value):
            raise ValueError("Evidence.data must contain only finite JSON values")
        return value


class Uncertainty(BaseModel):
    """Structured uncertainty metadata when an outcome cannot be fully verified."""

    model_config = ConfigDict(extra="forbid")

    kind: UncertaintyKind = "unknown"
    reason: str | None = None
    effect_state: EffectState | None = None


class ToolOutcome(BaseModel):
    """Canonical structured result returned by every tool and hub execution."""

    model_config = ConfigDict(extra="forbid")

    status: ToolStatus
    tool_name: str = ""
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = None
    message: str = ""
    options: list[dict[str, Any]] = Field(default_factory=list)
    retryable: bool = False
    effect_state: EffectState | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    uncertainty: Uncertainty | None = None

    # Internal host-owned control fields (stripped by wire_projection).
    operation_id: str | None = None
    confirmation_id: str | None = None
    confirmation_expires_at: float | None = None
    pending_arguments: dict[str, Any] | None = None

    @field_validator("before", "after", "pending_arguments")
    @classmethod
    def _validate_optional_json_dict(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is not None and not is_finite_json_value(value):
            raise ValueError("Field must contain only finite JSON values")
        return value

    @field_validator("data")
    @classmethod
    def _validate_data_dict(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not is_finite_json_value(value):
            raise ValueError("ToolOutcome.data must contain only finite JSON values")
        return value

    @field_validator("options")
    @classmethod
    def _validate_options(cls, value: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not all(is_finite_json_value(item) for item in value):
            raise ValueError("ToolOutcome.options must contain only finite JSON objects")
        return value

    @field_validator("confirmation_expires_at")
    @classmethod
    def _validate_expires_at(cls, value: float | None) -> float | None:
        if value is not None and not math.isfinite(value):
            raise ValueError("confirmation_expires_at must be finite")
        return value

    def wire_projection(self) -> dict[str, Any]:
        """Return a wire-safe dict with all internal control fields stripped."""
        return self.model_dump(
            mode="json",
            exclude_none=True,
            exclude=set(CONTROL_OUTCOME_FIELDS),
        )


class ExecutionContext(BaseModel):
    """Trusted host-side execution context. Never construct from model tool arguments."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str = Field(default_factory=lambda: uuid4().hex)
    operation_id: str = Field(default_factory=lambda: uuid4().hex)
    purpose: ExecutionPurpose = "action"
    caller: str = "host"
    confirmed: bool = False
    confirmation_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("session_id", "operation_id", "caller")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Context identifier must be non-empty")
        return value

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not is_finite_json_value(value):
            raise ValueError("ExecutionContext.metadata must contain only finite JSON values")
        return value

    def with_confirmation(self, confirmation_id: str) -> ExecutionContext:
        """Return a copy of this context bound to a confirmation token."""
        return self.model_copy(
            update={
                "purpose": "confirmation",
                "confirmed": True,
                "confirmation_id": confirmation_id,
            }
        )

    def new_operation(self) -> ExecutionContext:
        """Return a fresh operation context within the same session."""
        return self.model_copy(
            update={
                "operation_id": uuid4().hex,
                "purpose": "action",
                "confirmed": False,
                "confirmation_id": None,
            }
        )


__all__ = [
    "CONTROL_OUTCOME_FIELDS",
    "AccessMode",
    "EffectState",
    "Evidence",
    "EvidenceKind",
    "ExecutionContext",
    "ExecutionPurpose",
    "RiskLevel",
    "SideEffectKind",
    "ToolOutcome",
    "ToolStatus",
    "Uncertainty",
    "UncertaintyKind",
    "is_effectful_side_effect",
    "is_finite_json_value",
]
