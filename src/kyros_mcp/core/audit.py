"""Secret-redacting structured audit logger for kyros-mcp."""

from __future__ import annotations

import logging
import re
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from threading import RLock
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_\-.])("
    r"pass(?:word|wd)?|secret|token|api[_\-]?key|auth(?:orization)?|"
    r"bearer|cookie|set[_\-]?cookie|private[_\-]?key|client[_\-]?secret|"
    r"access[_\-]?token|refresh[_\-]?token|session[_\-]?secret|credential|"
    r"x[_\-]?api[_\-]?key|x[_\-]?auth[_\-]?token"
    r")(?:$|[_\-.])",
    re.IGNORECASE,
)

_AUTH_HEADER_VALUE_RE = re.compile(
    r"\b(Bearer|Basic|Token|ApiKey)\s+[A-Za-z0-9._\-+/=]{6,}",
    re.IGNORECASE,
)

_TOKEN_PREFIX_RE = re.compile(
    r"\b("
    r"sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z\-_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|"
    r"hf_[A-Za-z0-9]{16,}"
    r")\b"
)

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)

_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+:[^/\s@]+@)")

_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|api_key|apikey|access_token|secret|password|key)=)([^&\s]+)",
    re.IGNORECASE,
)

_LONG_OPAQUE_SECRET_RE = re.compile(
    r"\b([A-Za-z0-9+/]{40,}={0,2})\b"
)

_STANDARD_HEX_DIGEST_RE = re.compile(
    r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$"
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary/header key name denotes a secret or credential."""
    return bool(_SENSITIVE_KEY_RE.search(key))


def _redact_opaque_match(match: re.Match[str]) -> str:
    token = match.group(1)
    if _STANDARD_HEX_DIGEST_RE.fullmatch(token):
        return token
    return REDACTED


def redact_text(text: str) -> str:
    """Scrub bearer tokens, known API key prefixes, PEM blocks, URL userinfo, and long secrets."""
    result = _PEM_KEY_RE.sub(REDACTED, text)
    result = _URL_USERINFO_RE.sub(rf"\1{REDACTED}@", result)
    result = _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", result)
    result = _AUTH_HEADER_VALUE_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", result)
    result = _TOKEN_PREFIX_RE.sub(REDACTED, result)
    result = _LONG_OPAQUE_SECRET_RE.sub(_redact_opaque_match, result)
    return result


def redact_secrets(value: Any, *, _depth: int = 0, _max_depth: int = 16) -> Any:
    """Return a deep, JSON-safe copy of *value* with sensitive keys and secret patterns redacted."""
    if _depth > _max_depth:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, BaseModel):
        return redact_secrets(
            value.model_dump(mode="json"),
            _depth=_depth + 1,
            _max_depth=_max_depth,
        )
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = redact_secrets(v, _depth=_depth + 1, _max_depth=_max_depth)
        return sanitized
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact_secrets(item, _depth=_depth + 1, _max_depth=_max_depth) for item in value]
    return redact_text(str(value))


class AuditEvent(BaseModel):
    """Structured audit log entry with secret-redacted details."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: str
    session_id: str
    operation_id: str
    tool_name: str | None = None
    server_name: str | None = None
    status: str = ""
    reason: str | None = None
    duration_ms: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


AuditSink = Callable[[AuditEvent], None]


class AuditLogger:
    """Thread-safe secret-redacting audit logger with ring buffer and pluggable sinks."""

    def __init__(
        self,
        *,
        max_events: int = 1000,
        sinks: Sequence[AuditSink] | None = None,
        python_logger: logging.Logger | None = None,
    ) -> None:
        if max_events < 1:
            raise ValueError("max_events must be >= 1")
        self._events: deque[AuditEvent] = deque(maxlen=max_events)
        self._sinks: list[AuditSink] = list(sinks or ())
        self._python_logger = python_logger
        self._lock = RLock()

    def add_sink(self, sink: AuditSink) -> None:
        """Attach an additional synchronous audit sink."""
        with self._lock:
            self._sinks.append(sink)

    def log(
        self,
        *,
        event_type: str,
        session_id: str,
        operation_id: str,
        tool_name: str | None = None,
        server_name: str | None = None,
        status: str = "",
        reason: str | None = None,
        duration_ms: float | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> AuditEvent:
        """Record a redacted audit event and forward it to configured sinks."""
        raw_details = dict(details) if details else {}
        redacted_details = redact_secrets(raw_details)
        if not isinstance(redacted_details, dict):
            redacted_details = {"value": redacted_details}

        event = AuditEvent(
            event_type=redact_text(event_type),
            session_id=session_id,
            operation_id=operation_id,
            tool_name=tool_name,
            server_name=server_name,
            status=status,
            reason=redact_text(reason) if reason is not None else None,
            duration_ms=duration_ms,
            details=redacted_details,
        )
        with self._lock:
            self._events.append(event)
            sinks = tuple(self._sinks)
        for sink in sinks:
            sink(event)
        if self._python_logger is not None:
            self._python_logger.info(
                "kyros_mcp.audit event=%s tool=%s server=%s status=%s reason=%s",
                event.event_type,
                event.tool_name or "-",
                event.server_name or "-",
                event.status or "-",
                event.reason or "-",
            )
        return event

    def events(self, *, limit: int | None = None) -> list[AuditEvent]:
        """Return buffered events oldest-first (or the most recent *limit* events)."""
        with self._lock:
            items = list(self._events)
        if limit is not None:
            if limit <= 0:
                return []
            return items[-limit:]
        return items

    def clear(self) -> None:
        """Clear all buffered events."""
        with self._lock:
            self._events.clear()


__all__ = [
    "REDACTED",
    "AuditEvent",
    "AuditLogger",
    "AuditSink",
    "is_sensitive_key",
    "redact_secrets",
    "redact_text",
]
