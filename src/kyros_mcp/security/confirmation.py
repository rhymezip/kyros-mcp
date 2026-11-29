"""One-time cryptographic confirmation challenge/verification manager."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from threading import RLock
from typing import Any

from pydantic import BaseModel, ConfigDict


def canonical_arguments_hash(arguments: Mapping[str, Any]) -> str:
    """Compute SHA-256 hex digest of type-strict canonical JSON arguments."""
    encoded = json.dumps(
        dict(arguments),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ConfirmationChallenge(BaseModel):
    """Issued one-time confirmation challenge bound to exact execution parameters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    confirmation_id: str
    session_id: str
    operation_id: str
    tool_name: str
    arguments_sha256: str
    fingerprint: str
    expires_at: float


class ConfirmationVerification(BaseModel):
    """Result of consuming a one-time confirmation token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    reason: str


@dataclass(slots=True)
class _PendingConfirmation:
    session_id: str
    operation_id: str
    tool_name: str
    arguments_sha256: str
    fingerprint: str
    expires_at: float


class ConfirmationManager:
    """One-time, TTL-bounded confirmation token issuer and fail-closed verifier."""

    def __init__(
        self,
        *,
        ttl_seconds: float = 60.0,
        max_pending: int = 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        if max_pending < 1:
            raise ValueError("max_pending must be >= 1")
        self._ttl_seconds = float(ttl_seconds)
        self._max_pending = max_pending
        self._clock = clock
        self._pending: dict[str, _PendingConfirmation] = {}
        self._lock = RLock()

    def _prune_expired_locked(self, now: float) -> None:
        expired = [cid for cid, entry in self._pending.items() if now >= entry.expires_at]
        for cid in expired:
            self._pending.pop(cid, None)

    def issue(
        self,
        *,
        session_id: str,
        operation_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        fingerprint: str = "",
        ttl_seconds: float | None = None,
    ) -> ConfirmationChallenge:
        """Issue a cryptographically random one-time confirmation challenge."""
        effective_ttl = self._ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if effective_ttl <= 0:
            raise ValueError("ttl_seconds must be > 0")
        args_hash = canonical_arguments_hash(arguments)
        now = self._clock()
        expires_at = now + effective_ttl
        confirmation_id = secrets.token_urlsafe(32)

        with self._lock:
            self._prune_expired_locked(now)
            if len(self._pending) >= self._max_pending:
                oldest_key = next(iter(self._pending))
                self._pending.pop(oldest_key, None)
            self._pending[confirmation_id] = _PendingConfirmation(
                session_id=session_id,
                operation_id=operation_id,
                tool_name=tool_name,
                arguments_sha256=args_hash,
                fingerprint=fingerprint,
                expires_at=expires_at,
            )

        return ConfirmationChallenge(
            confirmation_id=confirmation_id,
            session_id=session_id,
            operation_id=operation_id,
            tool_name=tool_name,
            arguments_sha256=args_hash,
            fingerprint=fingerprint,
            expires_at=expires_at,
        )

    def consume(
        self,
        confirmation_id: str,
        *,
        session_id: str,
        operation_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        fingerprint: str = "",
    ) -> ConfirmationVerification:
        """Verify and atomically consume a confirmation token. Fail-closed on any mismatch."""
        if not confirmation_id:
            return ConfirmationVerification(valid=False, reason="missing")

        args_hash = canonical_arguments_hash(arguments)
        now = self._clock()

        with self._lock:
            # Always pop first: any replay, mismatch, or expiry immediately invalidates the token.
            record = self._pending.pop(confirmation_id, None)

        if record is None:
            return ConfirmationVerification(valid=False, reason="unknown_or_used")
        if now >= record.expires_at:
            return ConfirmationVerification(valid=False, reason="expired")
        if not secrets.compare_digest(record.session_id, session_id):
            return ConfirmationVerification(valid=False, reason="session_mismatch")
        if not secrets.compare_digest(record.operation_id, operation_id):
            return ConfirmationVerification(valid=False, reason="operation_mismatch")
        if not secrets.compare_digest(record.tool_name, tool_name):
            return ConfirmationVerification(valid=False, reason="tool_mismatch")
        if not secrets.compare_digest(record.arguments_sha256, args_hash):
            return ConfirmationVerification(valid=False, reason="arguments_tampered")
        if not secrets.compare_digest(record.fingerprint, fingerprint):
            return ConfirmationVerification(valid=False, reason="fingerprint_mismatch")
        return ConfirmationVerification(valid=True, reason="verified")

    def revoke(self, confirmation_id: str) -> bool:
        """Revoke a pending confirmation token if present."""
        with self._lock:
            return self._pending.pop(confirmation_id, None) is not None

    def revoke_session(self, session_id: str) -> int:
        """Revoke all pending confirmation tokens belonging to *session_id*."""
        with self._lock:
            to_delete = [
                cid
                for cid, entry in self._pending.items()
                if secrets.compare_digest(entry.session_id, session_id)
            ]
            for cid in to_delete:
                self._pending.pop(cid, None)
            return len(to_delete)

    def pending_count(self) -> int:
        """Return count of currently stored (non-pruned) pending confirmations."""
        with self._lock:
            self._prune_expired_locked(self._clock())
            return len(self._pending)


__all__ = [
    "ConfirmationChallenge",
    "ConfirmationManager",
    "ConfirmationVerification",
    "canonical_arguments_hash",
]
