"""Cross-platform path-jail enforcement, workspace grants, atomic writes, and change ledger."""

from __future__ import annotations

import base64
import difflib
import hashlib
import json
import ntpath
import os
import posixpath
import re
import tempfile
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any, Literal
from uuid import uuid4

DEFAULT_MAX_FILE_BYTES = 512_000
DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "__pycache__",
    }
)
BLOCKED_VCS_DIRS: frozenset[str] = frozenset({".git", ".hg", ".svn"})

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

ChangeState = Literal["applied", "rolled_back"]


class WorkspaceSecurityError(ValueError):
    """Raised when a path or workspace grant violates security boundaries."""


PathSecurityError = WorkspaceSecurityError


class RollbackConflictError(RuntimeError):
    """Raised when a file changed externally after a recorded write."""


class ChangeNotFoundError(KeyError):
    """Raised when a requested change_id does not exist in the ledger."""


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def is_binary_bytes(data: bytes) -> bool:
    """Return True if *data* contains NUL bytes or is not valid UTF-8 text."""
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _validate_grant_root(root: Path) -> Path:
    resolved = Path(root).expanduser().resolve()
    if resolved == resolved.parent or len(resolved.parts) <= 1:
        raise WorkspaceSecurityError(
            f"Refusing to grant filesystem root as workspace: {resolved}"
        )
    try:
        home = Path.home().resolve()
    except RuntimeError:
        home = None
    if home is not None and resolved == home:
        raise WorkspaceSecurityError(
            f"Refusing to grant user home directory as workspace: {resolved}"
        )
    if not resolved.exists() or not resolved.is_dir():
        raise WorkspaceSecurityError(
            f"Workspace root must be an existing directory: {resolved}"
        )
    return resolved


@dataclass(frozen=True, slots=True)
class WorkspaceGrant:
    """Host-owned capability grant restricting workspace access to a single root."""

    root: Path
    writable: bool = False
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    ignored_dirs: frozenset[str] = field(default=DEFAULT_IGNORED_DIRS)

    def __post_init__(self) -> None:
        resolved = Path(self.root).expanduser().resolve()
        if self.max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be > 0")
        object.__setattr__(self, "root", resolved)
        object.__setattr__(self, "ignored_dirs", frozenset(self.ignored_dirs))


class WorkspaceGrantManager:
    """Thread-safe host/UI-owned registry of per-session and default workspace grants."""

    def __init__(self, *, default_grant: WorkspaceGrant | None = None) -> None:
        self._lock = RLock()
        self._grants: dict[str, WorkspaceGrant] = {}
        self._revoked_sessions: set[str] = set()
        self._default_grant: WorkspaceGrant | None = None
        if default_grant is not None:
            self.set_default(
                default_grant.root,
                writable=default_grant.writable,
                max_file_bytes=default_grant.max_file_bytes,
                ignored_dirs=default_grant.ignored_dirs,
            )

    @property
    def default_grant(self) -> WorkspaceGrant | None:
        with self._lock:
            return self._default_grant

    def set_default(
        self,
        root: Path | str,
        *,
        writable: bool = False,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ignored_dirs: frozenset[str] | set[str] | None = None,
    ) -> WorkspaceGrant:
        """Configure the fallback grant used for sessions without an explicit override."""
        safe_root = _validate_grant_root(Path(root))
        grant = WorkspaceGrant(
            root=safe_root,
            writable=writable,
            max_file_bytes=max_file_bytes,
            ignored_dirs=frozenset(ignored_dirs)
            if ignored_dirs is not None
            else DEFAULT_IGNORED_DIRS,
        )
        with self._lock:
            self._default_grant = grant
        return grant

    def clear_default(self) -> None:
        """Remove the default workspace grant."""
        with self._lock:
            self._default_grant = None

    def grant(
        self,
        session_id: str,
        root: Path | str,
        *,
        writable: bool = False,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        ignored_dirs: frozenset[str] | set[str] | None = None,
    ) -> WorkspaceGrant:
        """Bind a verified workspace root grant to *session_id*."""
        sid = session_id.strip()
        if not sid:
            raise ValueError("session_id must be non-empty")
        safe_root = _validate_grant_root(Path(root))
        entry = WorkspaceGrant(
            root=safe_root,
            writable=writable,
            max_file_bytes=max_file_bytes,
            ignored_dirs=frozenset(ignored_dirs)
            if ignored_dirs is not None
            else DEFAULT_IGNORED_DIRS,
        )
        with self._lock:
            self._revoked_sessions.discard(sid)
            self._grants[sid] = entry
        return entry

    def revoke(self, session_id: str) -> bool:
        """Revoke workspace access for *session_id* (blocks default fallback too)."""
        sid = session_id.strip()
        if not sid:
            return False
        with self._lock:
            existed = sid in self._grants or (
                self._default_grant is not None and sid not in self._revoked_sessions
            )
            self._grants.pop(sid, None)
            self._revoked_sessions.add(sid)
        return existed

    def get(self, session_id: str) -> WorkspaceGrant | None:
        """Return the effective WorkspaceGrant for *session_id*, or None if ungranted/revoked."""
        sid = session_id.strip()
        if not sid:
            return None
        with self._lock:
            if sid in self._revoked_sessions:
                return None
            if sid in self._grants:
                return self._grants[sid]
            return self._default_grant


def _is_within_root(candidate: Path, root_resolved: Path) -> bool:
    return candidate == root_resolved or candidate.is_relative_to(root_resolved)


def _has_blocked_vcs_component(resolved: Path, root_resolved: Path) -> bool:
    rel_parts = resolved.relative_to(root_resolved).parts
    return any(part.lower() in BLOCKED_VCS_DIRS for part in rel_parts)


def resolve_jailed_path(root: Path, relative_path: str, *, must_exist: bool = False) -> Path:
    """Resolve *relative_path* strictly inside *root*, blocking all cross-platform escapes."""
    if not isinstance(relative_path, str):
        raise WorkspaceSecurityError("relative_path must be a string")
    if "\x00" in relative_path:
        raise WorkspaceSecurityError("Path contains null byte")
    if not relative_path:
        raise WorkspaceSecurityError("Path must not be empty")

    # Reject POSIX absolute, Windows drive-qualified, and Windows UNC paths on every OS.
    if relative_path.startswith(("/", "\\")):
        raise WorkspaceSecurityError(f"Absolute or UNC paths are forbidden: {relative_path!r}")
    if _DRIVE_PREFIX_RE.match(relative_path):
        raise WorkspaceSecurityError(f"Drive-prefixed paths are forbidden: {relative_path!r}")
    if (
        posixpath.isabs(relative_path)
        or ntpath.isabs(relative_path)
        or ntpath.splitdrive(relative_path)[0] != ""
        or Path(relative_path).is_absolute()
    ):
        raise WorkspaceSecurityError(f"Absolute paths are forbidden: {relative_path!r}")

    normalized = relative_path.replace("\\", "/")
    raw_segments = normalized.split("/")
    parts: list[str] = []
    for seg in raw_segments:
        if seg in ("", "."):
            continue
        if seg == "..":
            raise WorkspaceSecurityError(f"Parent traversal ('..') is forbidden: {relative_path!r}")
        if _DRIVE_PREFIX_RE.match(seg):
            raise WorkspaceSecurityError(f"Invalid drive segment in path: {relative_path!r}")
        if seg.lower() in BLOCKED_VCS_DIRS:
            raise WorkspaceSecurityError(f"Access to protected VCS directory {seg!r} is forbidden")
        parts.append(seg)

    root_resolved = Path(root).expanduser().resolve(strict=True)
    if not root_resolved.is_dir():
        raise WorkspaceSecurityError(f"Workspace root is not a directory: {root_resolved}")

    # Walk every segment from root downward so symlinks pointing outside root or into
    # protected VCS directories are caught even when targets do not yet exist.
    current = root_resolved
    for seg in parts:
        current = current / seg
        if current.is_symlink() or current.exists():
            resolved_step = current.resolve(strict=False)
            if not _is_within_root(resolved_step, root_resolved):
                raise WorkspaceSecurityError(
                    f"Path escapes workspace root via symlink: {relative_path!r}"
                )
            if _has_blocked_vcs_component(resolved_step, root_resolved):
                raise WorkspaceSecurityError(
                    f"Access to protected VCS directory via symlink is forbidden: {relative_path!r}"
                )

    candidate = root_resolved.joinpath(*parts) if parts else root_resolved
    resolved = candidate.resolve(strict=must_exist)
    if not _is_within_root(resolved, root_resolved):
        raise WorkspaceSecurityError(f"Resolved path escapes workspace root: {relative_path!r}")
    if _has_blocked_vcs_component(resolved, root_resolved):
        raise WorkspaceSecurityError(
            f"Access to protected VCS directory is forbidden: {relative_path!r}"
        )
    return resolved


def atomic_write_bytes(target: Path, data: bytes) -> str:
    """Atomically write *data* via temp file in *target.parent* + os.replace and verify SHA-256."""
    expected_sha256 = sha256_bytes(data)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    disk_bytes = target.read_bytes()
    actual_sha256 = sha256_bytes(disk_bytes)
    if actual_sha256 != expected_sha256:
        raise OSError(
            f"Disk verification failed for {target}: "
            f"expected {expected_sha256}, got {actual_sha256}"
        )
    return actual_sha256


def atomic_write_utf8(target: Path, content: str) -> str:
    """Atomically write UTF-8 text *content* to *target* and verify disk SHA-256."""
    return atomic_write_bytes(target, content.encode("utf-8"))


def build_unified_diff(
    relative_path: str,
    before_content: str | None,
    after_content: str,
) -> str:
    """Build a standard unified diff string between *before_content* and *after_content*."""
    before_lines = (
        before_content.splitlines(keepends=True) if before_content is not None else []
    )
    after_lines = after_content.splitlines(keepends=True)
    from_label = "/dev/null" if before_content is None else f"a/{relative_path}"
    to_label = f"b/{relative_path}"
    return "".join(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=from_label,
            tofile=to_label,
        )
    )


@dataclass(frozen=True, slots=True)
class ChangeRecord:
    """Immutable snapshot of a workspace file mutation supporting diffing and rollback."""

    change_id: str
    session_id: str
    path: Path
    relative_path: str
    existed_before: bool
    before_content: str | None
    before_bytes: bytes | None
    before_sha256: str | None
    after_sha256: str
    diff: str
    state: ChangeState = "applied"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    rolled_back_at: datetime | None = None


class ChangeLedger:
    """Thread-safe ledger of workspace file writes with optional JSON persistence and rollback."""

    def __init__(
        self,
        *,
        max_records: int = 500,
        storage_path: Path | None = None,
    ) -> None:
        if max_records < 1:
            raise ValueError("max_records must be >= 1")
        self._lock = RLock()
        self._max_records = max_records
        self._storage_path = Path(storage_path).expanduser() if storage_path is not None else None
        self._records: dict[str, ChangeRecord] = {}
        self._order: list[str] = []
        if self._storage_path is not None and self._storage_path.exists():
            self._load_locked()

    def _serialize_record(self, entry: ChangeRecord) -> dict[str, Any]:
        return {
            "change_id": entry.change_id,
            "session_id": entry.session_id,
            "path": str(entry.path),
            "relative_path": entry.relative_path,
            "existed_before": entry.existed_before,
            "before_content": entry.before_content,
            "before_bytes_b64": (
                base64.b64encode(entry.before_bytes).decode("ascii")
                if entry.before_bytes is not None
                else None
            ),
            "before_sha256": entry.before_sha256,
            "after_sha256": entry.after_sha256,
            "diff": entry.diff,
            "state": entry.state,
            "created_at": entry.created_at.isoformat(),
            "rolled_back_at": entry.rolled_back_at.isoformat() if entry.rolled_back_at else None,
        }

    def _deserialize_record(self, raw: dict[str, Any]) -> ChangeRecord:
        b64 = raw.get("before_bytes_b64")
        before_bytes = base64.b64decode(b64.encode("ascii")) if isinstance(b64, str) else None
        rolled_raw = raw.get("rolled_back_at")
        return ChangeRecord(
            change_id=str(raw["change_id"]),
            session_id=str(raw["session_id"]),
            path=Path(str(raw["path"])),
            relative_path=str(raw["relative_path"]),
            existed_before=bool(raw["existed_before"]),
            before_content=raw.get("before_content"),
            before_bytes=before_bytes,
            before_sha256=raw.get("before_sha256"),
            after_sha256=str(raw["after_sha256"]),
            diff=str(raw["diff"]),
            state=raw.get("state", "applied"),
            created_at=datetime.fromisoformat(str(raw["created_at"])),
            rolled_back_at=datetime.fromisoformat(rolled_raw) if rolled_raw else None,
        )

    def _load_locked(self) -> None:
        assert self._storage_path is not None
        payload = json.loads(self._storage_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("records"), list):
            raise ValueError(f"Invalid ChangeLedger storage format in {self._storage_path}")
        for raw_item in payload["records"]:
            if not isinstance(raw_item, dict):
                continue
            entry = self._deserialize_record(raw_item)
            self._records[entry.change_id] = entry
            self._order.append(entry.change_id)
        while len(self._order) > self._max_records:
            oldest = self._order.pop(0)
            self._records.pop(oldest, None)

    def _save_locked(self) -> None:
        if self._storage_path is None:
            return
        records = [
            self._serialize_record(self._records[cid])
            for cid in self._order
            if cid in self._records
        ]
        encoded = json.dumps({"version": 1, "records": records}, indent=2)
        atomic_write_utf8(self._storage_path, encoded)

    def record(
        self,
        *,
        session_id: str,
        path: Path,
        relative_path: str,
        before_bytes: bytes | None,
        before_content: str | None,
        after_content: str,
        after_sha256: str,
    ) -> ChangeRecord:
        """Record a completed write operation and its unified diff."""
        change_id = uuid4().hex[:16]
        existed_before = before_bytes is not None
        before_sha = sha256_bytes(before_bytes) if before_bytes is not None else None
        diff = build_unified_diff(relative_path, before_content, after_content)
        entry = ChangeRecord(
            change_id=change_id,
            session_id=session_id,
            path=path.resolve(strict=False),
            relative_path=relative_path,
            existed_before=existed_before,
            before_content=before_content,
            before_bytes=before_bytes,
            before_sha256=before_sha,
            after_sha256=after_sha256,
            diff=diff,
            state="applied",
        )
        with self._lock:
            self._records[change_id] = entry
            self._order.append(change_id)
            while len(self._order) > self._max_records:
                oldest = self._order.pop(0)
                self._records.pop(oldest, None)
            self._save_locked()
        return entry

    def get(self, change_id: str) -> ChangeRecord | None:
        """Return the recorded ChangeRecord for *change_id*, if present."""
        with self._lock:
            return self._records.get(change_id)

    def list_changes(self) -> tuple[ChangeRecord, ...]:
        """Return all currently retained ChangeRecords oldest-first."""
        with self._lock:
            return tuple(self._records[cid] for cid in self._order if cid in self._records)

    def rollback(self, change_id: str, *, root: Path | None = None) -> ChangeRecord:
        """Restore prior file bytes or delete a newly created file after conflict checking."""
        with self._lock:
            entry = self._records.get(change_id)
            if entry is None:
                raise ChangeNotFoundError(f"Unknown change_id: {change_id}")
            if entry.state == "rolled_back":
                raise RollbackConflictError(f"Change {change_id} has already been rolled back")

            if root is not None:
                root_resolved = Path(root).expanduser().resolve(strict=True)
                target = resolve_jailed_path(
                    root_resolved,
                    entry.relative_path,
                    must_exist=False,
                )
            else:
                target = entry.path

            if target.is_symlink():
                raise RollbackConflictError(
                    f"Refusing rollback: target {entry.relative_path!r} is now a symlink"
                )
            if not target.exists():
                raise RollbackConflictError(
                    f"Rollback conflict: {entry.relative_path!r} no longer exists on disk"
                )
            if target.is_dir():
                raise RollbackConflictError(
                    f"Rollback conflict: {entry.relative_path!r} is now a directory"
                )

            current_sha = sha256_bytes(target.read_bytes())
            if current_sha != entry.after_sha256:
                raise RollbackConflictError(
                    f"Rollback conflict: {entry.relative_path!r} was modified externally "
                    f"(expected {entry.after_sha256}, found {current_sha})"
                )

            if entry.existed_before:
                assert entry.before_bytes is not None
                restored_sha = atomic_write_bytes(target, entry.before_bytes)
                if restored_sha != entry.before_sha256:
                    raise OSError("Disk verification failed while restoring prior file bytes")
            else:
                target.unlink()
                if target.exists():
                    raise OSError(f"Failed to delete newly created file {target}")

            updated = replace(
                entry,
                state="rolled_back",
                rolled_back_at=datetime.now(UTC),
            )
            self._records[change_id] = updated
            self._save_locked()
            return updated


__all__ = [
    "BLOCKED_VCS_DIRS",
    "DEFAULT_IGNORED_DIRS",
    "DEFAULT_MAX_FILE_BYTES",
    "ChangeLedger",
    "ChangeNotFoundError",
    "ChangeRecord",
    "ChangeState",
    "PathSecurityError",
    "RollbackConflictError",
    "WorkspaceGrant",
    "WorkspaceGrantManager",
    "WorkspaceSecurityError",
    "atomic_write_bytes",
    "atomic_write_utf8",
    "build_unified_diff",
    "is_binary_bytes",
    "resolve_jailed_path",
    "sha256_bytes",
]
