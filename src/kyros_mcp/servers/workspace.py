"""Root-jailed built-in Workspace MCP Server."""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome
from kyros_mcp.hub.config import HubConfig
from kyros_mcp.security.workspace_guard import (
    BLOCKED_VCS_DIRS,
    ChangeLedger,
    ChangeNotFoundError,
    RollbackConflictError,
    WorkspaceGrant,
    WorkspaceGrantManager,
    WorkspaceSecurityError,
    atomic_write_utf8,
    is_binary_bytes,
    resolve_jailed_path,
    sha256_bytes,
)

_WRITE_DIFF_PREVIEW_MAX_CHARS = 16_000
_DIFF_TOOL_MAX_CHARS = 200_000


class ListTreeInput(BaseModel):
    """Arguments for `workspace__list_tree`."""

    model_config = ConfigDict(extra="forbid")

    path: str = "."
    max_depth: int = Field(default=3, ge=0, le=6)
    max_entries: int = Field(default=200, ge=1, le=500)


class ReadFileInput(BaseModel):
    """Arguments for `workspace__read_file`."""

    model_config = ConfigDict(extra="forbid")

    path: str
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=8000, ge=1, le=32000)


class SearchTextInput(BaseModel):
    """Arguments for `workspace__search_text`."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=200)
    path: str = "."
    case_sensitive: bool = False
    max_matches: int = Field(default=50, ge=1, le=200)


class WriteFileInput(BaseModel):
    """Arguments for `workspace__write_file`."""

    model_config = ConfigDict(extra="forbid")

    path: str
    content: str
    expected_sha256: str | None = None


class MakeDirectoryInput(BaseModel):
    """Arguments for `workspace__make_directory`."""

    model_config = ConfigDict(extra="forbid")

    path: str


class DiffChangeInput(BaseModel):
    """Arguments for `workspace__diff_change`."""

    model_config = ConfigDict(extra="forbid")

    change_id: str = Field(min_length=1, max_length=128)


class RollbackChangeInput(BaseModel):
    """Arguments for `workspace__rollback_change`."""

    model_config = ConfigDict(extra="forbid")

    change_id: str = Field(min_length=1, max_length=128)


def _relative_posix(root: Path, target: Path) -> str:
    rel = target.relative_to(root).as_posix()
    return "." if rel == "." else rel


def _is_within_root(candidate: Path, root: Path) -> bool:
    return candidate == root or candidate.is_relative_to(root)


def _failed_outcome(
    tool_name: str,
    error_code: str,
    message: str,
    *,
    effect_state: str | None = None,
    before: dict[str, Any] | None = None,
    data: dict[str, Any] | None = None,
) -> ToolOutcome:
    return ToolOutcome(
        status="failed",
        tool_name=tool_name,
        error_code=error_code,
        message=message,
        retryable=False,
        effect_state=effect_state,  # type: ignore[arg-type]
        before=before,
        data=data or {},
    )


def _require_grant(
    grants: WorkspaceGrantManager,
    ctx: ExecutionContext,
    tool_name: str,
    *,
    require_writable: bool = False,
    effect_state_on_deny: str | None = None,
) -> tuple[WorkspaceGrant | None, ToolOutcome | None]:
    grant = grants.get(ctx.session_id)
    if grant is None:
        return None, _failed_outcome(
            tool_name,
            "workspace_not_granted",
            "No workspace root grant is active for this session.",
            effect_state=effect_state_on_deny,
        )
    if require_writable and not grant.writable:
        return None, _failed_outcome(
            tool_name,
            "workspace_read_only",
            "Workspace grant is read-only; write operations are not permitted.",
            effect_state=effect_state_on_deny,
        )
    return grant, None


def _is_skipped_name(name: str, grant: WorkspaceGrant) -> bool:
    return name in grant.ignored_dirs or name.lower() in BLOCKED_VCS_DIRS


def _safe_child_target(
    child: Path,
    root: Path,
    grant: WorkspaceGrant | None = None,
) -> Path | None:
    resolved = child.resolve(strict=False)
    if not _is_within_root(resolved, root):
        return None
    if child.is_symlink() and not resolved.exists():
        return None
    rel_parts = resolved.relative_to(root).parts
    if any(
        part.lower() in BLOCKED_VCS_DIRS
        or (grant is not None and part in grant.ignored_dirs)
        for part in rel_parts
    ):
        return None
    return resolved


def _truncate_text(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def build_workspace_server(
    config: HubConfig,
    *,
    grants: WorkspaceGrantManager | None = None,
    ledger: ChangeLedger | None = None,
) -> BuiltInServer:
    """Build the root-jailed `workspace` BuiltInServer."""
    if grants is not None:
        grant_manager = grants
    else:
        grant_manager = WorkspaceGrantManager()
        if config.workspace_root is not None:
            grant_manager.set_default(
                config.workspace_root,
                writable=config.permissions.allow_write,
            )

    change_ledger = ledger if ledger is not None else ChangeLedger()

    server = BuiltInServer(
        "workspace",
        version="0.1.0",
        description=(
            "Cross-platform root-jailed workspace file inspection, search, "
            "atomic write, diff, and rollback tools."
        ),
    )

    @server.tool(
        "list_tree",
        description="List files and directories inside the granted workspace root.",
        input_model=ListTreeInput,
        access="read",
        risk="low",
        private_data=True,
        side_effect="none",
    )
    async def list_tree(args: ListTreeInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__list_tree"
        grant, err = _require_grant(grant_manager, ctx, tool_name)
        if err is not None or grant is None:
            assert err is not None
            return err

        try:
            target = resolve_jailed_path(grant.root, args.path, must_exist=True)
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc))
        except FileNotFoundError:
            return _failed_outcome(tool_name, "not_found", f"Path does not exist: {args.path}")

        if not target.is_dir():
            return _failed_outcome(
                tool_name,
                "not_a_directory",
                f"Path is not a directory: {args.path}",
            )

        entries: list[dict[str, Any]] = []
        truncated = False
        visited_dirs: set[Path] = {target}
        queue: deque[tuple[Path, int]] = deque([(target, 0)])

        while queue and not truncated:
            current_dir, depth = queue.popleft()
            try:
                children = sorted(current_dir.iterdir(), key=lambda p: p.name)
            except OSError as exc:
                return _failed_outcome(tool_name, "io_error", f"Failed to list directory: {exc}")

            for child in children:
                if _is_skipped_name(child.name, grant):
                    continue
                resolved_child = _safe_child_target(child, grant.root, grant)
                if resolved_child is None or not _is_within_root(resolved_child, grant.root):
                    continue

                rel = _relative_posix(grant.root, resolved_child)
                if resolved_child.is_dir():
                    entries.append(
                        {
                            "path": rel,
                            "type": "dir",
                            "depth": depth,
                        }
                    )
                    if len(entries) >= args.max_entries:
                        truncated = True
                        break
                    if depth < args.max_depth and resolved_child not in visited_dirs:
                        visited_dirs.add(resolved_child)
                        queue.append((resolved_child, depth + 1))
                elif resolved_child.is_file():
                    try:
                        size = resolved_child.stat().st_size
                    except OSError:
                        size = 0
                    entries.append(
                        {
                            "path": rel,
                            "type": "file",
                            "depth": depth,
                            "size": size,
                        }
                    )
                    if len(entries) >= args.max_entries:
                        truncated = True
                        break

        rel_target = _relative_posix(grant.root, target)
        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            data={
                "path": rel_target,
                "entries": entries,
                "count": len(entries),
                "truncated": truncated,
            },
            message=f"Listed {len(entries)} entries under {rel_target}.",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=rel_target,
                    data={"count": len(entries), "truncated": truncated},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "read_file",
        description="Read a bounded UTF-8 text chunk from a file inside the granted workspace.",
        input_model=ReadFileInput,
        access="read",
        risk="low",
        private_data=True,
        side_effect="none",
        max_output_bytes=131072,
    )
    async def read_file(args: ReadFileInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__read_file"
        grant, err = _require_grant(grant_manager, ctx, tool_name)
        if err is not None or grant is None:
            assert err is not None
            return err

        try:
            target = resolve_jailed_path(grant.root, args.path, must_exist=True)
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc))
        except FileNotFoundError:
            return _failed_outcome(tool_name, "not_found", f"File does not exist: {args.path}")

        if target.is_dir():
            return _failed_outcome(
                tool_name,
                "is_a_directory",
                f"Path is a directory, not a file: {args.path}",
            )

        try:
            file_size = target.stat().st_size
        except OSError as exc:
            return _failed_outcome(tool_name, "io_error", f"Failed to stat file: {exc}")

        if file_size > grant.max_file_bytes:
            return _failed_outcome(
                tool_name,
                "file_too_large",
                f"File size ({file_size} bytes) exceeds limit ({grant.max_file_bytes} bytes).",
            )

        try:
            raw = target.read_bytes()
        except OSError as exc:
            return _failed_outcome(tool_name, "io_error", f"Failed to read file: {exc}")

        if is_binary_bytes(raw):
            return _failed_outcome(
                tool_name,
                "binary_file",
                f"Cannot read binary or non-UTF-8 file as text: {args.path}",
            )

        text = raw.decode("utf-8")
        digest = sha256_bytes(raw)
        total_chars = len(text)
        chunk = text[args.offset : args.offset + args.limit]
        truncated = (args.offset + len(chunk)) < total_chars
        rel_path = _relative_posix(grant.root, target)

        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            data={
                "path": rel_path,
                "content": chunk,
                "offset": args.offset,
                "limit": args.limit,
                "returned_chars": len(chunk),
                "total_chars": total_chars,
                "truncated": truncated,
                "sha256": digest,
            },
            message=f"Read {len(chunk)} of {total_chars} chars from {rel_path}.",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=rel_path,
                    data={"sha256": digest, "total_chars": total_chars},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "search_text",
        description="Search UTF-8 text files inside the granted workspace for a substring.",
        input_model=SearchTextInput,
        access="read",
        risk="low",
        private_data=True,
        side_effect="none",
        max_output_bytes=131072,
    )
    async def search_text(args: SearchTextInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__search_text"
        grant, err = _require_grant(grant_manager, ctx, tool_name)
        if err is not None or grant is None:
            assert err is not None
            return err

        try:
            target = resolve_jailed_path(grant.root, args.path, must_exist=True)
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc))
        except FileNotFoundError:
            return _failed_outcome(tool_name, "not_found", f"Path does not exist: {args.path}")

        needle = args.query if args.case_sensitive else args.query.lower()
        matches: list[dict[str, Any]] = []
        truncated = False
        files_searched = 0

        def _scan_file(file_path: Path) -> None:
            nonlocal truncated, files_searched
            if truncated:
                return
            try:
                if file_path.stat().st_size > grant.max_file_bytes:
                    return
                raw = file_path.read_bytes()
            except OSError:
                return
            if is_binary_bytes(raw):
                return
            files_searched += 1
            text = raw.decode("utf-8")
            rel_file = _relative_posix(grant.root, file_path)
            for line_no, line in enumerate(text.splitlines(), start=1):
                haystack = line if args.case_sensitive else line.lower()
                if needle in haystack:
                    matches.append(
                        {
                            "path": rel_file,
                            "line": line_no,
                            "text": line[:300],
                        }
                    )
                    if len(matches) >= args.max_matches:
                        truncated = True
                        return

        if target.is_file():
            _scan_file(target)
        elif target.is_dir():
            visited_dirs: set[Path] = {target}
            queue: deque[Path] = deque([target])
            while queue and not truncated:
                current_dir = queue.popleft()
                try:
                    children = sorted(current_dir.iterdir(), key=lambda p: p.name)
                except OSError:
                    continue
                for child in children:
                    if _is_skipped_name(child.name, grant):
                        continue
                    resolved_child = _safe_child_target(child, grant.root, grant)
                    if resolved_child is None or not _is_within_root(resolved_child, grant.root):
                        continue
                    if resolved_child.is_dir():
                        if resolved_child not in visited_dirs:
                            visited_dirs.add(resolved_child)
                            queue.append(resolved_child)
                    elif resolved_child.is_file():
                        _scan_file(resolved_child)
                        if truncated:
                            break
        else:
            return _failed_outcome(
                tool_name,
                "unsupported_path",
                f"Path is neither a regular file nor a directory: {args.path}",
            )

        rel_target = _relative_posix(grant.root, target)
        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            data={
                "query": args.query,
                "path": rel_target,
                "matches": matches,
                "count": len(matches),
                "files_searched": files_searched,
                "truncated": truncated,
            },
            message=f"Found {len(matches)} match(es) across {files_searched} file(s).",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=rel_target,
                    data={"count": len(matches), "files_searched": files_searched},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "write_file",
        description="Atomically write UTF-8 text to a file inside the granted workspace.",
        input_model=WriteFileInput,
        access="write",
        risk="medium",
        private_data=True,
        side_effect="local",
        max_output_bytes=131072,
    )
    async def write_file(args: WriteFileInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__write_file"
        grant, err = _require_grant(
            grant_manager,
            ctx,
            tool_name,
            require_writable=True,
            effect_state_on_deny="none",
        )
        if err is not None or grant is None:
            assert err is not None
            return err

        try:
            target = resolve_jailed_path(grant.root, args.path, must_exist=False)
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc), effect_state="none")

        if target.exists() and target.is_dir():
            return _failed_outcome(
                tool_name,
                "is_a_directory",
                f"Cannot write over directory: {args.path}",
                effect_state="none",
            )

        new_bytes = args.content.encode("utf-8")
        if len(new_bytes) > grant.max_file_bytes:
            return _failed_outcome(
                tool_name,
                "file_too_large",
                f"Content size ({len(new_bytes)} bytes) exceeds limit "
                f"({grant.max_file_bytes} bytes).",
                effect_state="none",
            )

        before_bytes: bytes | None = None
        before_content: str | None = None
        before_sha256: str | None = None

        if target.exists():
            try:
                before_bytes = target.read_bytes()
            except OSError as exc:
                return _failed_outcome(
                    tool_name,
                    "io_error",
                    f"Failed to read existing file before write: {exc}",
                    effect_state="none",
                )
            before_sha256 = sha256_bytes(before_bytes)
            if (
                args.expected_sha256 is not None
                and args.expected_sha256.strip().lower() != before_sha256
            ):
                return _failed_outcome(
                    tool_name,
                    "sha256_mismatch",
                    f"Optimistic SHA-256 check failed for {args.path}.",
                    effect_state="none",
                    before={"exists": True, "sha256": before_sha256},
                    data={"expected_sha256": args.expected_sha256, "actual_sha256": before_sha256},
                )
            if is_binary_bytes(before_bytes):
                return _failed_outcome(
                    tool_name,
                    "binary_file",
                    f"Refusing to overwrite binary file via UTF-8 text write: {args.path}",
                    effect_state="none",
                )
            before_content = before_bytes.decode("utf-8")
        elif args.expected_sha256 is not None:
            return _failed_outcome(
                tool_name,
                "sha256_mismatch",
                f"Optimistic SHA-256 check failed: {args.path} does not exist.",
                effect_state="none",
                before={"exists": False, "sha256": None},
                data={"expected_sha256": args.expected_sha256, "actual_sha256": None},
            )

        try:
            after_sha256 = atomic_write_utf8(target, args.content)
        except OSError as exc:
            return _failed_outcome(
                tool_name,
                "io_error",
                f"Atomic write failed: {exc}",
                effect_state="failed",
            )

        rel_path = _relative_posix(grant.root, target)
        record = change_ledger.record(
            session_id=ctx.session_id,
            path=target,
            relative_path=rel_path,
            before_bytes=before_bytes,
            before_content=before_content,
            after_content=args.content,
            after_sha256=after_sha256,
        )
        diff_summary, diff_truncated = _truncate_text(record.diff, _WRITE_DIFF_PREVIEW_MAX_CHARS)

        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            before={"exists": before_bytes is not None, "sha256": before_sha256},
            after={"exists": True, "sha256": after_sha256, "bytes": len(new_bytes)},
            effect_state="verified",
            data={
                "path": rel_path,
                "change_id": record.change_id,
                "sha256": after_sha256,
                "before_sha256": before_sha256,
                "bytes": len(new_bytes),
                "created": before_bytes is None,
                "diff": diff_summary,
                "diff_truncated": diff_truncated,
            },
            message=f"Wrote {len(new_bytes)} bytes to {rel_path} (change_id={record.change_id}).",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=rel_path,
                    data={
                        "sha256": after_sha256,
                        "change_id": record.change_id,
                        "bytes": len(new_bytes),
                    },
                    verified=True,
                )
            ],
        )

    @server.tool(
        "make_directory",
        description="Create a directory strictly inside the granted workspace root.",
        input_model=MakeDirectoryInput,
        access="write",
        risk="medium",
        private_data=True,
        side_effect="local",
    )
    async def make_directory(args: MakeDirectoryInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__make_directory"
        grant, err = _require_grant(
            grant_manager,
            ctx,
            tool_name,
            require_writable=True,
            effect_state_on_deny="none",
        )
        if err is not None or grant is None:
            assert err is not None
            return err

        try:
            target = resolve_jailed_path(grant.root, args.path, must_exist=False)
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc), effect_state="none")

        if target.exists() and not target.is_dir():
            return _failed_outcome(
                tool_name,
                "path_exists_not_directory",
                f"A non-directory file already exists at {args.path}.",
                effect_state="none",
            )

        existed_before = target.exists()
        try:
            target.mkdir(parents=True, exist_ok=True)
            verified = target.resolve(strict=True)
        except OSError as exc:
            return _failed_outcome(
                tool_name,
                "io_error",
                f"Failed to create directory: {exc}",
                effect_state="failed",
            )

        if not _is_within_root(verified, grant.root) or not verified.is_dir():
            return _failed_outcome(
                tool_name,
                "verification_failed",
                "Directory could not be verified inside workspace root.",
                effect_state="failed",
            )

        rel_path = _relative_posix(grant.root, verified)
        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            before={"exists": existed_before, "is_dir": existed_before},
            after={"exists": True, "is_dir": True},
            effect_state="verified",
            data={
                "path": rel_path,
                "created": not existed_before,
            },
            message=f"Verified directory {rel_path}.",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=rel_path,
                    data={"is_dir": True, "created": not existed_before},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "diff_change",
        description="Return the recorded unified diff and metadata for a prior workspace write.",
        input_model=DiffChangeInput,
        access="read",
        risk="low",
        private_data=True,
        side_effect="none",
        max_output_bytes=262144,
    )
    async def diff_change(args: DiffChangeInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__diff_change"
        grant, err = _require_grant(grant_manager, ctx, tool_name)
        if err is not None or grant is None:
            assert err is not None
            return err

        record = change_ledger.get(args.change_id)
        if record is None:
            return _failed_outcome(
                tool_name,
                "change_not_found",
                f"No workspace change recorded for change_id={args.change_id!r}.",
            )
        if not _is_within_root(record.path, grant.root):
            return _failed_outcome(
                tool_name,
                "path_denied",
                "Recorded change does not belong to the active workspace root.",
            )

        diff_text, diff_truncated = _truncate_text(record.diff, _DIFF_TOOL_MAX_CHARS)
        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            data={
                "change_id": record.change_id,
                "path": record.relative_path,
                "state": record.state,
                "existed_before": record.existed_before,
                "before_sha256": record.before_sha256,
                "after_sha256": record.after_sha256,
                "diff": diff_text,
                "diff_truncated": diff_truncated,
            },
            message=f"Retrieved diff for {record.relative_path} (state={record.state}).",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=record.relative_path,
                    data={"change_id": record.change_id, "state": record.state},
                    verified=True,
                )
            ],
        )

    @server.tool(
        "rollback_change",
        description="Atomically roll back a recorded workspace write if unmodified since write.",
        input_model=RollbackChangeInput,
        access="write",
        risk="medium",
        private_data=True,
        side_effect="local",
    )
    async def rollback_change(args: RollbackChangeInput, ctx: ExecutionContext) -> ToolOutcome:
        tool_name = "workspace__rollback_change"
        grant, err = _require_grant(
            grant_manager,
            ctx,
            tool_name,
            require_writable=True,
            effect_state_on_deny="none",
        )
        if err is not None or grant is None:
            assert err is not None
            return err

        existing = change_ledger.get(args.change_id)
        if existing is None:
            return _failed_outcome(
                tool_name,
                "change_not_found",
                f"No workspace change recorded for change_id={args.change_id!r}.",
                effect_state="none",
            )
        if not _is_within_root(existing.path, grant.root):
            return _failed_outcome(
                tool_name,
                "path_denied",
                "Recorded change does not belong to the active workspace root.",
                effect_state="none",
            )

        try:
            updated = change_ledger.rollback(args.change_id, root=grant.root)
        except ChangeNotFoundError as exc:
            return _failed_outcome(tool_name, "change_not_found", str(exc), effect_state="none")
        except WorkspaceSecurityError as exc:
            return _failed_outcome(tool_name, "path_denied", str(exc), effect_state="none")
        except RollbackConflictError as exc:
            return _failed_outcome(tool_name, "rollback_conflict", str(exc), effect_state="none")
        except OSError as exc:
            return _failed_outcome(tool_name, "io_error", str(exc), effect_state="failed")

        # Explicitly verify post-rollback disk state.
        if updated.existed_before:
            if not updated.path.is_file():
                return _failed_outcome(
                    tool_name,
                    "verification_failed",
                    f"Rolled-back file missing on disk: {updated.relative_path}",
                    effect_state="failed",
                )
            disk_sha = sha256_bytes(updated.path.read_bytes())
            if disk_sha != updated.before_sha256:
                return _failed_outcome(
                    tool_name,
                    "verification_failed",
                    f"Disk SHA-256 mismatch after rollback for {updated.relative_path}",
                    effect_state="failed",
                )
        else:
            if updated.path.exists():
                return _failed_outcome(
                    tool_name,
                    "verification_failed",
                    f"Newly created file still exists after rollback: {updated.relative_path}",
                    effect_state="failed",
                )

        return ToolOutcome(
            status="succeeded",
            tool_name=tool_name,
            before={"exists": True, "sha256": updated.after_sha256},
            after={"exists": updated.existed_before, "sha256": updated.before_sha256},
            effect_state="verified",
            data={
                "change_id": updated.change_id,
                "path": updated.relative_path,
                "state": updated.state,
                "restored": updated.existed_before,
                "deleted": not updated.existed_before,
                "sha256": updated.before_sha256,
            },
            message=f"Rolled back {updated.relative_path} (change_id={updated.change_id}).",
            evidence=[
                Evidence(
                    source=tool_name,
                    kind="file",
                    reference=updated.relative_path,
                    data={
                        "change_id": updated.change_id,
                        "state": updated.state,
                        "sha256": updated.before_sha256,
                    },
                    verified=True,
                )
            ],
        )

    return server


__all__ = [
    "DiffChangeInput",
    "ListTreeInput",
    "MakeDirectoryInput",
    "ReadFileInput",
    "RollbackChangeInput",
    "SearchTextInput",
    "WriteFileInput",
    "build_workspace_server",
]
