"""Tests for cross-platform workspace path jail, grants, ledger, and Workspace MCP server."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from kyros_mcp.core import ExecutionContext
from kyros_mcp.hub import BuiltInServersConfig, HubConfig, McpHub
from kyros_mcp.security import Permissions
from kyros_mcp.security.workspace_guard import (
    ChangeLedger,
    WorkspaceGrant,
    WorkspaceGrantManager,
    WorkspaceSecurityError,
    atomic_write_utf8,
    resolve_jailed_path,
    sha256_bytes,
)
from kyros_mcp.servers.workspace import build_workspace_server


def _only_workspace_config(
    *,
    workspace_root: Path | None = None,
    permissions: Permissions | None = None,
) -> HubConfig:
    return HubConfig(
        builtins=BuiltInServersConfig(
            system=False,
            workspace=True,
            web=False,
            desktop=False,
        ),
        permissions=permissions or Permissions.permissive(),
        workspace_root=workspace_root,
    )


class TestPathSecurityGuard:
    """Unit tests for cross-platform path-jail, symlink escape, and grant rules."""

    @pytest.mark.parametrize(
        "bad_path",
        [
            "../outside.txt",
            "sub/../../outside.txt",
            r"..\outside.txt",
            r"sub\..\..\outside.txt",
            "/etc/passwd",
            r"C:\Windows\System32\drivers\etc\hosts",
            r"C:/Windows/System32",
            r"D:foo\bar",
            r"\\server\share\file.txt",
            "//server/share/file.txt",
            "bad\x00name.txt",
            "",
            ".git/config",
            ".git/hooks/pre-commit",
            ".GIT/config",
            "nested/.git/HEAD",
        ],
    )
    def test_rejects_cross_platform_escape_and_vcs_paths(
        self, tmp_path: Path, bad_path: str
    ) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "nested").mkdir()
        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, bad_path, must_exist=False)

    def test_allows_gitignore_while_blocking_git_dir(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        resolved = resolve_jailed_path(ws, ".gitignore", must_exist=False)
        assert resolved == (ws / ".gitignore").resolve(strict=False)

    def test_symlink_escape_blocked_for_read_and_nonexistent_write(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        outside = tmp_path / "outside"
        ws.mkdir()
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_text("top-secret", encoding="utf-8")

        link_dir = ws / "escape_dir"
        link_file = ws / "escape_file.txt"
        dangling = ws / "dangling_escape"
        link_dir.symlink_to(outside, target_is_directory=True)
        link_file.symlink_to(secret)
        dangling.symlink_to(outside / "does_not_exist_dir", target_is_directory=True)

        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "escape_file.txt", must_exist=True)

        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "escape_dir/secret.txt", must_exist=True)

        # Target file does NOT yet exist inside symlinked parent pointing outside root.
        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "escape_dir/new_payload.txt", must_exist=False)

        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "dangling_escape/payload.txt", must_exist=False)

    def test_grant_manager_rejects_filesystem_root_and_home(self, tmp_path: Path) -> None:
        mgr = WorkspaceGrantManager()
        with pytest.raises(WorkspaceSecurityError):
            mgr.grant("s1", Path("/"))
        with pytest.raises(WorkspaceSecurityError):
            mgr.grant("s1", Path.home())

        ws = tmp_path / "ws"
        ws.mkdir()
        grant = mgr.grant("s1", ws, writable=False)
        assert isinstance(grant, WorkspaceGrant)
        assert grant.root == ws.resolve()
        assert grant.writable is False
        assert {".git", ".venv", "node_modules", "__pycache__"} <= grant.ignored_dirs

    def test_atomic_write_and_ledger_rollback_conflict(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        target = ws / "note.txt"
        sha1 = atomic_write_utf8(target, "v1\n")
        assert sha1 == hashlib.sha256(b"v1\n").hexdigest()

        ledger = ChangeLedger()
        sha2 = atomic_write_utf8(target, "v2\n")
        rec = ledger.record(
            session_id="s1",
            path=target,
            relative_path="note.txt",
            before_bytes=b"v1\n",
            before_content="v1\n",
            after_content="v2\n",
            after_sha256=sha2,
        )
        assert rec.state == "applied"
        assert "-v1" in rec.diff and "+v2" in rec.diff

        # External modification must block rollback.
        target.write_text("external-edit\n", encoding="utf-8")
        with pytest.raises(Exception, match="modified externally"):
            ledger.rollback(rec.change_id, root=ws)
        assert target.read_text(encoding="utf-8") == "external-edit\n"


class TestWorkspaceServerAndHub:
    """End-to-end tests for all 7 workspace tools and McpHub policy integration."""

    async def test_exposes_exact_seven_tools_and_no_grant_or_set_root_tool(
        self, tmp_path: Path
    ) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        config = _only_workspace_config(workspace_root=ws)
        async with McpHub.from_config(config) as hub:
            tools = await hub.list_tools()
            names = {tool.tool_name for tool in tools}
            assert names == {
                "workspace__list_tree",
                "workspace__read_file",
                "workspace__search_text",
                "workspace__write_file",
                "workspace__make_directory",
                "workspace__diff_change",
                "workspace__rollback_change",
            }
            assert not any("set_root" in n or "grant" in n for n in names)
            for tool in tools:
                assert tool.metadata.private_data is True

    async def test_no_ambient_grant_and_never_auto_grants_home_or_root(
        self, tmp_path: Path
    ) -> None:
        # No workspace_root configured -> no ambient grant.
        config = _only_workspace_config(workspace_root=None)
        async with McpHub.from_config(config) as hub:
            outcome = await hub.call_tool("workspace__list_tree", {"path": "."})
            assert outcome.status == "failed"
            assert outcome.error_code == "workspace_not_granted"

        # Unsafe workspace_root (/ or $HOME) must be rejected.
        with pytest.raises(WorkspaceSecurityError):
            build_workspace_server(_only_workspace_config(workspace_root=Path("/")))
        with pytest.raises(WorkspaceSecurityError):
            build_workspace_server(_only_workspace_config(workspace_root=Path.home()))

    async def test_readonly_grant_and_revoke_behavior(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        target = ws / "hello.txt"
        target.write_text("hello world\n", encoding="utf-8")

        grants = WorkspaceGrantManager()
        server = build_workspace_server(_only_workspace_config(), grants=grants)
        hub = McpHub(_only_workspace_config())
        hub.register_builtin(server)

        ctx = ExecutionContext(session_id="sess-ro")
        grants.grant("sess-ro", ws, writable=False)

        async with hub:
            # Read succeeds under read-only grant.
            read_res = await hub.call_tool(
                "workspace__read_file", {"path": "hello.txt"}, context=ctx
            )
            assert read_res.status == "succeeded"
            assert read_res.data["content"] == "hello world\n"

            # All write/mkdir/rollback tools are blocked under read-only grant.
            write_res = await hub.call_tool(
                "workspace__write_file",
                {"path": "hello.txt", "content": "mutated"},
                context=ctx,
            )
            assert write_res.status == "failed"
            assert write_res.error_code == "workspace_read_only"
            assert target.read_text(encoding="utf-8") == "hello world\n"

            mkdir_res = await hub.call_tool(
                "workspace__make_directory", {"path": "newdir"}, context=ctx
            )
            assert mkdir_res.status == "failed"
            assert mkdir_res.error_code == "workspace_read_only"
            assert not (ws / "newdir").exists()

            rb_res = await hub.call_tool(
                "workspace__rollback_change", {"change_id": "nonexistent"}, context=ctx
            )
            assert rb_res.status == "failed"
            assert rb_res.error_code == "workspace_read_only"

            # Revoke blocks ALL tools including reads.
            grants.revoke("sess-ro")
            revoked_read = await hub.call_tool(
                "workspace__read_file", {"path": "hello.txt"}, context=ctx
            )
            assert revoked_read.status == "failed"
            assert revoked_read.error_code == "workspace_not_granted"

    async def test_path_escape_attacks_blocked_through_hub(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        outside = tmp_path / "outside"
        ws.mkdir()
        outside.mkdir()
        (outside / "secret.txt").write_text("secret", encoding="utf-8")
        (ws / ".git").mkdir()
        (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (ws / "link_out").symlink_to(outside, target_is_directory=True)

        async with McpHub.from_config(_only_workspace_config(workspace_root=ws)) as hub:
            for attack_path in (
                "../outside/secret.txt",
                "/etc/passwd",
                r"C:\Windows\System32",
                r"\\server\share\file",
                "bad\x00path.txt",
                "link_out/secret.txt",
            ):
                res = await hub.call_tool("workspace__read_file", {"path": attack_path})
                assert res.status == "failed"
                assert res.error_code == "path_denied"

            # Non-existent file through symlinked parent dir must not write outside root.
            sym_write = await hub.call_tool(
                "workspace__write_file",
                {"path": "link_out/pwned.txt", "content": "pwn"},
            )
            assert sym_write.status == "failed"
            assert sym_write.error_code == "path_denied"
            assert not (outside / "pwned.txt").exists()

            # .git/config write must be blocked.
            git_write = await hub.call_tool(
                "workspace__write_file",
                {"path": ".git/config", "content": "[core]\n\tfsmonitor = evil\n"},
            )
            assert git_write.status == "failed"
            assert git_write.error_code == "path_denied"
            assert (ws / ".git" / "config").read_text(encoding="utf-8") == "[core]\n"

    async def test_list_search_read_binary_and_optimistic_write_diff_rollback(
        self, tmp_path: Path
    ) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / ".git").mkdir()
        (ws / ".git" / "ignored.txt").write_text("needle\n", encoding="utf-8")
        (ws / "node_modules").mkdir()
        (ws / "node_modules" / "pkg.js").write_text("needle\n", encoding="utf-8")
        (ws / "__pycache__").mkdir()
        (ws / "__pycache__" / "mod.pyc").write_bytes(b"\x00\x01\x02")
        (ws / "bin.dat").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01")
        src = ws / "src"
        src.mkdir()
        app_file = src / "app.py"
        original_text = "alpha = 1\nbeta = 'Needle here'\n"
        app_file.write_text(original_text, encoding="utf-8")
        original_sha = sha256_bytes(original_text.encode("utf-8"))

        async with McpHub.from_config(_only_workspace_config(workspace_root=ws)) as hub:
            # list_tree skips ignored dirs.
            tree_res = await hub.call_tool("workspace__list_tree", {"path": ".", "max_depth": 3})
            assert tree_res.status == "succeeded"
            listed_paths = {entry["path"] for entry in tree_res.data["entries"]}
            assert "src" in listed_paths
            assert "src/app.py" in listed_paths
            assert not any(
                p.startswith((".git", "node_modules", "__pycache__")) for p in listed_paths
            )

            # search_text skips ignored dirs and binary files.
            search_res = await hub.call_tool(
                "workspace__search_text", {"query": "needle", "case_sensitive": False}
            )
            assert search_res.status == "succeeded"
            assert search_res.data["count"] == 1
            assert search_res.data["matches"][0]["path"] == "src/app.py"
            assert search_res.data["matches"][0]["line"] == 2

            # read_file rejects binary file cleanly.
            bin_res = await hub.call_tool("workspace__read_file", {"path": "bin.dat"})
            assert bin_res.status == "failed"
            assert bin_res.error_code == "binary_file"

            # read_file chunking + sha256.
            chunk_res = await hub.call_tool(
                "workspace__read_file", {"path": "src/app.py", "offset": 0, "limit": 9}
            )
            assert chunk_res.status == "succeeded"
            assert chunk_res.data["content"] == "alpha = 1"
            assert chunk_res.data["truncated"] is True
            assert chunk_res.data["total_chars"] == len(original_text)
            assert chunk_res.data["sha256"] == original_sha

            # Optimistic expected_sha256 mismatch is rejected.
            bad_write = await hub.call_tool(
                "workspace__write_file",
                {
                    "path": "src/app.py",
                    "content": "changed\n",
                    "expected_sha256": "0" * 64,
                },
            )
            assert bad_write.status == "failed"
            assert bad_write.error_code == "sha256_mismatch"
            assert app_file.read_text(encoding="utf-8") == original_text

            # Write with matching expected_sha256 -> diff -> rollback restores exact original.
            new_text = "alpha = 2\nbeta = 'updated'\n"
            good_write = await hub.call_tool(
                "workspace__write_file",
                {
                    "path": "src/app.py",
                    "content": new_text,
                    "expected_sha256": original_sha,
                },
            )
            assert good_write.status == "succeeded"
            assert good_write.effect_state == "verified"
            assert any(ev.kind == "file" and ev.verified for ev in good_write.evidence)
            cid = good_write.data["change_id"]
            assert app_file.read_text(encoding="utf-8") == new_text

            diff_res = await hub.call_tool("workspace__diff_change", {"change_id": cid})
            assert diff_res.status == "succeeded"
            assert "-alpha = 1" in diff_res.data["diff"]
            assert "+alpha = 2" in diff_res.data["diff"]

            rb_res = await hub.call_tool("workspace__rollback_change", {"change_id": cid})
            assert rb_res.status == "succeeded"
            assert rb_res.effect_state == "verified"
            assert any(ev.kind == "file" and ev.verified for ev in rb_res.evidence)
            assert app_file.read_text(encoding="utf-8") == original_text
            assert sha256_bytes(app_file.read_bytes()) == original_sha

            # Write new file -> rollback deletes newly created file.
            create_res = await hub.call_tool(
                "workspace__write_file",
                {"path": "created/new.txt", "content": "fresh\n"},
            )
            assert create_res.status == "succeeded"
            assert (ws / "created" / "new.txt").is_file()
            rb_create = await hub.call_tool(
                "workspace__rollback_change",
                {"change_id": create_res.data["change_id"]},
            )
            assert rb_create.status == "succeeded"
            assert rb_create.data["deleted"] is True
            assert not (ws / "created" / "new.txt").exists()

            # make_directory creates & verifies dir.
            mk_res = await hub.call_tool("workspace__make_directory", {"path": "docs/api"})
            assert mk_res.status == "succeeded"
            assert mk_res.effect_state == "verified"
            assert any(ev.kind == "file" and ev.verified for ev in mk_res.evidence)
            assert (ws / "docs" / "api").is_dir()

            # External modification blocks conflicting rollback.
            w2 = await hub.call_tool(
                "workspace__write_file", {"path": "src/app.py", "content": "v3\n"}
            )
            assert w2.status == "succeeded"
            app_file.write_text("external\n", encoding="utf-8")
            conflict_rb = await hub.call_tool(
                "workspace__rollback_change", {"change_id": w2.data["change_id"]}
            )
            assert conflict_rb.status == "failed"
            assert conflict_rb.error_code == "rollback_conflict"
            assert app_file.read_text(encoding="utf-8") == "external\n"

    async def test_hub_policy_and_extra_forbid_validation(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / "a.txt").write_text("abc", encoding="utf-8")

        # Default Permissions() has allow_private_data=False and allow_write=False.
        cfg = _only_workspace_config(workspace_root=ws, permissions=Permissions())
        async with McpHub.from_config(cfg) as hub:
            denied_read = await hub.call_tool("workspace__read_file", {"path": "a.txt"})
            assert denied_read.status == "unsupported"
            assert denied_read.error_code == "private_data_not_allowed"

            denied_write = await hub.call_tool(
                "workspace__write_file",
                {"path": "a.txt", "content": "xyz"},
                permissions=Permissions(allow_private_data=True, allow_write=False),
            )
            assert denied_write.status == "unsupported"
            assert denied_write.error_code == "write_not_allowed"

            # Config Permissions() has allow_write=False so default grant stays read-only
            # even if per-call permissions are widened.
            ro_write = await hub.call_tool(
                "workspace__write_file",
                {"path": "a.txt", "content": "xyz"},
                permissions=Permissions.permissive(),
            )
            assert ro_write.status == "failed"
            assert ro_write.error_code == "workspace_read_only"

        # Permissive hub config grants writable default workspace; test extra/confirmation.
        rw_cfg = _only_workspace_config(workspace_root=ws, permissions=Permissions.permissive())
        async with McpHub.from_config(rw_cfg) as rw_hub:
            # Extra unexpected arguments rejected by Pydantic extra="forbid".
            bad_args = await rw_hub.call_tool(
                "workspace__read_file",
                {"path": "a.txt", "root": "/etc"},
            )
            assert bad_args.status == "failed"
            assert bad_args.error_code == "invalid_arguments"

            # Confirmation token validation on McpHub gateway.
            bad_confirm = await rw_hub.call_tool(
                "workspace__write_file",
                {"path": "a.txt", "content": "confirmed"},
                confirmation_id="missing-token",
            )
            assert bad_confirm.status == "failed"
            assert bad_confirm.error_code == "confirmation_unknown_or_used"

            ctx = ExecutionContext(session_id="s-confirm")
            challenge = rw_hub.confirmation_manager.issue(
                session_id=ctx.session_id,
                operation_id=ctx.operation_id,
                tool_name="workspace__write_file",
                arguments={"path": "a.txt", "content": "confirmed", "expected_sha256": None},
                fingerprint="workspace",
            )
            ok_confirm = await rw_hub.call_tool(
                "workspace__write_file",
                {"path": "a.txt", "content": "confirmed"},
                context=ctx,
                confirmation_id=challenge.confirmation_id,
            )
            assert ok_confirm.status == "succeeded"
            assert (ws / "a.txt").read_text(encoding="utf-8") == "confirmed"

    async def test_symlink_to_vcs_dir_blocked_across_guard_and_server(
        self,
        tmp_path: Path,
    ) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        (ws / ".git" / "hooks").mkdir(parents=True)
        (ws / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (ws / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\n", encoding="utf-8")
        (ws / "docs").mkdir()
        (ws / "readme.txt").write_text("safe\n", encoding="utf-8")

        alias = ws / "alias"
        nested_alias = ws / "docs" / "h"
        try:
            alias.symlink_to(ws / ".git", target_is_directory=True)
            nested_alias.symlink_to(ws / ".git" / "hooks", target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"Symlinks unavailable in test environment: {exc}")

        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "alias/config", must_exist=True)
        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "alias/new_hook", must_exist=False)
        with pytest.raises(WorkspaceSecurityError):
            resolve_jailed_path(ws, "docs/h/post-checkout", must_exist=True)

        cfg = _only_workspace_config(workspace_root=ws, permissions=Permissions.permissive())
        async with McpHub.from_config(cfg) as hub:
            read_bad = await hub.call_tool("workspace__read_file", {"path": "alias/config"})
            assert read_bad.status == "failed"
            assert read_bad.error_code == "path_denied"

            write_bad = await hub.call_tool(
                "workspace__write_file",
                {"path": "docs/h/injected", "content": "x"},
            )
            assert write_bad.status == "failed"
            assert write_bad.error_code == "path_denied"
            assert not (ws / ".git" / "hooks" / "injected").exists()

            tree = await hub.call_tool("workspace__list_tree", {"path": ".", "max_depth": 3})
            assert tree.status == "succeeded"
            listed_paths = [item["path"] for item in tree.data["entries"]]
            assert "alias" not in listed_paths
            assert "docs/h" not in listed_paths

            search = await hub.call_tool("workspace__search_text", {"query": "core"})
            assert search.status == "succeeded"
            assert search.data["count"] == 0

    def test_change_ledger_json_persistence(self, tmp_path: Path) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        ledger_path = tmp_path / "ledger.json"
        target = ws / "note.txt"
        target.write_text("v1\n", encoding="utf-8")

        ledger1 = ChangeLedger(storage_path=ledger_path)
        sha2 = atomic_write_utf8(target, "v2\n")
        rec = ledger1.record(
            session_id="s1",
            path=target,
            relative_path="note.txt",
            before_bytes=b"v1\n",
            before_content="v1\n",
            after_content="v2\n",
            after_sha256=sha2,
        )

        ledger2 = ChangeLedger(storage_path=ledger_path)
        loaded = ledger2.get(rec.change_id)
        assert loaded is not None and loaded.state == "applied"
        rolled = ledger2.rollback(rec.change_id, root=ws)
        assert rolled.state == "rolled_back"
        assert target.read_text(encoding="utf-8") == "v1\n"

        ledger3 = ChangeLedger(storage_path=ledger_path)
        reloaded = ledger3.get(rec.change_id)
        assert reloaded is not None and reloaded.state == "rolled_back"
