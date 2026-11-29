# Contributing to `kyros-mcp`

Thank you for your interest in contributing! `kyros-mcp` is designed to stay lean, strictly typed, security-first, and cross-platform (**Linux, Windows, macOS**).

## Development Setup

```bash
git clone https://github.com/rhymezip/kyros-mcp.git
cd kyros-mcp
uv sync --group dev
```

## Quality Gates (Required Before Any PR)

All three checks must exit `0` with zero errors:

```bash
uv run pytest -v
uv run ruff check src tests examples
uv run mypy src examples/agent_loop.py
```

## Engineering Rules

1. **Cross-Platform Import Safety**: Never place POSIX-only (`pwd`, `fcntl`, `termios`, `resource`, `os.getuid`) or Windows-only (`winreg`, `msvcrt`, `ctypes.windll`) imports at module top-level. Every module must import cleanly on Linux, Windows, and macOS.
2. **Fail-Closed Security**:
   - Every tool input schema must use Pydantic v2 with `ConfigDict(extra="forbid")`.
   - Effectful tools (`side_effect` in `{"local", "system", "external"}`) returning `status="succeeded"` must set `effect_state="verified"` and attach at least one `Evidence(verified=True)`.
   - Never use `shell=True` in subprocess calls.
   - Never hardcode application brand names in routing or matching logic.
3. **No Secret Leakage**: Never log raw API keys, Bearer tokens, credentials, or private user content. Route diagnostics through `kyros_mcp.core.audit.redact_secrets`.
4. **Tests**: Add deterministic offline unit tests for new tools, security edge cases, and OS backend adapters (using mock transports / injected `CommandRunner` rather than live internet or desktop side effects).
