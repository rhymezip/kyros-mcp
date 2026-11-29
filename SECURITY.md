# Security Policy

## Threat Model & Guarantees

`kyros-mcp` is built around a **default-deny, fail-closed** MCP execution gateway:

- **Default-Deny Permissions**: `allow_write`, `allow_network`, `allow_private_data`, and `allow_external_servers` default to `False`.
- **Trusted Host Context**: Session IDs, operation IDs, workspace grants, and confirmation tokens originate strictly on the host (`ExecutionContext`) and are never accepted from LLM arguments or wire payloads.
- **One-Time Confirmation Tokens**: Confirmation challenges are single-use, TTL-bounded, and bound to exact `(session_id, operation_id, tool_name, canonical_arguments_sha256, server_name)`.
- **SSRF Defense (`web`)**: Rejects non-HTTP(S) schemes, private/loopback/link-local/CGNAT/mapped-IPv6 addresses, re-validates every redirect hop, and pins the validated IP on live connections (`Host` + HTTPS `sni_hostname` preserved).
- **Workspace Root Jail (`workspace`)**: Rejects POSIX absolute paths, Windows drive/UNC paths, `..` traversal, symlink escapes (including non-existent targets and `.git`/`.hg`/`.svn` symlinks), and ambient `$HOME`/`/` grants.
- **Secret Redaction**: Audit records, transport diagnostics, and CLI JSON output scrub credentials, tokens, PEM blocks, and URL userinfo.

## Reporting a Vulnerability

If you discover a security vulnerability (SSRF bypass, path-jail escape, confirmation bypass, command injection, or secret leak), please **do not** open a public issue with exploit details. Contact the repository maintainer privately via GitHub Security Advisories or direct repository contact so a fix can be verified and released responsibly.
