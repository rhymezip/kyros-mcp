"""SSRF-hardened cross-platform Web Research MCP server (`web`)."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from kyros_mcp.core import BuiltInServer, Evidence, ExecutionContext, ToolOutcome
from kyros_mcp.hub.config import HubConfig

DEFAULT_MAX_DOWNLOAD_BYTES = 512 * 1024  # 512 KiB hard streaming cap
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = "kyros-mcp-web/0.1 (+https://github.com/kyros)"
DUCKDUCKGO_HTML_URL = "https://html.duckduckgo.com/html/"

_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".internal")
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ALLOWED_TEXT_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "application/xhtml+xml",
        "application/xml",
        "application/json",
        "application/ld+json",
        "application/rss+xml",
        "application/atom+xml",
    }
)
_IGNORED_HTML_TAGS: frozenset[str] = frozenset({"script", "style", "noscript", "template", "svg"})
_BLOCK_HTML_TAGS: frozenset[str] = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "figcaption",
        "figure",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "td",
        "th",
        "tr",
        "ul",
    }
)

DnsResolver = Callable[[str, int], Awaitable[Sequence[Any]] | Sequence[Any]]


class SSRFError(ValueError):
    """Raised when a URL fails SSRF or public-network validation."""

    def __init__(self, message: str, *, code: str = "ssrf_blocked") -> None:
        super().__init__(message)
        self.code = code


class _FetchError(Exception):
    """Internal typed fetch failure converted to a structured ToolOutcome."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True, slots=True)
class ValidatedUrl:
    """Result of validating a URL and its DNS resolutions against SSRF rules."""

    url: str
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _FetchedDocument:
    """Validated, size-bounded HTTP response body."""

    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    text: str
    bytes_read: int
    redirects_followed: int


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _check_single_ip_object(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a rejection reason if *addr* is not globally routable, else None."""
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_private:
        return "private"
    if addr.is_reserved:
        return "reserved"
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return "shared_cgnat"
    if not addr.is_global:
        return "non_global"
    return None


def _validate_public_ip(ip_text: str) -> str:
    """Validate that *ip_text* is a public, globally routable IP address."""
    cleaned = ip_text.strip()
    if not cleaned or "%" in cleaned:
        raise SSRFError(f"Blocked invalid or zoned IP address: {ip_text!r}")

    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise SSRFError(f"Blocked unparseable IP address: {ip_text!r}") from exc

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            mapped_reason = _check_single_ip_object(addr.ipv4_mapped)
            if mapped_reason is not None:
                raise SSRFError(
                    f"Blocked non-public IPv4-mapped IPv6 address ({mapped_reason}): {cleaned}"
                )
        if addr.sixtofour is not None:
            sixtofour_reason = _check_single_ip_object(addr.sixtofour)
            if sixtofour_reason is not None:
                raise SSRFError(
                    f"Blocked non-public 6to4 IPv6 address ({sixtofour_reason}): {cleaned}"
                )
        if addr.teredo is not None:
            for teredo_part in addr.teredo:
                teredo_reason = _check_single_ip_object(teredo_part)
                if teredo_reason is not None:
                    raise SSRFError(
                        f"Blocked non-public Teredo IPv6 address ({teredo_reason}): {cleaned}"
                    )

    reason = _check_single_ip_object(addr)
    if reason is not None:
        raise SSRFError(f"Blocked non-public IP address ({reason}): {cleaned}")
    return str(addr)


def _try_parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard or obfuscated (decimal/octal/hex) IPv4/IPv6 literals."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch non-canonical IPv4 literals like 2130706433, 0x7f000001, 0177.0.0.1, 127.1.
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _extract_ip_strings(records: Sequence[Any]) -> list[str]:
    ips: list[str] = []
    for item in records:
        if isinstance(item, str):
            ips.append(item)
        elif isinstance(item, tuple) and len(item) >= 5 and isinstance(item[4], tuple) and item[4]:
            ips.append(str(item[4][0]))
        else:
            raise SSRFError(f"Unsupported DNS resolver record format: {type(item).__name__}")
    return ips


async def _default_dns_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    return _extract_ip_strings(infos)


async def validate_public_url(
    url: str,
    *,
    dns_resolver: DnsResolver | None = None,
) -> ValidatedUrl:
    """Validate that *url* is a public http/https URL whose resolved IPs are all global."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFError("URL must be a non-empty string", code="invalid_url")
    if url != url.strip() or _has_control_chars(url):
        raise SSRFError(
            "URL must not contain leading/trailing whitespace or control characters",
            code="invalid_url",
        )

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise SSRFError(f"Invalid URL syntax: {exc}", code="invalid_url") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError(f"Blocked URL scheme {scheme!r}; only http and https are allowed")

    if not parsed.netloc or "\\" in parsed.netloc:
        raise SSRFError("Invalid or empty URL authority", code="invalid_url")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFError("Blocked URL with embedded credentials", code="invalid_url")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFError("URL must include a valid hostname", code="invalid_url")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SSRFError(f"Invalid URL port: {exc}", code="invalid_url") from exc

    if explicit_port is not None and explicit_port <= 0:
        raise SSRFError("URL port must be between 1 and 65535", code="invalid_url")

    port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    normalized_host = raw_host.rstrip(".").lower()

    if "%" in normalized_host:
        raise SSRFError("Blocked hostname with IPv6 zone identifier")

    if normalized_host in _BLOCKED_HOSTNAMES or normalized_host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise SSRFError(f"Blocked local or internal hostname: {normalized_host!r}")

    ip_literal = _try_parse_ip_literal(normalized_host)
    if ip_literal is not None:
        validated_ip = _validate_public_ip(str(ip_literal))
        return ValidatedUrl(
            url=url,
            scheme=scheme,
            host=normalized_host,
            port=port,
            resolved_ips=(validated_ip,),
        )

    resolver = dns_resolver if dns_resolver is not None else _default_dns_resolver
    try:
        raw_records = resolver(normalized_host, port)
        if inspect.isawaitable(raw_records):
            raw_records = await raw_records
    except SSRFError:
        raise
    except OSError as exc:
        raise SSRFError(
            f"DNS resolution failed for {normalized_host!r}: {exc}",
            code="dns_resolution_failed",
        ) from exc
    except Exception as exc:
        raise SSRFError(
            f"DNS resolution error for {normalized_host!r}: {type(exc).__name__}",
            code="dns_resolution_failed",
        ) from exc

    raw_ips = _extract_ip_strings(raw_records)
    if not raw_ips:
        raise SSRFError(
            f"DNS resolution returned no addresses for {normalized_host!r}",
            code="dns_resolution_failed",
        )

    validated_ips: list[str] = []
    seen_ips: set[str] = set()
    for candidate_ip in raw_ips:
        checked = _validate_public_ip(candidate_ip)
        if checked not in seen_ips:
            seen_ips.add(checked)
            validated_ips.append(checked)

    return ValidatedUrl(
        url=url,
        scheme=scheme,
        host=normalized_host,
        port=port,
        resolved_ips=tuple(validated_ips),
    )


def _is_allowed_text_content_type(content_type: str) -> tuple[bool, str]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if not media_type:
        return True, ""
    if media_type.startswith("text/"):
        return True, media_type
    if media_type in _ALLOWED_TEXT_MEDIA_TYPES:
        return True, media_type
    if media_type.endswith("+xml") or media_type.endswith("+json"):
        return True, media_type
    return False, media_type


def _decode_text_bytes(raw_bytes: bytes, response: httpx.Response, media_type: str) -> str:
    if not media_type and b"\x00" in raw_bytes[:4096]:
        raise _FetchError(
            "unsupported_content_type",
            "Rejected binary response payload containing null bytes without text Content-Type.",
        )
    encoding = response.encoding or "utf-8"
    try:
        return raw_bytes.decode(encoding, errors="replace")
    except LookupError:
        return raw_bytes.decode("utf-8", errors="replace")


def _build_pinned_request_target(
    validated: ValidatedUrl,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Pin live HTTP(S) connection to the first validated IP while preserving Host & TLS SNI."""
    parsed = urlsplit(validated.url)
    pinned_ip = validated.resolved_ips[0]
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if validated.scheme == "https" else 80
    if parsed.port is not None or validated.port != default_port:
        netloc = f"{ip_host}:{validated.port}"
    else:
        netloc = ip_host
    pinned_url = urlunsplit((validated.scheme, netloc, parsed.path, parsed.query, ""))
    headers = {"Host": parsed.netloc}
    extensions: dict[str, Any] = (
        {"sni_hostname": validated.host} if validated.scheme == "https" else {}
    )
    return pinned_url, headers, extensions


async def _fetch_guarded_document(
    url: str,
    *,
    timeout_seconds: float,
    max_download_bytes: int,
    max_redirects: int,
    http_transport: httpx.AsyncBaseTransport | None,
    dns_resolver: DnsResolver | None,
    pin_resolved_ip: bool | None = None,
) -> _FetchedDocument:
    current_url = url
    redirects_followed = 0
    should_pin = (http_transport is None) if pin_resolved_ip is None else pin_resolved_ip

    client_kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "trust_env": False,
        "timeout": httpx.Timeout(timeout_seconds),
        "headers": {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
        },
    }
    if http_transport is not None:
        client_kwargs["transport"] = http_transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        while True:
            try:
                validated = await validate_public_url(current_url, dns_resolver=dns_resolver)
            except SSRFError as exc:
                raise _FetchError(exc.code, str(exc), details={"url": current_url}) from exc

            if should_pin:
                request_url, request_headers, request_extensions = _build_pinned_request_target(
                    validated
                )
            else:
                request_url, request_headers, request_extensions = current_url, {}, {}

            try:
                async with client.stream(
                    "GET",
                    request_url,
                    headers=request_headers,
                    extensions=request_extensions,
                ) as response:
                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            raise _FetchError(
                                "invalid_redirect",
                                f"Redirect status {response.status_code} missing Location header.",
                                details={"url": current_url, "status_code": response.status_code},
                            )
                        if redirects_followed >= max_redirects:
                            raise _FetchError(
                                "too_many_redirects",
                                f"Exceeded maximum redirect limit ({max_redirects}).",
                                details={"url": current_url},
                            )
                        current_url = urljoin(current_url, location.strip())
                        redirects_followed += 1
                        continue

                    if response.status_code >= 400:
                        raise _FetchError(
                            "http_error",
                            f"HTTP request failed with status {response.status_code}.",
                            details={"url": current_url, "status_code": response.status_code},
                        )

                    raw_ct = response.headers.get("content-type", "")
                    allowed_ct, media_type = _is_allowed_text_content_type(raw_ct)
                    if not allowed_ct:
                        raise _FetchError(
                            "unsupported_content_type",
                            f"Rejected non-text or binary content-type: {media_type}",
                            details={"url": current_url, "content_type": media_type},
                        )

                    content_length_raw = response.headers.get("content-length")
                    if content_length_raw is not None:
                        try:
                            declared_length = int(content_length_raw.strip())
                        except ValueError:
                            declared_length = -1
                        if declared_length > max_download_bytes:
                            raise _FetchError(
                                "response_too_large",
                                (
                                    f"Response Content-Length ({declared_length} bytes) exceeds "
                                    f"limit ({max_download_bytes} bytes)."
                                ),
                                details={
                                    "url": current_url,
                                    "max_download_bytes": max_download_bytes,
                                },
                            )

                    buffer = bytearray()
                    total_bytes = 0
                    async for chunk in response.aiter_bytes():
                        if not chunk:
                            continue
                        total_bytes += len(chunk)
                        if total_bytes > max_download_bytes:
                            raise _FetchError(
                                "response_too_large",
                                (
                                    "Response body exceeded strict download limit "
                                    f"({max_download_bytes} bytes)."
                                ),
                                details={
                                    "url": current_url,
                                    "max_download_bytes": max_download_bytes,
                                },
                            )
                        buffer.extend(chunk)

                    decoded = _decode_text_bytes(bytes(buffer), response, media_type)
                    return _FetchedDocument(
                        requested_url=url,
                        final_url=current_url,
                        status_code=response.status_code,
                        content_type=media_type or raw_ct,
                        text=decoded,
                        bytes_read=total_bytes,
                        redirects_followed=redirects_followed,
                    )
            except _FetchError:
                raise
            except httpx.TimeoutException as exc:
                raise _FetchError(
                    "network_timeout",
                    f"Request timed out while fetching {current_url}.",
                    details={"url": current_url},
                ) from exc
            except httpx.HTTPError as exc:
                raise _FetchError(
                    "network_error",
                    f"HTTP client error ({type(exc).__name__}) while fetching {current_url}.",
                    details={"url": current_url},
                ) from exc


def _collapse_inline_whitespace(text: str) -> str:
    return " ".join(text.split())


def _normalize_readable_text(raw_text: str) -> str:
    lines: list[str] = []
    previous_blank = False
    for raw_line in raw_text.splitlines():
        cleaned = _collapse_inline_whitespace(raw_line)
        if not cleaned:
            if lines and not previous_blank:
                lines.append("")
                previous_blank = True
        else:
            lines.append(cleaned)
            previous_blank = False
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


class _PageTextParser(HTMLParser):
    """Extract clean readable text and title while stripping scripts/styles/noscript/comments."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_stack: list[str] = []
        self._in_title = False
        self._title_parts: list[str] = []
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_HTML_TAGS:
            self._ignored_stack.append(tag_lower)
            return
        if self._ignored_stack:
            return
        if tag_lower == "title":
            self._in_title = True
        elif tag_lower in _BLOCK_HTML_TAGS:
            self._text_parts.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if not self._ignored_stack and tag_lower in _BLOCK_HTML_TAGS:
            self._text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if self._ignored_stack:
            if tag_lower in self._ignored_stack:
                while self._ignored_stack:
                    popped = self._ignored_stack.pop()
                    if popped == tag_lower:
                        break
            return
        if tag_lower == "title":
            self._in_title = False
        elif tag_lower in _BLOCK_HTML_TAGS:
            self._text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._ignored_stack:
            return
        if self._in_title:
            self._title_parts.append(data)
            return
        self._text_parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Strip HTML comments completely.
        return

    @property
    def title(self) -> str:
        return _collapse_inline_whitespace("".join(self._title_parts))

    @property
    def text(self) -> str:
        return _normalize_readable_text("".join(self._text_parts))


class _LinkExtractorParser(HTMLParser):
    """Extract clean http/https anchor links from HTML."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._ignored_stack: list[str] = []
        self._current_href: str | None = None
        self._current_text_parts: list[str] = []
        self.links: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_HTML_TAGS:
            self._ignored_stack.append(tag_lower)
            return
        if self._ignored_stack:
            return
        if tag_lower == "a":
            attr_map = dict(attrs)
            href = attr_map.get("href")
            if href is not None:
                self._current_href = href.strip()
                self._current_text_parts = []

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if self._ignored_stack:
            if tag_lower in self._ignored_stack:
                while self._ignored_stack:
                    popped = self._ignored_stack.pop()
                    if popped == tag_lower:
                        break
            return
        if tag_lower == "a" and self._current_href is not None:
            raw_href = self._current_href
            text = _collapse_inline_whitespace("".join(self._current_text_parts))
            self._current_href = None
            self._current_text_parts = []
            resolved = _normalize_http_link(raw_href, self._base_url)
            if resolved is not None:
                self.links.append((text, resolved))

    def handle_data(self, data: str) -> None:
        if not self._ignored_stack and self._current_href is not None:
            self._current_text_parts.append(data)

    def handle_comment(self, data: str) -> None:
        return


def _normalize_http_link(raw_href: str, base_url: str) -> str | None:
    href = raw_href.strip()
    if not href or href.startswith("#") or _has_control_chars(href):
        return None
    joined = urljoin(base_url, href)
    try:
        parsed = urlsplit(joined)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    # Strip fragment so identical targets deduplicate cleanly.
    return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, ""))


def _unwrap_ddg_url(raw_href: str) -> str | None:
    href = raw_href.strip()
    if not href or _has_control_chars(href):
        return None
    if href.startswith("//"):
        candidate = f"https:{href}"
    elif href.startswith("/"):
        candidate = urljoin("https://duckduckgo.com", href)
    else:
        candidate = href

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None

    host = parsed.hostname.lower()
    path = parsed.path.rstrip("/")
    if host.endswith("duckduckgo.com"):
        if path == "/l":
            uddg_values = parse_qs(parsed.query).get("uddg")
            if not uddg_values or not uddg_values[0].strip():
                return None
            target = unquote(uddg_values[0].strip())
            return _normalize_http_link(target, "https://duckduckgo.com")
        if path == "/y.js":
            # DuckDuckGo ad-tracking redirect.
            return None

    return _normalize_http_link(candidate, "https://duckduckgo.com")


class _DuckDuckGoParser(HTMLParser):
    """Parse DuckDuckGo HTML search results without regex HTML scraping."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_stack: list[str] = []
        self._ad_depth = 0
        self._in_title_anchor = False
        self._snippet_tag: str | None = None
        self._snippet_depth = 0
        self._title_parts: list[str] = []
        self._snippet_parts: list[str] = []
        self._current_url: str | None = None
        self._current_title: str = ""
        self._current_snippet: str = ""
        self.results: list[dict[str, str]] = []

    def _flush_current(self) -> None:
        if self._current_url and self._current_title:
            self.results.append(
                {
                    "title": self._current_title,
                    "url": self._current_url,
                    "snippet": self._current_snippet,
                }
            )
        self._current_url = None
        self._current_title = ""
        self._current_snippet = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_HTML_TAGS:
            self._ignored_stack.append(tag_lower)
            return
        if self._ignored_stack:
            return

        attr_map = dict(attrs)
        classes = set((attr_map.get("class") or "").split())

        if self._ad_depth > 0:
            self._ad_depth += 1
            return

        if "result--ad" in classes:
            self._ad_depth = 1
            return

        if tag_lower == "a" and "result__a" in classes:
            self._flush_current()
            href = attr_map.get("href") or ""
            self._current_url = _unwrap_ddg_url(href)
            self._in_title_anchor = True
            self._title_parts = []
            return

        if "result__snippet" in classes and self._snippet_tag is None:
            self._snippet_tag = tag_lower
            self._snippet_depth = 1
            self._snippet_parts = []
            return

        if self._snippet_tag is not None and tag_lower == self._snippet_tag:
            self._snippet_depth += 1

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if self._ignored_stack:
            if tag_lower in self._ignored_stack:
                while self._ignored_stack:
                    popped = self._ignored_stack.pop()
                    if popped == tag_lower:
                        break
            return

        if self._ad_depth > 0:
            self._ad_depth -= 1
            return

        if tag_lower == "a" and self._in_title_anchor:
            self._in_title_anchor = False
            self._current_title = _collapse_inline_whitespace("".join(self._title_parts))
            self._title_parts = []
            return

        if self._snippet_tag is not None and tag_lower == self._snippet_tag:
            self._snippet_depth -= 1
            if self._snippet_depth <= 0:
                self._snippet_tag = None
                self._snippet_depth = 0
                self._current_snippet = _collapse_inline_whitespace("".join(self._snippet_parts))
                self._snippet_parts = []
                self._flush_current()

    def handle_data(self, data: str) -> None:
        if self._ignored_stack or self._ad_depth > 0:
            return
        if self._in_title_anchor:
            self._title_parts.append(data)
        elif self._snippet_tag is not None:
            self._snippet_parts.append(data)

    def handle_comment(self, data: str) -> None:
        return

    def finalize(self) -> list[dict[str, str]]:
        self._flush_current()
        return self.results


class WebSearchInput(BaseModel):
    """Arguments for `web__search`."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=400)
    max_results: int = Field(default=5, ge=1, le=10)
    region: str | None = Field(default=None, min_length=2, max_length=16)

    @field_validator("query")
    @classmethod
    def _validate_query(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped or _has_control_chars(stripped):
            raise ValueError("query must be non-empty and free of control characters")
        return stripped

    @field_validator("region")
    @classmethod
    def _validate_region(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped or _has_control_chars(stripped) or any(ch.isspace() for ch in stripped):
            raise ValueError("region must be a valid DuckDuckGo region code without whitespace")
        return stripped


class WebFetchPageInput(BaseModel):
    """Arguments for `web__fetch_page`."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    max_chars: int = Field(default=8000, ge=200, le=32000)


class WebExtractLinksInput(BaseModel):
    """Arguments for `web__extract_links`."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048)
    same_domain_only: bool = False
    max_links: int = Field(default=30, ge=1, le=100)


def _failed_outcome(
    tool_name: str,
    exc: _FetchError,
) -> ToolOutcome:
    return ToolOutcome(
        status="failed",
        tool_name=tool_name,
        error_code=exc.error_code,
        retryable=False,
        effect_state="none",
        data=exc.details,
        message=exc.message,
    )


def build_web_server(
    config: HubConfig,
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
    dns_resolver: DnsResolver | None = None,
    max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    request_timeout_seconds: float | None = None,
) -> BuiltInServer:
    """Build the SSRF-hardened `web` MCP server with search, fetch, and link extraction tools."""
    if max_download_bytes < 1:
        raise ValueError("max_download_bytes must be >= 1")
    if max_redirects < 0:
        raise ValueError("max_redirects must be >= 0")

    timeout_seconds = (
        request_timeout_seconds
        if request_timeout_seconds is not None
        else config.default_timeout_seconds
    )

    server = BuiltInServer(
        "web",
        version="0.1.0",
        description="SSRF-hardened cross-platform web search, page reading, and link extraction.",
    )

    @server.tool(
        "search",
        description=(
            "Search the web via DuckDuckGo HTML and return structured titles, URLs, and snippets."
        ),
        input_model=WebSearchInput,
        access="read",
        risk="low",
        network=True,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=timeout_seconds,
        max_output_bytes=65536,
        side_effect="network_request",
    )
    async def web_search(args: WebSearchInput, _ctx: ExecutionContext) -> ToolOutcome:
        params: dict[str, str] = {"q": args.query}
        if args.region is not None:
            params["kl"] = args.region
        search_url = str(httpx.URL(DUCKDUCKGO_HTML_URL, params=params))

        try:
            doc = await _fetch_guarded_document(
                search_url,
                timeout_seconds=timeout_seconds,
                max_download_bytes=max_download_bytes,
                max_redirects=max_redirects,
                http_transport=http_transport,
                dns_resolver=dns_resolver,
            )
        except _FetchError as exc:
            return _failed_outcome("web__search", exc)

        parser = _DuckDuckGoParser()
        parser.feed(doc.text)
        parser.close()
        raw_results = parser.finalize()

        deduped: list[dict[str, str]] = []
        seen_urls: set[str] = set()
        for item in raw_results:
            target_url = item["url"]
            if target_url in seen_urls:
                continue
            seen_urls.add(target_url)
            deduped.append(item)
            if len(deduped) >= args.max_results:
                break

        return ToolOutcome(
            status="succeeded",
            tool_name="web__search",
            effect_state="none",
            data={
                "query": args.query,
                "region": args.region,
                "count": len(deduped),
                "results": deduped,
            },
            message=f"Found {len(deduped)} search result(s) for {args.query!r}.",
            evidence=[
                Evidence(
                    source="web__search",
                    kind="observation",
                    reference=doc.final_url,
                    data={
                        "status_code": doc.status_code,
                        "bytes_read": doc.bytes_read,
                        "result_count": len(deduped),
                    },
                    verified=True,
                )
            ],
        )

    @server.tool(
        "fetch_page",
        description="Fetch a public web page with SSRF protection and extract clean readable text.",
        input_model=WebFetchPageInput,
        access="read",
        risk="low",
        network=True,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=timeout_seconds,
        max_output_bytes=262144,
        side_effect="network_request",
    )
    async def web_fetch_page(args: WebFetchPageInput, _ctx: ExecutionContext) -> ToolOutcome:
        try:
            doc = await _fetch_guarded_document(
                args.url,
                timeout_seconds=timeout_seconds,
                max_download_bytes=max_download_bytes,
                max_redirects=max_redirects,
                http_transport=http_transport,
                dns_resolver=dns_resolver,
            )
        except _FetchError as exc:
            return _failed_outcome("web__fetch_page", exc)

        media_type = doc.content_type.split(";", 1)[0].strip().lower()
        if media_type in {"text/html", "application/xhtml+xml", ""}:
            parser = _PageTextParser()
            parser.feed(doc.text)
            parser.close()
            title = parser.title
            full_text = parser.text
        else:
            title = ""
            full_text = _normalize_readable_text(doc.text)

        truncated = len(full_text) > args.max_chars
        bounded_text = full_text[: args.max_chars] if truncated else full_text

        return ToolOutcome(
            status="succeeded",
            tool_name="web__fetch_page",
            effect_state="none",
            data={
                "url": args.url,
                "final_url": doc.final_url,
                "status_code": doc.status_code,
                "content_type": doc.content_type,
                "title": title,
                "text": bounded_text,
                "char_count": len(bounded_text),
                "total_chars": len(full_text),
                "truncated": truncated,
            },
            message=(
                f"Fetched {doc.final_url} ({len(bounded_text)} chars"
                f"{', truncated' if truncated else ''})."
            ),
            evidence=[
                Evidence(
                    source="web__fetch_page",
                    kind="observation",
                    reference=doc.final_url,
                    data={
                        "status_code": doc.status_code,
                        "content_type": doc.content_type,
                        "bytes_read": doc.bytes_read,
                        "redirects_followed": doc.redirects_followed,
                    },
                    verified=True,
                )
            ],
        )

    @server.tool(
        "extract_links",
        description=(
            "Fetch a public web page with SSRF protection and extract deduplicated "
            "http/https links."
        ),
        input_model=WebExtractLinksInput,
        access="read",
        risk="low",
        network=True,
        private_data=False,
        requires_confirmation=False,
        timeout_seconds=timeout_seconds,
        max_output_bytes=131072,
        side_effect="network_request",
    )
    async def web_extract_links(args: WebExtractLinksInput, _ctx: ExecutionContext) -> ToolOutcome:
        try:
            doc = await _fetch_guarded_document(
                args.url,
                timeout_seconds=timeout_seconds,
                max_download_bytes=max_download_bytes,
                max_redirects=max_redirects,
                http_transport=http_transport,
                dns_resolver=dns_resolver,
            )
        except _FetchError as exc:
            return _failed_outcome("web__extract_links", exc)

        parser = _LinkExtractorParser(doc.final_url)
        parser.feed(doc.text)
        parser.close()

        base_host = (urlsplit(doc.final_url).hostname or "").rstrip(".").lower()
        deduped: list[dict[str, str]] = []
        seen_urls: set[str] = set()

        for text, link_url in parser.links:
            if args.same_domain_only:
                link_host = (urlsplit(link_url).hostname or "").rstrip(".").lower()
                if link_host != base_host:
                    continue
            if link_url in seen_urls:
                continue
            seen_urls.add(link_url)
            deduped.append({"text": text, "url": link_url})
            if len(deduped) >= args.max_links:
                break

        return ToolOutcome(
            status="succeeded",
            tool_name="web__extract_links",
            effect_state="none",
            data={
                "url": args.url,
                "final_url": doc.final_url,
                "same_domain_only": args.same_domain_only,
                "count": len(deduped),
                "links": deduped,
            },
            message=f"Extracted {len(deduped)} unique link(s) from {doc.final_url}.",
            evidence=[
                Evidence(
                    source="web__extract_links",
                    kind="observation",
                    reference=doc.final_url,
                    data={
                        "status_code": doc.status_code,
                        "bytes_read": doc.bytes_read,
                        "link_count": len(deduped),
                    },
                    verified=True,
                )
            ],
        )

    return server


__all__ = [
    "DEFAULT_MAX_DOWNLOAD_BYTES",
    "DEFAULT_MAX_REDIRECTS",
    "DUCKDUCKGO_HTML_URL",
    "DnsResolver",
    "SSRFError",
    "ValidatedUrl",
    "WebExtractLinksInput",
    "WebFetchPageInput",
    "WebSearchInput",
    "build_web_server",
    "validate_public_url",
]
