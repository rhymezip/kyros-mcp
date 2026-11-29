"""Offline tests for the SSRF-hardened Web Research MCP server (`web`)."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from pydantic import ValidationError

from kyros_mcp.core import ExecutionContext
from kyros_mcp.hub import BuiltInServersConfig, HubConfig, McpHub
from kyros_mcp.security import Permissions
from kyros_mcp.servers.web import (
    SSRFError,
    WebExtractLinksInput,
    WebFetchPageInput,
    WebSearchInput,
    build_web_server,
    validate_public_url,
)


def _public_dns(host: str, _port: int) -> list[str]:
    mapping = {
        "example.com": ["93.184.216.34"],
        "docs.example.com": ["93.184.216.35"],
        "other.org": ["1.1.1.1"],
        "html.duckduckgo.com": ["52.142.124.215"],
    }
    return mapping.get(host, ["93.184.216.34"])


class _ChunkedInfiniteStream(httpx.AsyncByteStream):
    """Streaming body that tracks how many chunks were pulled before aborting."""

    def __init__(self, chunk: bytes, total_chunks: int) -> None:
        self._chunk = chunk
        self._total_chunks = total_chunks
        self.chunks_yielded = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for _ in range(self._total_chunks):
            self.chunks_yielded += 1
            yield self._chunk


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://127.0.0.1:8080/secret",
        "http://localhost/health",
        "http://localhost./health",
        "http://api.localhost/v1",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://172.16.0.10/db",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/cgnat",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://2130706433/",
        "http://0x7f000001/",
        "file:///etc/passwd",
        "ftp://example.com/archive.tar.gz",
        "gopher://example.com:70/1",
        "http://user:pass@example.com/private",
        "https://token@example.com/",
        "http:///missing-host",
        "https://example.com/\r\ninjected",
        "https://example.com/\x00null",
        "https://[fe80::1%eth0]/",
    ],
)
async def test_validate_public_url_blocks_ssrf_and_invalid_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFError):
        await validate_public_url(blocked_url, dns_resolver=_public_dns)


async def test_validate_public_url_allows_public_ip_and_hostname() -> None:
    res_domain = await validate_public_url("https://example.com/article", dns_resolver=_public_dns)
    assert res_domain.host == "example.com"
    assert res_domain.port == 443
    assert res_domain.resolved_ips == ("93.184.216.34",)

    res_ipv6 = await validate_public_url(
        "https://[2606:4700:4700::1111]/",
        dns_resolver=_public_dns,
    )
    assert res_ipv6.resolved_ips == ("2606:4700:4700::1111",)


async def test_validate_public_url_blocks_dns_rebinding_and_mixed_ips() -> None:
    def mixed_dns(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "127.0.0.1"]

    with pytest.raises(SSRFError):
        await validate_public_url("https://rebind.example/data", dns_resolver=mixed_dns)

    calls = 0

    def rebinding_dns(_host: str, _port: int) -> list[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return ["93.184.216.34"]
        return ["10.0.0.5"]

    first = await validate_public_url("https://rebind.example/step1", dns_resolver=rebinding_dns)
    assert first.resolved_ips == ("93.184.216.34",)
    with pytest.raises(SSRFError):
        await validate_public_url("https://rebind.example/step2", dns_resolver=rebinding_dns)


async def test_redirect_to_metadata_endpoint_is_blocked_without_requesting_target() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        if request.url.host == "example.com":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
            )
        raise AssertionError(f"Blocked redirect target must never be requested: {request.url}")

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool(
            "web__fetch_page",
            {"url": "https://example.com/start"},
        )

    assert outcome.status == "failed"
    assert outcome.error_code == "ssrf_blocked"
    assert requested_urls == ["https://example.com/start"]


async def test_redirect_dns_rebinding_on_second_hop_is_blocked() -> None:
    dns_calls = 0

    def rebinding_dns(host: str, _port: int) -> list[str]:
        nonlocal dns_calls
        if host == "rebind.example":
            dns_calls += 1
            return ["93.184.216.34"] if dns_calls == 1 else ["192.168.1.10"]
        return ["93.184.216.34"]

    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://rebind.example/next"})

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=rebinding_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool("web__fetch_page", {"url": "https://rebind.example/init"})

    assert outcome.status == "failed"
    assert outcome.error_code == "ssrf_blocked"
    assert seen == ["https://rebind.example/init"]


async def test_redirect_limit_enforced_and_valid_redirect_allowed() -> None:
    def many_redirects_handler(request: httpx.Request) -> httpx.Response:
        hop = int(request.url.params.get("hop", "0"))
        return httpx.Response(302, headers={"Location": f"https://example.com/r?hop={hop + 1}"})

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(many_redirects_handler),
        dns_resolver=_public_dns,
        max_redirects=5,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool("web__fetch_page", {"url": "https://example.com/r?hop=0"})

    assert outcome.status == "failed"
    assert outcome.error_code == "too_many_redirects"

    def two_hop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/old":
            return httpx.Response(301, headers={"Location": "/new"})
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=(
                "<html><head><title>Moved</title></head>"
                "<body><p>Arrived safely.</p></body></html>"
            ),
        )

    server_ok = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(two_hop_handler),
        dns_resolver=_public_dns,
    )
    hub_ok = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub_ok.register_builtin(server_ok)

    async with hub_ok:
        ok_outcome = await hub_ok.call_tool("web__fetch_page", {"url": "https://example.com/old"})

    assert ok_outcome.status == "succeeded"
    assert ok_outcome.data["final_url"] == "https://example.com/new"
    assert ok_outcome.data["title"] == "Moved"
    assert "Arrived safely." in ok_outcome.data["text"]


async def test_oversized_response_body_streaming_cap_and_content_length() -> None:
    stream = _ChunkedInfiniteStream(b"A" * 256, total_chunks=100)

    def streaming_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            stream=stream,
        )

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(streaming_handler),
        dns_resolver=_public_dns,
        max_download_bytes=1024,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool("web__fetch_page", {"url": "https://example.com/huge"})

    assert outcome.status == "failed"
    assert outcome.error_code == "response_too_large"
    # 4 chunks = 1024 bytes, 5th chunk = 1280 > 1024 triggers abort immediately.
    assert stream.chunks_yielded == 5

    def cl_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain", "Content-Length": "9999999"},
            content=b"small",
        )

    server_cl = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(cl_handler),
        dns_resolver=_public_dns,
        max_download_bytes=1024,
    )
    hub_cl = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub_cl.register_builtin(server_cl)

    async with hub_cl:
        cl_outcome = await hub_cl.call_tool("web__fetch_page", {"url": "https://example.com/cl"})

    assert cl_outcome.status == "failed"
    assert cl_outcome.error_code == "response_too_large"


@pytest.mark.parametrize(
    "content_type",
    [
        "application/octet-stream",
        "application/x-executable",
        "application/x-msdownload",
        "application/zip",
        "application/gzip",
        "image/png",
    ],
)
async def test_binary_content_type_rejected_cleanly(content_type: str) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": content_type},
            content=b"\x7fELFbinary",
        )

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool("web__fetch_page", {"url": "https://example.com/bin"})

    assert outcome.status == "failed"
    assert outcome.error_code == "unsupported_content_type"


async def test_fetch_page_strips_scripts_styles_noscript_comments_and_truncates() -> None:
    html_body = """<!doctype html>
    <html>
      <head>
        <title>  Kyros   Test Page  </title>
        <style>body { color: red; }</style>
        <script>window.secret = "do_not_leak";</script>
      </head>
      <body>
        <!-- secret html comment -->
        <noscript>Enable JS warning</noscript>
        <h1>Main Heading</h1>
        <p>First paragraph with <b>bold</b> text.</p>
        <p>Second paragraph: """ + ("word " * 120) + """</p>
      </body>
    </html>"""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=html_body,
        )

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        full_outcome = await hub.call_tool(
            "web__fetch_page",
            {"url": "https://example.com/doc", "max_chars": 8000},
        )
        trunc_outcome = await hub.call_tool(
            "web__fetch_page",
            {"url": "https://example.com/doc", "max_chars": 200},
        )

    assert full_outcome.status == "succeeded"
    assert full_outcome.data["title"] == "Kyros Test Page"
    assert full_outcome.data["truncated"] is False
    text = full_outcome.data["text"]
    assert "Main Heading" in text
    assert "First paragraph with bold text." in text
    assert "do_not_leak" not in text
    assert "color: red" not in text
    assert "Enable JS warning" not in text
    assert "secret html comment" not in text
    assert any(ev.kind == "observation" and ev.verified for ev in full_outcome.evidence)

    assert trunc_outcome.status == "succeeded"
    assert trunc_outcome.data["truncated"] is True
    assert trunc_outcome.data["char_count"] == 200
    assert len(trunc_outcome.data["text"]) == 200


async def test_web_search_parses_duckduckgo_html_strips_redirects_and_filters_schemes() -> None:
    ddg_html = (
        "<!doctype html><html><body>"
        '<div class="result result--ad">'
        '<a class="result__a" href="https://duckduckgo.com/y.js?ad_domain=spam.test">'
        "Sponsored Ad</a>"
        '<a class="result__snippet">Buy spam now</a>'
        "</div>"
        '<div class="result results_links">'
        '<h2 class="result__title">'
        '<a class="result__a" '
        'href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.python.org%2F3%2F&amp;rut=abc123">'
        "Python <b>3</b> Docs"
        "</a></h2>"
        '<a class="result__snippet" href="#">Official <b>Python</b> documentation.</a>'
        "</div>"
        '<div class="result results_links">'
        '<h2 class="result__title">'
        '<a class="result__a" href="javascript:alert(1)">XSS Link</a>'
        "</h2>"
        '<div class="result__snippet">Should be filtered out.</div>'
        "</div>"
        '<div class="result results_links">'
        '<h2 class="result__title">'
        '<a class="result__a" href="https://example.com/guide">Example Guide</a>'
        "</h2>"
        '<div class="result__snippet">Clean direct result.</div>'
        "</div>"
        '<div class="result results_links">'
        '<h2 class="result__title">'
        '<a class="result__a" href="https://example.com/guide">Duplicate Guide</a>'
        "</h2>"
        '<div class="result__snippet">Duplicate URL should be deduplicated.</div>'
        "</div>"
        "</body></html>"
    )

    captured_params: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).startswith("https://html.duckduckgo.com/html/")
        captured_params.update(dict(request.url.params))
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=ddg_html,
        )

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        outcome = await hub.call_tool(
            "web__search",
            {"query": "python docs", "max_results": 5, "region": "us-en"},
        )

    assert outcome.status == "succeeded"
    assert captured_params == {"q": "python docs", "kl": "us-en"}
    results = outcome.data["results"]
    assert results == [
        {
            "title": "Python 3 Docs",
            "url": "https://docs.python.org/3/",
            "snippet": "Official Python documentation.",
        },
        {
            "title": "Example Guide",
            "url": "https://example.com/guide",
            "snippet": "Clean direct result.",
        },
    ]
    assert any(ev.kind == "observation" and ev.verified for ev in outcome.evidence)


async def test_web_extract_links_filters_dedupes_and_supports_same_domain_only() -> None:
    page_html = """<!doctype html>
    <html>
      <body>
        <a href="/about">About Us</a>
        <a href="/about#team">About Team Duplicate</a>
        <a href="https://example.com/pricing?plan=pro">Pricing</a>
        <a href="https://other.org/reference">External Reference</a>
        <a href="mailto:hello@example.com">Email</a>
        <a href="javascript:void(0)">JS</a>
        <a href="#top">Top</a>
      </body>
    </html>"""

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            text=page_html,
        )

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=True)))
    hub.register_builtin(server)

    async with hub:
        all_links = await hub.call_tool(
            "web__extract_links",
            {"url": "https://example.com/home", "same_domain_only": False, "max_links": 10},
        )
        same_domain = await hub.call_tool(
            "web__extract_links",
            {"url": "https://example.com/home", "same_domain_only": True, "max_links": 10},
        )

    assert all_links.status == "succeeded"
    assert all_links.data["links"] == [
        {"text": "About Us", "url": "https://example.com/about"},
        {"text": "Pricing", "url": "https://example.com/pricing?plan=pro"},
        {"text": "External Reference", "url": "https://other.org/reference"},
    ]
    assert any(ev.kind == "observation" and ev.verified for ev in all_links.evidence)

    assert same_domain.status == "succeeded"
    assert same_domain.data["links"] == [
        {"text": "About Us", "url": "https://example.com/about"},
        {"text": "Pricing", "url": "https://example.com/pricing?plan=pro"},
    ]


async def test_hub_policy_denies_web_tools_when_allow_network_false() -> None:
    transport_called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal transport_called
        transport_called = True
        return httpx.Response(200, text="should never run")

    server = build_web_server(
        HubConfig(),
        http_transport=httpx.MockTransport(handler),
        dns_resolver=_public_dns,
    )
    hub = McpHub(HubConfig(permissions=Permissions(allow_network=False)))
    hub.register_builtin(server)

    async with hub:
        tools = await hub.list_tools(server="web")
        assert {t.tool_name for t in tools} == {
            "web__search",
            "web__fetch_page",
            "web__extract_links",
        }
        assert all(t.metadata.network is True for t in tools)
        assert all(t.metadata.side_effect == "network_request" for t in tools)

        for name, args in [
            ("web__search", {"query": "kyros"}),
            ("web__fetch_page", {"url": "https://example.com"}),
            ("web__extract_links", {"url": "https://example.com"}),
        ]:
            outcome = await hub.call_tool(name, args, context=ExecutionContext())
            assert outcome.status == "unsupported"
            assert outcome.error_code == "network_not_allowed"

    assert transport_called is False


def test_input_models_forbid_extra_fields() -> None:
    with pytest.raises(ValidationError):
        WebSearchInput.model_validate({"query": "test", "unexpected": 1})
    with pytest.raises(ValidationError):
        WebFetchPageInput.model_validate({"url": "https://example.com", "extra": True})
    with pytest.raises(ValidationError):
        WebExtractLinksInput.model_validate({"url": "https://example.com", "foo": "bar"})


async def test_builtin_factory_loads_web_server_via_hub_config() -> None:
    cfg = HubConfig(
        builtins=BuiltInServersConfig(system=False, workspace=False, web=True, desktop=False)
    )
    hub = McpHub.from_config(cfg)
    async with hub:
        tools = await hub.list_tools(server="web")
    assert {tool.tool_name for tool in tools} == {
        "web__search",
        "web__fetch_page",
        "web__extract_links",
    }


async def test_dns_rebinding_ip_pinning_preserves_host_and_sni() -> None:
    from kyros_mcp.servers.web import (
        _build_pinned_request_target,
        _fetch_guarded_document,
        validate_public_url,
    )

    validated = await validate_public_url(
        "https://rebind.example:8443/docs?page=1",
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    pinned_url, hdrs, exts = _build_pinned_request_target(validated)
    assert pinned_url == "https://93.184.216.34:8443/docs?page=1"
    assert hdrs == {"Host": "rebind.example:8443"}
    assert exts == {"sni_hostname": "rebind.example"}

    observed: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        observed["url"] = str(request.url)
        observed["host"] = request.headers.get("host")
        observed["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<html><title>Pinned</title><body><p>OK</p></body></html>",
        )

    doc = await _fetch_guarded_document(
        "https://rebind.example/article",
        timeout_seconds=5.0,
        max_download_bytes=65536,
        max_redirects=2,
        http_transport=httpx.MockTransport(handler),
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
        pin_resolved_ip=True,
    )
    assert observed["url"] == "https://93.184.216.34/article"
    assert observed["host"] == "rebind.example"
    assert observed["sni"] == "rebind.example"
    assert doc.final_url == "https://rebind.example/article"
    assert "Pinned" in doc.text
