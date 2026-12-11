"""用内存 HTTP 响应验证鉴权重定向策略。"""

from __future__ import annotations

from email.message import Message
from io import BytesIO, StringIO
from urllib.error import URLError
from urllib.request import HTTPHandler, HTTPSHandler, ProxyHandler, Request, build_opener
from urllib.response import addinfourl

import pytest
from sparkdata.errors import NetworkError, SparkDataError

from sparkdata_mcp import transport
from sparkdata_mcp.auth import post_oauth_form
from sparkdata_mcp.cli import main
from sparkdata_mcp.client_adapter import SparkDataAdapter
from sparkdata_mcp.config import DEFAULT_BASE_URL, McpConfig


class _MemoryHandler(HTTPHandler, HTTPSHandler):
    def __init__(self) -> None:
        super().__init__()
        self.requests: list[Request] = []
        self.destination = ""

    def http_open(self, request: Request) -> addinfourl:
        self.requests.append(request)
        headers = Message()
        if request.full_url.endswith("/network-error"):
            raise URLError("offline")
        if len(self.requests) == 1:
            headers["Location"] = self.destination
            response = addinfourl(BytesIO(b"{}"), headers, request.full_url, 302)
            response.msg = "Found"
        else:
            response = addinfourl(BytesIO(b'{"data": {"ok": true}}'), headers, request.full_url, 200)
            response.msg = "OK"
        return response

    https_open = http_open


@pytest.fixture
def memory_http(monkeypatch: pytest.MonkeyPatch) -> _MemoryHandler:
    handler = _MemoryHandler()
    monkeypatch.setattr(
        transport, "build_opener", lambda *handlers: build_opener(ProxyHandler({}), handler, *handlers)
    )
    return handler


@pytest.mark.parametrize(
    "destination",
    [
        "https://other.example/result",
        "http://spark-data.cn/result",
        "https://spark-data.cn:8443/result",
        "https://user@spark-data.cn/result",
        "https://spark-data.cn:invalid/result",
    ],
)
def test_market_api_blocks_cross_origin_redirect(
    memory_http: _MemoryHandler, destination: str
) -> None:
    memory_http.destination = destination
    adapter = SparkDataAdapter(McpConfig(api_key="fixture-token"))

    with pytest.raises(SparkDataError) as exc:
        adapter.call_raw("GET", "/v1/market")

    assert exc.value.status == 302
    assert [req.full_url for req in memory_http.requests] == [f"{DEFAULT_BASE_URL}/v1/market"]


@pytest.mark.parametrize(
    ("destination", "token"),
    [
        ("/result", "fixture-token"),
        ("https://spark-data.cn:443/result", "fixture-token"),
        ("https://other.example/result", ""),
    ],
)
def test_allowed_redirects(memory_http: _MemoryHandler, destination: str, token: str) -> None:
    memory_http.destination = destination
    adapter = SparkDataAdapter(McpConfig(api_key=token))

    data, _, _ = adapter.call_raw("GET", "/v1/market", auth_required=bool(token))

    assert data == {"ok": True}
    assert len(memory_http.requests) == 2
    expected_header = f"Bearer {token}" if token else None
    assert memory_http.requests[1].get_header("Authorization") == expected_header


def test_oauth_form_blocks_cross_origin_redirect(memory_http: _MemoryHandler) -> None:
    memory_http.destination = "https://other.example/result"

    status, _, _ = post_oauth_form(
        DEFAULT_BASE_URL,
        "/v1/oauth/token",
        {"grant_type": "refresh_token", "refresh_token": "fixture-token"},
        transport=transport.default_transport,
        timeout=10.0,
    )

    assert status == 302
    assert len(memory_http.requests) == 1
    assert memory_http.requests[0].data is not None


def test_cli_auth_check_blocks_cross_origin_redirect(memory_http: _MemoryHandler) -> None:
    memory_http.destination = "https://other.example/result"

    assert main(
        ["auth", "status", "--check"],
        environ={"SPARKDATA_API_KEY": "fixture-token"},
        err=StringIO(),
    ) == 3
    assert [req.full_url for req in memory_http.requests] == [f"{DEFAULT_BASE_URL}/v1/cli/auth/status"]


def test_transport_preserves_network_error(memory_http: _MemoryHandler) -> None:
    with pytest.raises(NetworkError, match="offline"):
        transport.default_transport(Request(f"{DEFAULT_BASE_URL}/network-error"), 10.0)
