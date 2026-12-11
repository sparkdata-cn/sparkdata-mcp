"""离线 Mock Transport 测试夹具：零外网依赖模拟全部 JSON/Form HTTP 请求与物理隔离凭据环境。"""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl
from urllib.request import Request

import pytest

from sparkdata_mcp.client_adapter import SparkDataAdapter
from sparkdata_mcp.config import McpConfig


class MockRouter:
    """记录请求并按自定义规则返回 `(status, headers, raw_bytes)` 的可编程传输层。"""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self._handler: Callable[[Request], tuple[int, dict[str, str], bytes]] | None = None

    def set_handler(self, fn: Callable[[Request], tuple[int, dict[str, str], bytes]]) -> None:
        self._handler = fn

    def __call__(self, request: Request, timeout: float) -> tuple[int, dict[str, str], bytes]:
        raw_body = request.data.decode("utf-8") if request.data else None
        headers = {k.lower(): v for k, v in request.header_items()}
        parsed_body: Any = None
        if raw_body:
            content_type = headers.get("content-type", "").lower()
            if "application/x-www-form-urlencoded" in content_type:
                parsed_body = dict(parse_qsl(raw_body, keep_blank_values=True))
            else:
                parsed_body = json.loads(raw_body)
        self.calls.append(
            {
                "method": request.get_method(),
                "url": request.full_url,
                "headers": headers,
                "body": parsed_body,
                "raw_body": raw_body,
                "timeout": timeout,
            }
        )
        assert self._handler is not None, f"Unhandled mock request: {request.get_method()} {request.full_url}"
        return self._handler(request)


def json_response(
    payload: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """构造标准 UTF-8 JSON 模拟响应元组。"""

    merged = {"Content-Type": "application/json"}
    if headers:
        merged.update(headers)
    return status, merged, json.dumps(payload, ensure_ascii=False).encode("utf-8")


@pytest.fixture(autouse=True)
def _isolate_mcp_credential_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """将全部单测的默认凭据与锁目录物理隔离至临时沙箱，绝不触碰宿主真实用户目录。"""

    isolated_home = tmp_path / "isolated_sparkdata"
    monkeypatch.setenv("SPARKDATA_HOME", str(isolated_home))
    monkeypatch.setenv("SPARKDATA_MCP_CREDENTIAL_DIR", str(isolated_home / "credentials" / "mcp"))
    monkeypatch.delenv("SPARKDATA_API_KEY", raising=False)
    monkeypatch.delenv("SPARKDATA_API_KEY_FILE", raising=False)
    monkeypatch.delenv("SPARKDATA_BASE_URL", raising=False)


@pytest.fixture()
def mock_router() -> MockRouter:
    return MockRouter()


@pytest.fixture()
def authed_adapter(mock_router: MockRouter) -> SparkDataAdapter:
    cfg = McpConfig(api_key="test_secret_token_do_not_echo", base_url="https://spark-data.cn", timeout=15.0)
    return SparkDataAdapter(cfg, transport=mock_router, sleep=lambda _: None)


@pytest.fixture()
def anon_adapter(mock_router: MockRouter) -> SparkDataAdapter:
    cfg = McpConfig(api_key="", base_url="https://spark-data.cn", timeout=15.0)
    return SparkDataAdapter(cfg, transport=mock_router, sleep=lambda _: None)
