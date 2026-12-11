"""MCP 协议层端到端测试：list_tools / ToolAnnotations / list_resources / read_resource / call_tool / run_stdio_server。"""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
from unittest.mock import patch

import anyio
from mcp.client.session import ClientSession
import mcp.types as types
import pytest

from sparkdata_mcp import create_server
from sparkdata_mcp.config import McpConfig
from sparkdata_mcp.server import QUICKSTART_URI, run_stdio_server
from conftest import MockRouter, json_response


def test_mcp_protocol_in_memory_session(mock_router: MockRouter) -> None:
    mock_router.set_handler(
        lambda _req: json_response(
            {
                "data": {
                    "query": "贵州茅台",
                    "match_status": "exact",
                    "resolved_instrument_id": "XSHG:600519",
                    "candidates": [{"instrument_id": "XSHG:600519"}],
                    "scope": "public_pool",
                }
            }
        )
    )

    async def scenario() -> None:
        cfg = McpConfig(api_key="", base_url="https://spark-data.cn", timeout=10.0)
        server, _ = create_server(cfg, transport=mock_router)

        # 建立内存双向流验证真实 MCP ClientSession <-> Server 协议握手
        c2s_send, c2s_recv = anyio.create_memory_object_stream(16)
        s2c_send, s2c_recv = anyio.create_memory_object_stream(16)

        async with anyio.create_task_group() as tg:
            tg.start_soon(
                server.run,
                c2s_recv,
                s2c_send,
                server.create_initialization_options(),
            )
            async with ClientSession(s2c_recv, c2s_send) as session:
                await session.initialize()

                # 1. list_tools：精确 9 个只读工具且全部 readOnlyHint=True
                tools_resp = await session.list_tools()
                assert len(tools_resp.tools) == 9
                for tool in tools_resp.tools:
                    assert tool.annotations is not None
                    assert tool.annotations.readOnlyHint is True
                    assert tool.annotations.destructiveHint is False
                    assert tool.annotations.idempotentHint is True

                # 2. list_resources & read_resource（正常 + 未知 URI 报错）
                resources_resp = await session.list_resources()
                assert len(resources_resp.resources) == 1
                assert str(resources_resp.resources[0].uri) == QUICKSTART_URI

                read_ok = await session.read_resource(QUICKSTART_URI)
                assert "resolve_symbol" in read_ok.contents[0].text  # type: ignore[union-attr]

                with pytest.raises(Exception):
                    await session.read_resource("sparkdata://guide/unknown")

                # 3. call_tool 成功与缺 Key 报错 isError=True
                ok_call = await session.call_tool("resolve_symbol", {"query": "贵州茅台"})
                assert ok_call.isError is False
                ok_body = json.loads(ok_call.content[0].text)  # type: ignore[union-attr]
                assert ok_body["data"]["resolved_instrument_id"] == "XSHG:600519"

                err_call = await session.call_tool("get_latest_quotes", {"symbols": ["XSHG:600519"]})
                assert err_call.isError is True
                err_body = json.loads(err_call.content[0].text)  # type: ignore[union-attr]
                assert err_body["error"]["code"] == "missing_api_key"

            await c2s_send.aclose()
            await s2c_send.aclose()

    anyio.run(scenario)


def test_create_server_default_config_and_run_stdio_server(mock_router: MockRouter) -> None:
    # 覆盖 create_server(config=None) 默认加载分支
    server_default, _ = create_server(None, transport=mock_router)
    assert isinstance(server_default.request_handlers[types.CallToolRequest], object)

    # 使用空内存流模拟 stdio_server 上下文退出的完整生命周期
    async def run_once() -> None:
        send_in, recv_in = anyio.create_memory_object_stream(1)
        send_out, recv_out = anyio.create_memory_object_stream(1)
        await send_in.aclose()

        @asynccontextmanager
        async def fake_stdio():
            yield recv_in, send_out

        with patch("sparkdata_mcp.server.stdio_server", fake_stdio):
            await run_stdio_server(
                config=McpConfig(api_key="", base_url="https://spark-data.cn", timeout=10.0),
                transport=mock_router,
            )
        await recv_out.aclose()

    anyio.run(run_once)
