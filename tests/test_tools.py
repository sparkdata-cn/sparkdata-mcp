"""100% 分支测试全部 9 个只读 MCP Tool 的正常、截断、缓存、缺 Key 与异常分支。"""

from __future__ import annotations

from urllib.request import Request

from sparkdata_mcp.client_adapter import SparkDataAdapter
from sparkdata_mcp.tools import CONTRACT_CACHE_MAX_SIZE, SparkDataToolService
from conftest import MockRouter, json_response


def test_unknown_tool_and_missing_api_key_guards(anon_adapter: SparkDataAdapter) -> None:
    svc = SparkDataToolService(anon_adapter)
    assert svc.adapter is anon_adapter

    err_payload, is_err = svc.execute_tool("nonexistent_tool", None)
    assert is_err is True
    assert err_payload["error"]["code"] == "unknown_tool"

    for auth_tool in [
        "get_latest_quotes",
        "get_market_bars",
        "get_index_constituents",
        "get_stock_industry",
        "query_operation",
    ]:
        payload, flag = svc.execute_tool(auth_tool, {})
        assert flag is True
        assert payload["error"]["code"] == "missing_api_key"


def test_tool_1_and_2_keyless_resolve_and_public_preview(
    mock_router: MockRouter,
    anon_adapter: SparkDataAdapter,
) -> None:
    def handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/instruments/resolve" in req.full_url:
            return json_response(
                {
                    "data": {
                        "query": "贵州茅台",
                        "match_status": "exact",
                        "resolved_instrument_id": "XSHG:600519",
                        "candidates": [{"instrument_id": "XSHG:600519"}],
                        "scope": "public_pool",
                        "hint": "public pool hit",
                    }
                }
            )
        if "/v1/public/instruments" in req.full_url:
            return json_response({"data": {"instruments": ["XSHG:000001", "XSHG:600519"]}})
        return json_response(
            {
                "meta": {"contract": {"currency": "CNY", "adjustment": "raw"}},
                "data": {
                    "stale": False,
                    "snapshot": {
                        "instrument_id": "XSHG:000001",
                        "as_of": "2026-12-10T08:00:00Z",
                        "data_through": "2026-12-10",
                        "bars": [
                            {"trading_date": "2026-12-04", "close": "3404.0"},
                            {"trading_date": "2026-12-01", "close": "3401.0"},
                            {"trading_date": "2026-12-03", "close": "3403.0"},
                            {"trading_date": "2026-12-02", "close": "3402.0"},
                            {"trading_date": "2026-12-05", "close": "3405.0"},
                        ],
                    },
                },
            }
        )

    mock_router.set_handler(handler)
    svc = SparkDataToolService(anon_adapter)

    # Tool 1 参数校验与成功
    for bad in [{}, {"query": 123}, {"query": "茅台", "asset_type": 123}, {"query": "茅台", "limit": True}]:
        _, is_err = svc.execute_tool("resolve_symbol", bad)
        assert is_err is True

    res1, err1 = svc.execute_tool("resolve_symbol", {"query": "贵州茅台"})
    assert err1 is False
    assert res1["data"]["resolved_instrument_id"] == "XSHG:600519"
    assert res1["contract_meta"]["hint"] == "public pool hit"

    res_no_hint, err_nh = svc.execute_tool("resolve_symbol", {"query": "000001"})
    assert err_nh is False
    assert res_no_hint["data"]["match_status"] == "ambiguous"

    # Tool 2 无 symbol 返回清单；带 symbol 执行起止过滤、升序排序并截取最近 limit 根
    list_res, list_err = svc.execute_tool("preview_public_daily_bars", {"symbol": "  "})
    assert list_err is False
    assert list_res["contract_meta"]["returned_rows"] == 2

    for bad_preview in [
        {"symbol": 123},
        {"symbol": "XSHG:000001", "start_date": "bad"},
        {"symbol": "XSHG:000001", "start_date": "2026-12-05", "end_date": "2026-12-01"},
    ]:
        _, p_err = svc.execute_tool("preview_public_daily_bars", bad_preview)
        assert p_err is True

    bars_trunc, bt_err = svc.execute_tool(
        "preview_public_daily_bars",
        {"symbol": "000001.SH", "start_date": "2026-12-02", "end_date": "2026-12-04", "limit": 2},
    )
    assert bt_err is False
    assert bars_trunc["contract_meta"]["truncated"] is True
    # 过滤后为 12-02, 12-03, 12-04，截取尾部最近 2 根并保持升序 -> 12-03, 12-04
    assert [b["trading_date"] for b in bars_trunc["data"]["bars"]] == ["2026-12-03", "2026-12-04"]

    bars_full, bf_err = svc.execute_tool("preview_public_daily_bars", {"symbol": "XSHG:000001", "limit": 10})
    assert bf_err is False
    assert bars_full["contract_meta"]["truncated"] is False


def test_tool_3_and_4_quotes_and_bars(
    mock_router: MockRouter,
    authed_adapter: SparkDataAdapter,
) -> None:
    def handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/market-data/quotes/latest" in req.full_url:
            return json_response(
                {"data": [{"instrument_id": "XSHG:600519", "last_price": "1520.00", "event_time": "2026-12-10T07:00:00Z"}]}
            )
        return json_response(
            {
                "data": [
                    {"instrument_id": "XSHG:600519", "trading_date": "2026-12-03", "close": "1503"},
                    {"instrument_id": "XSHG:600519", "trading_date": "2026-12-01", "close": "1501"},
                    {"instrument_id": "XSHG:600519", "trading_date": "2026-12-02", "close": "1502"},
                ]
            }
        )

    mock_router.set_handler(handler)
    svc = SparkDataToolService(authed_adapter)

    # Tool 3 校验（非字符串/空数组/元素非字符串/超上限 20）与正常去重请求
    for bad_sym in [123, "", [123], [f"XSHG:6000{i:02d}" for i in range(25)]]:
        _, q_err = svc.execute_tool("get_latest_quotes", {"symbols": bad_sym})
        assert q_err is True

    q_res, q_flag = svc.execute_tool("get_latest_quotes", {"symbols": "600519.SH, XSHG:600519"})
    assert q_flag is False
    assert q_res["contract_meta"]["returned_rows"] == 1

    # Tool 4 校验（日期逆序、超 730 天跨度、非法 timeframe、非法 adjustment）与截断/非截断
    for bad_bars in [
        {"symbols": ["XSHG:600519"], "start_date": "2026-12-10", "end_date": "2026-12-01"},
        {"symbols": ["XSHG:600519"], "start_date": "2020-01-01", "end_date": "2026-12-01"},
        {"symbols": ["XSHG:600519"], "start_date": "2026-12-01", "end_date": "2026-12-05", "timeframe": "5m"},
        {"symbols": ["XSHG:600519"], "start_date": "2026-12-01", "end_date": "2026-12-05", "adjustment": "qfq"},
    ]:
        _, b_err = svc.execute_tool("get_market_bars", bad_bars)
        assert b_err is True

    b_trunc, bt_flag = svc.execute_tool(
        "get_market_bars",
        {
            "symbols": ["XSHG:600519"],
            "start_date": "2026-12-01",
            "end_date": "2026-12-05",
            "timeframe": "1d",
            "adjustment": "backward",
            "limit": 2,
        },
    )
    assert bt_flag is False
    assert b_trunc["contract_meta"]["truncated"] is True
    assert [r["trading_date"] for r in b_trunc["data"]] == ["2026-12-02", "2026-12-03"]

    b_all, ba_flag = svc.execute_tool(
        "get_market_bars",
        {"symbols": "XSHG:600519", "start_date": "2026-12-01", "end_date": "2026-12-05", "limit": 10},
    )
    assert ba_flag is False
    assert b_all["contract_meta"]["truncated"] is False


def test_tool_5_6_7_8_9_catalog_lru_and_operations(
    mock_router: MockRouter,
    authed_adapter: SparkDataAdapter,
) -> None:
    now = [10.0]

    def handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        url = req.full_url
        if "/v1/catalog/modules" in url:
            return json_response(
                {
                    "data": {
                        "items": [
                            "invalid-item",
                            {"code": "empty_mod", "on_sale_count": 0},
                            {"code": "financial", "title_zh": "财务", "title_en": "Financial", "on_sale_count": 41},
                        ]
                    }
                }
            )
        if "/v1/catalog/operations?" in url:
            return json_response(
                {
                    "data": {
                        "items": [
                            {
                                "operation": "FinancialStatement",
                                "title_zh": "财务报表",
                                "title_en": "Financial Statement",
                                "sale_status": "launch",
                                "asset_tags": ["cn-equity"],
                                "module": "financial",
                            }
                        ]
                    }
                }
            )
        if "/v1/catalog/operations/BrokenContractOp" in url:
            return json_response({"code": "service_unavailable", "detail": "down"}, status=503)
        if "/v1/catalog/operations/IntradayOp" in url:
            return json_response(
                {
                    "data": {
                        "operation": "IntradayOp",
                        "module": "intraday",
                        "inputs": [{"name": "endTime", "data_type": "string", "required": True}],
                        "outputs": [],
                    }
                }
            )
        if "/v1/catalog/operations/NoPagingOp" in url:
            return json_response(
                {
                    "data": {
                        "operation": "NoPagingOp",
                        "module": "basic",
                        "inputs": [{"name": "symbol", "data_type": "string", "required": True}],
                        "outputs": [],
                    }
                }
            )
        if "/v1/catalog/operations/StringPageOp" in url:
            return json_response(
                {
                    "data": {
                        "contract": {
                            "operation": "StringPageOp",
                            "module": "capital",
                            "inputs": [
                                {"name": "pageNo", "data_type": "string", "required": False},
                                {"name": "pageSize", "data_type": "string", "required": False},
                            ],
                            "outputs": [],
                        }
                    }
                }
            )
        if "/v1/catalog/operations/" in url:
            op_name = url.rsplit("/", 1)[-1]
            return json_response(
                {
                    "data": {
                        "operation": op_name,
                        "module": "financial",
                        "inputs": [
                            {"name": "pageNo", "data_type": "number", "required": False},
                            {"name": "pageSize", "data_type": "number", "required": False},
                        ],
                        "outputs": [{"name": "net_profit", "data_type": "number"}],
                    }
                }
            )
        if "/v1/data/operations/" in url:
            return json_response(
                {
                    "data": {
                        "rows": [
                            {"endDate": "2026-09-30", "val": 1},
                            {"endDate": "2026-06-30", "val": 2},
                            {"endDate": "2026-03-31", "val": 3},
                        ]
                    }
                }
            )
        return json_response({"code": "not_found"}, status=404)

    mock_router.set_handler(handler)
    svc = SparkDataToolService(authed_adapter, clock=lambda: now[0])

    # Tool 5 参数校验与模块缓存命中
    for bad_cat in [{"query": 123}, {"module": "unknown"}, {"category": "x" * 70}]:
        _, c_err = svc.execute_tool("search_data_catalog", bad_cat)
        assert c_err is True

    cat1, err_c1 = svc.execute_tool(
        "search_data_catalog",
        {"query": "财务", "module": "financial", "category": "cn-equity", "page": 1, "page_size": 20},
    )
    assert err_c1 is False
    assert len(cat1["data"]["modules"]) == 1
    cat2, _ = svc.execute_tool("search_data_catalog", {})
    assert len(cat2["data"]["operations"]) == 1
    assert sum(1 for c in mock_router.calls if "/v1/catalog/modules" in c["url"]) == 1

    # Tool 6 参数校验与 LRU 64 容量上限淘汰 + 缓存命中
    _, d_err = svc.execute_tool("describe_operation", {"operation": "123-bad"})
    assert d_err is True

    for idx in range(CONTRACT_CACHE_MAX_SIZE + 2):
        res_d, flag_d = svc.execute_tool("describe_operation", {"operation": f"ValidOp{idx}"})
        assert flag_d is False
        assert res_d["data"]["operation"] == f"ValidOp{idx}"
    # 再次读取最后一个以命中 LRU 缓存分支
    _, flag_cached = svc.execute_tool("describe_operation", {"operation": f"ValidOp{CONTRACT_CACHE_MAX_SIZE + 1}"})
    assert flag_cached is False

    # Tool 7 指数成分股（校验、截断与不截断）
    _, ic_err = svc.execute_tool("get_index_constituents", {"index_code": ""})
    assert ic_err is True
    ic_trunc, ic_flag = svc.execute_tool(
        "get_index_constituents",
        {"index_code": "XSHG:000300", "end_date": "2025-12-31", "limit": 2},
    )
    assert ic_flag is False
    assert ic_trunc["contract_meta"]["truncated"] is True
    assert ic_trunc["contract_meta"]["returned_rows"] == 2

    ic_full, _ = svc.execute_tool("get_index_constituents", {"index_code": "000300.SH", "limit": 10})
    assert ic_full["contract_meta"]["truncated"] is False

    # Tool 8 所属行业（含 standard 过滤与非法 standard）
    _, si_err = svc.execute_tool("get_stock_industry", {"symbols": ["XSHG:600519"], "standard": 123})
    assert si_err is True
    si_ok, si_flag = svc.execute_tool(
        "get_stock_industry",
        {"symbols": ["XSHG:600519"], "standard": "SW2021"},
    )
    assert si_flag is False
    assert si_ok["contract_meta"]["returned_rows"] == 3
    si_blank_std, _ = svc.execute_tool("get_stock_industry", {"symbols": "600519.SH", "standard": "  "})
    assert si_blank_std["contract_meta"]["returned_rows"] == 3
    si_no_std, _ = svc.execute_tool("get_stock_industry", {"symbols": "600519.SH"})
    assert si_no_std["contract_meta"]["returned_rows"] == 3

    # Tool 9 query_operation：字符串分页自适应、整数分页自适应、显式分页不覆盖、日内不注入、契约报错降级与错误映射
    for bad_qo in [{"operation": "bad!"}, {"operation": "DemoOp", "parameters": "not-a-dict"}]:
        _, qo_err = svc.execute_tool("query_operation", bad_qo)
        assert qo_err is True

    str_page_res, sp_flag = svc.execute_tool("query_operation", {"operation": "StringPageOp", "limit": 2})
    assert sp_flag is False
    assert str_page_res["contract_meta"]["truncated"] is True
    last_body = mock_router.calls[-1]["body"]["parameters"]
    assert last_body == {"pageNo": "1", "pageSize": "2"}

    int_page_res, ip_flag = svc.execute_tool("query_operation", {"operation": "IntPageOp", "limit": 10})
    assert ip_flag is False
    assert int_page_res["contract_meta"]["truncated"] is False
    assert mock_router.calls[-1]["body"]["parameters"] == {"pageNo": 1, "pageSize": 10}

    # 显式传入 pageNo 时不覆盖原字典
    orig_params = {"pageNo": 2, "pageSize": 5}
    svc.execute_tool("query_operation", {"operation": "IntPageOp", "parameters": orig_params})
    assert mock_router.calls[-1]["body"]["parameters"] == {"pageNo": 2, "pageSize": 5}

    # 日内模块与契约获取 503 降级时均不注入分页参数
    svc.execute_tool("query_operation", {"operation": "IntradayOp", "parameters": {"endTime": "2026-12-10"}})
    assert "pageSize" not in mock_router.calls[-1]["body"]["parameters"]

    svc.execute_tool("query_operation", {"operation": "NoPagingOp", "parameters": {"symbol": "600519.SH"}})
    assert mock_router.calls[-1]["body"]["parameters"] == {"symbol": "600519.SH"}

    svc.execute_tool("query_operation", {"operation": "BrokenContractOp", "parameters": {}})
    assert mock_router.calls[-1]["body"]["parameters"] == {}

    # execute_tool 顶层捕获 SparkDataError 分支
    err_out, err_flag = svc.execute_tool("describe_operation", {"operation": "BrokenContractOp"})
    assert err_flag is True
    assert err_out["error"]["code"] == "service_unavailable"
