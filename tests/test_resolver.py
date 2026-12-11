"""测试证券消歧主路径、000001 歧义铁律、L0 号段推导与服务端 404 TTL 回退。"""

from __future__ import annotations

import pytest

from sparkdata_mcp.client_adapter import SparkDataAdapter
from sparkdata_mcp.resolver import (
    SymbolResolver,
    infer_unambiguous_code,
    normalize_explicit_symbol,
    to_suffix_ticker,
)
from conftest import MockRouter, json_response


def test_normalize_explicit_symbol_and_to_suffix_ticker_branches() -> None:
    assert normalize_explicit_symbol("xshg:600519") == "XSHG:600519"
    assert normalize_explicit_symbol("600519.sh") == "XSHG:600519"
    assert normalize_explicit_symbol("000001.SZ") == "XSHE:000001"
    assert normalize_explicit_symbol("920001.bj") == "XBSE:920001"
    assert normalize_explicit_symbol("600036") == "XSHG:600036"

    for invalid in ["", "   ", "000001", "510300.OF", "贵州茅台"]:
        with pytest.raises(ValueError):
            normalize_explicit_symbol(invalid)

    assert to_suffix_ticker("XSHG:600519") == "600519.SH"
    assert to_suffix_ticker("XSHE:300750") == "300750.SZ"
    assert to_suffix_ticker("XBSE:920001") == "920001.BJ"
    assert to_suffix_ticker("510300.of") == "510300.OF"
    with pytest.raises(ValueError):
        to_suffix_ticker("   ")


def test_infer_unambiguous_code_covers_all_exchanges_and_asset_filters() -> None:
    assert infer_unambiguous_code("000300") is not None
    assert infer_unambiguous_code("000300", "equity") is None
    assert infer_unambiguous_code("600519", "equity")["instrument_id"] == "XSHG:600519"  # type: ignore[index]
    assert infer_unambiguous_code("600519", "etf") is None
    assert infer_unambiguous_code("300750", "equity")["instrument_id"] == "XSHE:300750"  # type: ignore[index]
    assert infer_unambiguous_code("300750", "index") is None
    assert infer_unambiguous_code("920001", "equity")["instrument_id"] == "XBSE:920001"  # type: ignore[index]
    assert infer_unambiguous_code("920001", "etf") is None
    assert infer_unambiguous_code("510300", "etf")["instrument_id"] == "XSHG:510300"  # type: ignore[index]
    assert infer_unambiguous_code("510300", "equity") is None
    assert infer_unambiguous_code("159915", "etf")["instrument_id"] == "XSHE:159915"  # type: ignore[index]
    assert infer_unambiguous_code("159915", "index") is None
    assert infer_unambiguous_code("399006", "index")["instrument_id"] == "XSHE:399006"  # type: ignore[index]
    assert infer_unambiguous_code("399006", "equity") is None
    assert infer_unambiguous_code("888888") is None


def test_resolver_input_validation_and_000001_disambiguation_guard(anon_adapter: SparkDataAdapter) -> None:
    resolver = SymbolResolver(anon_adapter)
    for bad_q in ["", "   ", "a" * 65]:
        with pytest.raises(ValueError):
            resolver.resolve(bad_q)
    with pytest.raises(ValueError):
        resolver.resolve("600519", asset_type="crypto")
    for bad_limit in [True, 0, 11]:
        with pytest.raises(ValueError):
            resolver.resolve("600519", limit=bad_limit)  # type: ignore[arg-type]

    # 未传 asset_type 的裸 000001 必须返回 ambiguous 且 resolved_instrument_id 为 None
    res, contract = resolver.resolve("000001")
    assert contract is None
    assert res["match_status"] == "ambiguous"
    assert res["resolved_instrument_id"] is None
    ids = [c["instrument_id"] for c in res["candidates"]]
    assert ids == ["XSHG:000001", "XSHE:000001"]


def test_resolver_server_path_and_keyless_l0_supplement(
    mock_router: MockRouter,
    anon_adapter: SparkDataAdapter,
    authed_adapter: SparkDataAdapter,
) -> None:
    def handler(req: object) -> tuple[int, dict[str, str], bytes]:
        url = getattr(req, "full_url")
        if "q=000001" in url and "asset_type=equity" in url:
            return json_response(
                {
                    "meta": {"contract": {"currency": "CNY"}},
                    "data": {
                        "query": "000001",
                        "match_status": "exact",
                        "resolved_instrument_id": "XSHE:000001",
                        "candidates": [{"instrument_id": "XSHE:000001", "code": "000001", "name": "平安银行"}],
                        "scope": "full_market",
                    },
                }
            )
        return json_response(
            {
                "data": {
                    "query": "unknown",
                    "match_status": "not_found",
                    "resolved_instrument_id": None,
                    "candidates": [],
                    "scope": "public_pool",
                }
            }
        )

    mock_router.set_handler(handler)

    # 带 asset_type="equity" 查 000001 直接走服务端精确返回
    authed_resolver = SymbolResolver(authed_adapter)
    exact, srv_contract = authed_resolver.resolve("000001", asset_type="equity")
    assert exact["resolved_instrument_id"] == "XSHE:000001"
    assert srv_contract == {"currency": "CNY"}

    # 免 Key 模式服务端返回 not_found 时：600036 与 000300 由本地规则补充；888888 无法推导则维持 not_found
    anon_resolver = SymbolResolver(anon_adapter)
    sup_eq, _ = anon_resolver.resolve("600036")
    assert sup_eq["resolved_instrument_id"] == "XSHG:600036"
    assert sup_eq["candidates"][0]["match_reason"] == "local_code_rule_unverified"

    sup_idx, _ = anon_resolver.resolve("000300")
    assert sup_idx["resolved_instrument_id"] == "XSHG:000300"
    assert "宽基指数" in sup_idx["hint"]

    miss, _ = anon_resolver.resolve("888888")
    assert miss["match_status"] == "not_found"


def test_resolver_404_ttl_fallback_and_recovery(
    mock_router: MockRouter,
    anon_adapter: SparkDataAdapter,
) -> None:
    now = [100.0]
    server_online = [False]

    def handler(req: object) -> tuple[int, dict[str, str], bytes]:
        if not server_online[0]:
            return json_response({"code": "not_found", "detail": "route not found"}, status=404)
        # 第一次恢复时返回非字典以覆盖回退分支，随后返回正常字典
        if "non-dict" in getattr(req, "full_url"):
            return json_response(["unexpected"])
        return json_response(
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

    mock_router.set_handler(handler)
    resolver = SymbolResolver(anon_adapter, clock=lambda: now[0])

    # 触发 404 后走本地静态池精确匹配
    r1, _ = resolver.resolve("贵州茅台")
    assert r1["scope"] == "local_fallback"
    assert r1["resolved_instrument_id"] == "XSHG:600519"
    calls_after_first = len(mock_router.calls)

    # TTL 600s 内不再打服务端，覆盖本地静态池过滤、多候选歧义、显式前后缀、6 位推导与未命中
    now[0] = 200.0
    r_filtered, _ = resolver.resolve("000001", asset_type="index")
    assert r_filtered["resolved_instrument_id"] == "XSHG:000001"
    assert len(mock_router.calls) == calls_after_first

    # 覆盖 _resolve_locally 多候选 ambiguous 分支（直接调用内部方法验证 >1 命中）
    ambig_local = resolver._resolve_locally("000001", None, 5)
    assert ambig_local["match_status"] == "ambiguous"

    r_explicit, _ = resolver.resolve("688981.SH")
    assert r_explicit["resolved_instrument_id"] == "XSHG:688981"

    r_unknown_prefix, _ = resolver.resolve("XSHG:888888")
    assert r_unknown_prefix["resolved_instrument_id"] == "XSHG:888888"

    r_l0, _ = resolver.resolve("300059")
    assert r_l0["resolved_instrument_id"] == "XSHE:300059"

    r_unmatched_6d, _ = resolver.resolve("888888")
    assert r_unmatched_6d["match_status"] == "not_found"

    r_of, _ = resolver.resolve("110011.OF")
    assert r_of["match_status"] == "not_found"

    r_miss, _ = resolver.resolve("不存在的测试简称")
    assert r_miss["match_status"] == "not_found"

    # 超过 600s TTL 后自动恢复请求服务端
    now[0] = 800.0
    server_online[0] = True
    r_nondict, _ = resolver.resolve("non-dict")
    assert r_nondict["match_status"] == "not_found"

    r_recovered, _ = resolver.resolve("贵州茅台")
    assert r_recovered["scope"] == "public_pool"
