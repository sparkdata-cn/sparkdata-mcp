"""测试境内核心市场目录过滤、单接口契约字段精简与统一信封/RFC 9457 错误映射。"""

from __future__ import annotations

from sparkdata.errors import (
    AuthenticationError,
    ConflictError,
    FeatureNotPurchasedError,
    KeyExpiredError,
    NetworkError,
    RateLimitError,
    ServerError,
    ValidationError,
)

from sparkdata_mcp.catalog_filter import (
    filter_catalog_operations,
    is_domestic_core_operation,
    sanitize_operation_contract,
)
from sparkdata_mcp.envelope import (
    build_missing_api_key_error,
    build_success_envelope,
    build_validation_error,
    extract_date_range,
    map_sparkdata_error,
    redact_secret,
    serialize_json,
)


def test_catalog_filter_keeps_only_launched_domestic_operations() -> None:
    foreign_tag = "external-market"
    foreign_title = "HSGT Flow Summary"
    items = [
        {
            "operation": "FinancialStatement",
            "title_zh": "财务报表",
            "title_en": "Financial Statement",
            "sale_status": "launch",
            "asset_tags": ["cn-equity"],
            "category_id": "cn-equity/financials",
            "module": "financial",
            "required_plan": "free",  # 已废弃旧字段即使误标 free 也不得影响输出
            "subscription_policy": {"module": "basic"},  # 顶层 module 优先于嵌套字段
            "description": "A" * 200,
            "internal_secret_field": "must_be_dropped",
        },
        {
            "operation": "IndustryDailyQuote",
            "title_zh": "行业日行情",
            "title_en": "Industry Daily Quote",
            "sale_status": "launch",
            "asset_tags": ["industry"],
            "category_id": "indices/industry",
            "subscription_policy": {"module": "basic"},
            "summary": "行业指数日线行情",
        },
        {
            "operation": "ConceptIndexTickQuote",
            "title_zh": "概念指数分时",
            "title_en": "Concept Index Tick Quote",
            "sale_status": "launch",
            "asset_tags": ["concept"],
            "category_id": "indices/concept",
            "module": "intraday",
            "summary": "概念板块分钟级分时",
        },
        {
            "operation": "DefaultBasicOp",
            "title_zh": "默认基础接口",
            "title_en": "Default Basic Op",
            "sale_status": "launch",
            "asset_tags": ["cn-equity"],
            "category_id": "cn-equity/basic",
        },
        {
            "operation": "BlankNestedModuleOp",
            "title_zh": "空白回退模块接口",
            "title_en": "Blank Nested Module Op",
            "sale_status": "launch",
            "asset_tags": ["cn-equity"],
            "category_id": "cn-equity/basic",
            "subscription_policy": {"module": "   "},
        },
        {
            "operation": "HiddenOp",
            "title_zh": "隐藏接口",
            "title_en": "Hidden",
            "sale_status": "hidden",
            "asset_tags": ["cn-equity"],
        },
        {
            "operation": "CrossBorderTagOp",
            "title_zh": "境外标签接口",
            "title_en": "External Tag",
            "sale_status": "launch",
            "asset_tags": [foreign_tag],
        },
        {
            "operation": "CrossBorderTitleOp",
            "title_zh": foreign_title,
            "title_en": "Daily Quote",
            "sale_status": "launch",
            "asset_tags": "not-a-sequence-list",
        },
    ]
    assert is_domestic_core_operation(items[0]) is True
    filtered = filter_catalog_operations(items)
    assert [entry["operation"] for entry in filtered] == [
        "FinancialStatement",
        "IndustryDailyQuote",
        "ConceptIndexTickQuote",
        "DefaultBasicOp",
        "BlankNestedModuleOp",
    ]
    row = filtered[0]
    assert set(row.keys()) == {
        "operation",
        "title_zh",
        "title_en",
        "module",
        "free_tier_included",
        "category_id",
        "summary",
    }
    assert "required_plan" not in row
    assert row["module"] == "financial"
    assert row["free_tier_included"] is False
    assert row["summary"].endswith("...")
    assert filtered[1]["module"] == "basic"
    assert filtered[1]["free_tier_included"] is True
    assert filtered[2]["module"] == "intraday"
    assert filtered[2]["free_tier_included"] is False
    assert filtered[3]["module"] == "basic"
    assert filtered[3]["free_tier_included"] is True
    assert filtered[4]["module"] == "basic"
    assert filtered[4]["free_tier_included"] is True


def test_sanitize_operation_contract_strips_fixed_inputs_and_filters_outputs() -> None:
    raw_contract = {
        "operation": "AShareTickQuote",
        "display_name": "A股分时行情",
        "description": "查询单日分钟级分时快照",
        "internal_mapping": "drop_me",
        "inputs": [
            "skip-invalid-entry",
            {
                "name": "fixedSystemFlag",
                "display_name": "系统注入",
                "data_type": "string",
                "required": True,
                "fixed_value": "AUTO",
                "description": "隐藏字段",
            },
            {
                "name": "endTime",
                "display_name": "交易日",
                "data_type": "string",
                "required": False,
                "description": "按北京时间归一",
            },
        ],
        "outputs": [
            "skip-invalid-output",
            {"name": "allowed_price", "display_name": "最新价", "data_type": "number", "description": "元"},
            {"name": "blocked_internal", "display_name": "未授权字段", "data_type": "string", "description": "屏蔽"},
        ],
    }
    catalog_entry = {
        "title_zh": "A股日内分时",
        "title_en": "A-Share Intraday Bars",
        "http_method": "post",
        "http_path": "/v1/data/operations/AShareTickQuote",
        "subscription_policy": {
            "module": "intraday",
            "max_rows": 10000,
            "max_bytes": 1048576,
            "max_span_days": 1,
            "max_page_size": 10000,
            "allowed_output_fields": ["allowed_price"],
        },
    }
    clean = sanitize_operation_contract(raw_contract, catalog_entry)
    assert "internal_mapping" not in clean
    assert clean["module"] == "intraday"
    assert clean["free_tier_included"] is False
    assert clean["http_method"] == "POST"
    assert len(clean["inputs"]) == 1
    assert clean["inputs"][0]["name"] == "endTime"
    assert clean["inputs"][0]["required"] is True
    assert [o["name"] for o in clean["outputs"]] == ["allowed_price"]


def test_envelope_date_range_contract_merge_and_error_mappings() -> None:
    assert extract_date_range([]) is None
    assert extract_date_range([{"price": "10.0"}, {"trading_date": "not-a-date"}]) is None
    assert extract_date_range(
        [{"event_time": "2026-12-09T15:00:00+08:00"}, {"trading_date": "2026-12-01"}]
    ) == ["2026-12-01", "2026-12-09"]

    # 服务端契约优先融合，无 hint 时不输出多余键
    merged = build_success_envelope(
        [{"close": "10.5"}],
        source="GET /v1/market-data/bars",
        returned_rows=1,
        truncated=False,
        server_contract={"currency": "CNY", "units": {"price": "CNY"}, "adjustment": "backward", "pit": "server_pit"},
    )
    assert merged["contract_meta"]["adjustment"] == "backward"
    assert merged["contract_meta"]["pit_note"] == "server_pit"
    assert "hint" not in merged["contract_meta"]

    # 缺省兜底 + 带 hint
    fallback = build_success_envelope(
        [],
        source="POST /v1/data/operations/Demo",
        returned_rows=0,
        truncated=True,
        hint="truncated hint",
    )
    assert fallback["contract_meta"]["hint"] == "truncated hint"
    assert "缺失值严格保留 null" in fallback["contract_meta"]["pit_note"]

    assert redact_secret("plain message", "") == "plain message"
    assert redact_secret("token=sec123", "sec123") == "token=[REDACTED]"
    assert build_missing_api_key_error()["error"]["code"] == "missing_api_key"
    assert build_validation_error("bad limit")["error"]["code"] == "invalid_parameter"

    # 覆盖全部 RFC 9457 异常分支
    auth_err = map_sparkdata_error(AuthenticationError(401, "bad key sec9", code="http_401"), secret="sec9")
    assert auth_err["error"]["code"] == "unauthorized"
    assert "sec9" not in serialize_json(auth_err)

    exp_err = map_sparkdata_error(KeyExpiredError(403, "expired", code="key_expired"))
    assert exp_err["error"]["code"] == "key_expired"

    feat_err = map_sparkdata_error(
        FeatureNotPurchasedError(403, "need financial", code="module_not_subscribed", module="financial")
    )
    assert feat_err["error"]["code"] == "module_not_subscribed"
    assert feat_err["error"]["module"] == "financial"
    assert feat_err["error"]["upgrade_url"] == "https://spark-data.cn/plans"

    rate_err = map_sparkdata_error(RateLimitError(429, "slow down", code="rate_limited", retry_after=3.0))
    assert rate_err["error"]["retry_after"] == 3.0

    val_err = map_sparkdata_error(ValidationError(400, "bad param", code="http_400"))
    assert val_err["error"]["code"] == "invalid_parameter"
    batch_err = map_sparkdata_error(ValidationError(400, "too many", code="batch_too_large"))
    assert batch_err["error"]["code"] == "batch_too_large"

    net_err = map_sparkdata_error(NetworkError(0, "timeout", code="network_timeout"))
    assert net_err["error"]["code"] == "network_timeout"
    srv_err = map_sparkdata_error(ServerError(502, "bad gateway", code="http_502"))
    assert srv_err["error"]["code"] == "upstream_unavailable"

    other_err = map_sparkdata_error(ConflictError(409, "conflict", code="state_conflict"))
    assert other_err["error"]["code"] == "state_conflict"
