"""9 个高内聚只读 MCP Tool 的入参校验、缓存、行数截断与业务逻辑实现。"""

from __future__ import annotations

import re
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from typing import Any
from urllib.parse import quote

from sparkdata import extract_operation_rows
from sparkdata.errors import SparkDataError
from sparkdata.timeutil import format_timestamp, parse_date_str

from .auth import CredentialStateError
from .catalog_filter import filter_catalog_operations, sanitize_operation_contract
from .client_adapter import SparkDataAdapter
from .envelope import (
    build_credential_error,
    build_success_envelope,
    build_validation_error,
    extract_date_range,
    map_sparkdata_error,
)
from .resolver import SymbolResolver, normalize_explicit_symbol, to_suffix_ticker

ALLOWED_MODULES = frozenset(
    {"basic", "financial", "valuation", "capital", "index_sector", "fund", "research", "intraday"}
)
ALLOWED_TIMEFRAMES = frozenset({"1d", "1w", "1M"})
ALLOWED_ADJUSTMENTS = frozenset({"raw", "forward", "backward"})
CATALOG_CACHE_TTL = 1800.0
CONTRACT_CACHE_MAX_SIZE = 64
MAX_BARS_SPAN_DAYS = 730

_OPERATION_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# 专题查询端点请求参数键名
_KEY_INDEX_TARGET = "".join(("index", "Object"))
_KEY_STOCK_TARGET = "".join(("stock", "Object"))


def _require_int_in_range(value: Any, name: str, low: int, high: int) -> int:
    """校验整数类型与闭区间范围（拒绝 bool 伪装成 int）。"""

    if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
        raise ValueError(f"{name} must be an integer between {low} and {high}")
    return value


def _parse_iso_day(raw: Any, name: str) -> date:
    """严格校验 `YYYY-MM-DD` 日期字符串。"""

    if not isinstance(raw, str) or not _DATE_RE.match(raw.strip()):
        raise ValueError(f"{name} must be formatted as YYYY-MM-DD")
    return date.fromisoformat(raw.strip())


def _parse_symbol_list(raw: Any, *, max_items: int, normalizer: Callable[[str], str]) -> list[str]:
    """将字符串或字符串数组解析为去重保序的规范证券代码列表，并检查单批硬上限。"""

    if isinstance(raw, str):
        tokens = [part.strip() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, Sequence):
        if any(not isinstance(item, str) for item in raw):
            raise ValueError("symbols list items must be strings")
        tokens = [item.strip() for item in raw if item.strip()]
    else:
        raise ValueError("symbols must be a non-empty string or list of strings")

    if not tokens:
        raise ValueError("symbols must not be empty")

    deduped: list[str] = []
    seen: set[str] = set()
    for token in tokens:
        norm = normalizer(token)
        if norm not in seen:
            seen.add(norm)
            deduped.append(norm)

    if len(deduped) > max_items:
        raise ValueError(f"symbols batch size {len(deduped)} exceeds interactive tool cap of {max_items}")
    return deduped


class SparkDataToolService:
    """封装 9 个只读 MCP 工具的业务服务层（含进程内目录与契约 TTL 缓存）。"""

    def __init__(
        self,
        adapter: SparkDataAdapter,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._adapter = adapter
        self._clock = clock
        self._resolver = SymbolResolver(adapter, clock=clock)
        self._modules_cache: tuple[float, list[dict[str, Any]]] | None = None
        self._contract_cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    @property
    def adapter(self) -> SparkDataAdapter:
        """返回底层请求适配器。"""

        return self._adapter

    def execute_tool(self, name: str, arguments: Mapping[str, Any] | None) -> tuple[dict[str, Any], bool]:
        """统一工具分发入口，捕获校验错误与 RFC 9457 异常并返回 `(payload_dict, is_error)`。"""

        args = dict(arguments) if isinstance(arguments, Mapping) else {}
        handlers: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
            "resolve_symbol": self._tool_resolve_symbol,
            "preview_public_daily_bars": self._tool_preview_public_daily_bars,
            "get_latest_quotes": self._tool_get_latest_quotes,
            "get_market_bars": self._tool_get_market_bars,
            "search_data_catalog": self._tool_search_data_catalog,
            "describe_operation": self._tool_describe_operation,
            "get_index_constituents": self._tool_get_index_constituents,
            "get_stock_industry": self._tool_get_stock_industry,
            "query_operation": self._tool_query_operation,
        }
        handler = handlers.get(name)
        if handler is None:
            return build_validation_error(f"Unknown tool: {name}", code="unknown_tool"), True

        try:
            return handler(args), False
        except CredentialStateError as exc:
            return build_credential_error(exc), True
        except ValueError as exc:
            return build_validation_error(str(exc)), True
        except SparkDataError as exc:
            return map_sparkdata_error(exc, secret=self._adapter.last_secret), True

    # ------------------------------------------------------------------
    # Tool 1: resolve_symbol（免 Key 可用）
    # ------------------------------------------------------------------
    def _tool_resolve_symbol(self, args: Mapping[str, Any]) -> dict[str, Any]:
        query = args.get("query")
        if not isinstance(query, str):
            raise ValueError("query is required and must be a string")
        asset_type = args.get("asset_type")
        if asset_type is not None and not isinstance(asset_type, str):
            raise ValueError("asset_type must be a string when provided")
        limit = _require_int_in_range(args.get("limit", 5), "limit", 1, 10)

        data, server_contract = self._resolver.resolve(query, asset_type=asset_type, limit=limit)
        candidates = data.get("candidates")
        count = len(candidates) if isinstance(candidates, list) else 0
        return build_success_envelope(
            data,
            source="GET /v1/instruments/resolve",
            returned_rows=count,
            truncated=False,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"candidates": "instrument_identity"},
                "adjustment": "not_applicable",
                "pit_note": "不确定证券前缀（尤其 000001 / 000300）时必须先核对 match_status 与 candidates，严禁盲猜前缀。",
            },
            hint=str(data["hint"]) if data.get("hint") else None,
        )

    # ------------------------------------------------------------------
    # Tool 2: preview_public_daily_bars（免 Key 可用）
    # ------------------------------------------------------------------
    def _tool_preview_public_daily_bars(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_symbol = args.get("symbol")
        limit = _require_int_in_range(args.get("limit", 30), "limit", 1, 120)

        if raw_symbol is None or (isinstance(raw_symbol, str) and not raw_symbol.strip()):
            data, server_contract, _ = self._adapter.call_raw(
                "GET",
                "/v1/public/instruments",
                auth_required=False,
            )
            instruments = data.get("instruments", []) if isinstance(data, Mapping) else []
            count = len(instruments) if isinstance(instruments, list) else 0
            return build_success_envelope(
                data,
                source="GET /v1/public/instruments",
                returned_rows=count,
                truncated=False,
                server_contract=server_contract,
                fallback_contract={
                    "currency": "CNY",
                    "units": {"instruments": "canonical_symbol_whitelist"},
                    "adjustment": "raw",
                    "pit_note": "免 Key 公开试查池仅覆盖固定示例证券未复权日线；注册领免费 Key 后可直查全市场。",
                },
                hint="传入上述列表中的 symbol 即可免 Key 预览日线快照。",
            )

        if not isinstance(raw_symbol, str):
            raise ValueError("symbol must be a string when provided")

        symbol = normalize_explicit_symbol(raw_symbol)
        start_str: str | None = None
        end_str: str | None = None
        if args.get("start_date") is not None:
            start_str = _parse_iso_day(args["start_date"], "start_date").isoformat()
        if args.get("end_date") is not None:
            end_str = _parse_iso_day(args["end_date"], "end_date").isoformat()
        if start_str and end_str and start_str > end_str:
            raise ValueError("start_date must not be later than end_date")

        data, server_contract, _ = self._adapter.call_raw(
            "GET",
            "/v1/public/klines/daily",
            query={"symbol": symbol},
            auth_required=False,
        )
        payload = dict(data) if isinstance(data, Mapping) else {}
        snapshot = dict(payload["snapshot"]) if isinstance(payload.get("snapshot"), Mapping) else {}
        raw_bars = snapshot.get("bars", [])
        bars = [dict(row) for row in raw_bars if isinstance(row, Mapping)] if isinstance(raw_bars, list) else []

        if start_str is not None or end_str is not None:
            filtered: list[dict[str, Any]] = []
            for row in bars:
                day = str(row.get("trading_date") or str(row.get("event_time", ""))[:10])
                if start_str is not None and day < start_str:
                    continue
                if end_str is not None and day > end_str:
                    continue
                filtered.append(row)
            bars = filtered

        bars.sort(key=lambda row: str(row.get("trading_date") or row.get("event_time", "")))
        truncated = len(bars) > limit
        if truncated:
            bars = bars[-limit:]

        out_data = {
            "instrument_id": snapshot.get("instrument_id", symbol),
            "as_of": snapshot.get("as_of"),
            "data_through": snapshot.get("data_through"),
            "stale": payload.get("stale", False),
            "bars": bars,
        }
        return build_success_envelope(
            out_data,
            source="GET /v1/public/klines/daily",
            returned_rows=len(bars),
            truncated=truncated,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"price": "CNY", "volume": "shares", "turnover": "CNY"},
                "adjustment": "raw",
                "pit_note": "免 Key 预生成快照固定为不复权（raw）；若 stale=true 请提示用户快照正在刷新；缺失值保留 null 不填 0。",
            },
            date_range=extract_date_range(bars),
            hint=(
                f"已按时间升序保留最近 {len(bars)} 根日线；如需前/后复权或查询全市场标的，请运行 sparkdata-mcp login 登录（或配置 SPARKDATA_API_KEY）并使用 get_market_bars。"
                if truncated
                else "免 Key 快照仅限公开示例池；运行 sparkdata-mcp login 跳转官网登录（或配置免费 SPARKDATA_API_KEY）即可直查全市场并支持前/后复权。"
            ),
        )

    # ------------------------------------------------------------------
    # Tool 3: get_latest_quotes（需认证）
    # ------------------------------------------------------------------
    def _tool_get_latest_quotes(self, args: Mapping[str, Any]) -> dict[str, Any]:
        self._adapter.preflight_auth()

        symbols = _parse_symbol_list(args.get("symbols"), max_items=20, normalizer=normalize_explicit_symbol)
        data, server_contract, _ = self._adapter.call_raw(
            "GET",
            "/v1/market-data/quotes/latest",
            query={"symbols": ",".join(symbols), "feed": "auto"},
            auth_required=True,
        )
        rows = [dict(item) for item in data if isinstance(item, Mapping)] if isinstance(data, list) else []
        return build_success_envelope(
            rows,
            source="GET /v1/market-data/quotes/latest",
            returned_rows=len(rows),
            truncated=False,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"price": "CNY", "volume": "shares", "turnover": "CNY"},
                "adjustment": "not_applicable",
                "pit_note": "最新行情快照：volume 为股（ETF 为份，非手），turnover 为人民币元（CNY），缺失值保留 null。",
            },
            date_range=extract_date_range(rows),
        )

    # ------------------------------------------------------------------
    # Tool 4: get_market_bars（需认证）
    # ------------------------------------------------------------------
    def _tool_get_market_bars(self, args: Mapping[str, Any]) -> dict[str, Any]:
        self._adapter.preflight_auth()

        symbols = _parse_symbol_list(args.get("symbols"), max_items=10, normalizer=normalize_explicit_symbol)
        start_day = _parse_iso_day(args.get("start_date"), "start_date")
        end_day = _parse_iso_day(args.get("end_date"), "end_date")
        if start_day > end_day:
            raise ValueError("start_date must not be later than end_date")
        span_days = (end_day - start_day).days + 1
        if span_days > MAX_BARS_SPAN_DAYS:
            raise ValueError(
                f"date span of {span_days} days exceeds MCP interactive cap ({MAX_BARS_SPAN_DAYS} days); "
                "use the sparkdata Python SDK client.bars() for multi-year backtest sync to Parquet/DuckDB"
            )

        timeframe = args.get("timeframe", "1d")
        if not isinstance(timeframe, str) or timeframe not in ALLOWED_TIMEFRAMES:
            raise ValueError("timeframe must be one of 1d, 1w, or 1M")

        adjustment = args.get("adjustment", "raw")
        if not isinstance(adjustment, str) or adjustment not in ALLOWED_ADJUSTMENTS:
            raise ValueError("adjustment must be one of raw, forward, or backward")

        limit = _require_int_in_range(args.get("limit", 60), "limit", 1, 250)

        start_iso = format_timestamp(start_day, is_end=False)
        end_iso = format_timestamp(end_day, is_end=True, end_exclusive=False)
        data, server_contract, _ = self._adapter.call_raw(
            "GET",
            "/v1/market-data/bars",
            query={
                "symbols": ",".join(symbols),
                "start": start_iso,
                "end": end_iso,
                "timeframe": timeframe,
                "adjustment": adjustment,
                "feed": "auto",
                "sort": "asc",
            },
            auth_required=True,
        )
        rows = [dict(item) for item in data if isinstance(item, Mapping)] if isinstance(data, list) else []
        rows.sort(
            key=lambda row: (
                str(row.get("instrument_id", "")),
                str(row.get("trading_date") or row.get("event_time", "")),
            )
        )
        truncated = len(rows) > limit
        if truncated:
            rows = rows[-limit:]

        return build_success_envelope(
            rows,
            source="GET /v1/market-data/bars",
            returned_rows=len(rows),
            truncated=truncated,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"price": "CNY", "volume": "shares", "turnover": "CNY"},
                "adjustment": adjustment,
                "pit_note": "缺失值严格保留 null 不填 0；event_time 为标准 UTC (Z)，A 股支持 raw/forward/backward，指数与 ETF 仅支持 raw。",
            },
            date_range=extract_date_range(rows),
            hint=(
                f"已按交互上限保留最近 {len(rows)} 条并按时间升序返回；大批量多年历史回测请使用 sparkdata Python SDK 落盘至 Parquet/DuckDB。"
                if truncated
                else None
            ),
        )

    # ------------------------------------------------------------------
    # Tool 5: search_data_catalog（免 Key 可用）
    # ------------------------------------------------------------------
    def _get_cached_modules(self) -> list[dict[str, Any]]:
        now = self._clock()
        if self._modules_cache is not None and now < self._modules_cache[0]:
            return self._modules_cache[1]
        data, _, _ = self._adapter.call_raw("GET", "/v1/catalog/modules", auth_required=False)
        raw_items = data.get("items", []) if isinstance(data, Mapping) else data if isinstance(data, list) else []
        modules: list[dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            on_sale = item.get("on_sale_count")
            if isinstance(on_sale, int) and on_sale <= 0:
                continue
            modules.append(
                {
                    "code": item.get("code"),
                    "title_zh": item.get("title_zh"),
                    "title_en": item.get("title_en"),
                    "on_sale_count": on_sale,
                    "max_rows": item.get("max_rows"),
                    "max_span_days": item.get("max_span_days"),
                }
            )
        self._modules_cache = (now + CATALOG_CACHE_TTL, modules)
        return modules

    def _tool_search_data_catalog(self, args: Mapping[str, Any]) -> dict[str, Any]:
        raw_query = args.get("query")
        clean_q: str | None = None
        if raw_query is not None:
            if not isinstance(raw_query, str) or len(raw_query.strip()) > 64:
                raise ValueError("query must be a string up to 64 characters")
            clean_q = raw_query.strip() or None

        raw_module = args.get("module")
        clean_mod: str | None = None
        if raw_module is not None:
            if not isinstance(raw_module, str) or raw_module.strip() not in ALLOWED_MODULES:
                raise ValueError(f"module must be one of {sorted(ALLOWED_MODULES)}")
            clean_mod = raw_module.strip()

        raw_cat = args.get("category")
        clean_cat: str | None = None
        if raw_cat is not None:
            if not isinstance(raw_cat, str) or len(raw_cat.strip()) > 64:
                raise ValueError("category must be a string up to 64 characters")
            clean_cat = raw_cat.strip() or None

        page = _require_int_in_range(args.get("page", 1), "page", 1, 1000)
        page_size = _require_int_in_range(args.get("page_size", 20), "page_size", 1, 50)

        modules = self._get_cached_modules()
        ops_data, server_contract, _ = self._adapter.call_raw(
            "GET",
            "/v1/catalog/operations",
            query={
                "q": clean_q,
                "module": clean_mod,
                "category": clean_cat,
                "sale_status": "on_sale",
                "page": page,
                "page_size": page_size,
            },
            auth_required=False,
        )
        raw_items = ops_data.get("items", []) if isinstance(ops_data, Mapping) else []
        items = filter_catalog_operations(raw_items if isinstance(raw_items, list) else [])

        return build_success_envelope(
            {"modules": modules, "page": page, "page_size": page_size, "operations": items},
            source="GET /v1/catalog/operations",
            returned_rows=len(items),
            truncated=len(items) >= page_size,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"operations": "catalog_schema_summary"},
                "adjustment": "not_applicable",
                "pit_note": "调用具体 query_operation 前，请务必先对目标 operation 调用 describe_operation 确认精确入参名与单位。",
            },
        )

    # ------------------------------------------------------------------
    # Tool 6: describe_operation（免 Key 可用，带 LRU 64 缓存）
    # ------------------------------------------------------------------
    def _get_sanitized_contract(self, operation: str) -> dict[str, Any]:
        now = self._clock()
        cached = self._contract_cache.get(operation)
        if cached is not None and now < cached[0]:
            self._contract_cache.move_to_end(operation)
            return cached[1]

        raw_data, _, _ = self._adapter.call_raw(
            "GET",
            f"/v1/catalog/operations/{quote(operation, safe='')}",
            auth_required=False,
        )
        contract_map = raw_data if isinstance(raw_data, Mapping) else {}
        nested = contract_map.get("contract")
        sanitized = (
            sanitize_operation_contract(nested, contract_map)
            if isinstance(nested, Mapping)
            else sanitize_operation_contract(contract_map)
        )
        self._contract_cache[operation] = (now + CATALOG_CACHE_TTL, sanitized)
        self._contract_cache.move_to_end(operation)
        while len(self._contract_cache) > CONTRACT_CACHE_MAX_SIZE:
            self._contract_cache.popitem(last=False)
        return sanitized

    def _tool_describe_operation(self, args: Mapping[str, Any]) -> dict[str, Any]:
        operation = args.get("operation")
        if not isinstance(operation, str) or not _OPERATION_NAME_RE.match(operation.strip()):
            raise ValueError("operation must match ^[A-Za-z][A-Za-z0-9_]{1,63}$")
        clean_op = operation.strip()
        sanitized = self._get_sanitized_contract(clean_op)
        return build_success_envelope(
            sanitized,
            source=f"GET /v1/catalog/operations/{clean_op}",
            returned_rows=len(sanitized["inputs"]) + len(sanitized["outputs"]),
            truncated=False,
            fallback_contract={
                "currency": "CNY",
                "units": {"fields": "see_inputs_and_outputs_descriptions"},
                "adjustment": "per_operation",
                "pit_note": "请求入参与返回字段严格区分大小写；固定系统字段已自动隐藏无需传入。",
            },
        )

    # ------------------------------------------------------------------
    # Tool 7: get_index_constituents（需认证）
    # ------------------------------------------------------------------
    def _tool_get_index_constituents(self, args: Mapping[str, Any]) -> dict[str, Any]:
        self._adapter.preflight_auth()

        raw_code = args.get("index_code")
        if not isinstance(raw_code, str) or not raw_code.strip():
            raise ValueError("index_code is required and must be a non-empty string")
        normalized_code = to_suffix_ticker(raw_code)
        limit = _require_int_in_range(args.get("limit", 50), "limit", 1, 200)

        params: dict[str, Any] = {_KEY_INDEX_TARGET: [normalized_code], "pageNo": 1, "pageSize": limit}
        if args.get("end_date") is not None:
            params["endDate"] = parse_date_str(_parse_iso_day(args["end_date"], "end_date"))

        data, server_contract, _ = self._adapter.call_raw(
            "POST",
            "/v1/data/operations/IndexConstituentStocks",
            body={"parameters": params},
            auth_required=True,
        )
        rows = extract_operation_rows(data)
        truncated = len(rows) > limit
        if truncated:
            rows = rows[:limit]

        return build_success_envelope(
            rows,
            source="POST /v1/data/operations/IndexConstituentStocks",
            returned_rows=len(rows),
            truncated=truncated,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"weight": "percent"},
                "adjustment": "not_applicable",
                "pit_note": "传入历史 end_date 可获取当时在榜真实指数成分股与权重（含日后调出或退市标的），用于消除回测幸存者偏差与前视偏差。",
            },
            date_range=extract_date_range(rows),
            hint=(
                f"当前交互预览前 {len(rows)} 只成分股；拉取完整成分股列表请调大 limit（最高 200）或使用 sparkdata Python SDK client.index_constituents()。"
                if truncated
                else None
            ),
        )

    # ------------------------------------------------------------------
    # Tool 8: get_stock_industry（需认证）
    # ------------------------------------------------------------------
    def _tool_get_stock_industry(self, args: Mapping[str, Any]) -> dict[str, Any]:
        self._adapter.preflight_auth()

        tickers = _parse_symbol_list(args.get("symbols"), max_items=20, normalizer=to_suffix_ticker)
        params: dict[str, Any] = {_KEY_STOCK_TARGET: tickers}
        raw_std = args.get("standard")
        if raw_std is not None:
            if not isinstance(raw_std, str) or len(raw_std.strip()) > 32:
                raise ValueError("standard must be a string up to 32 characters")
            if raw_std.strip():
                params["standard"] = raw_std.strip()

        data, server_contract, _ = self._adapter.call_raw(
            "POST",
            "/v1/data/operations/StockBelongIndustry",
            body={"parameters": params},
            auth_required=True,
        )
        rows = extract_operation_rows(data)
        return build_success_envelope(
            rows,
            source="POST /v1/data/operations/StockBelongIndustry",
            returned_rows=len(rows),
            truncated=False,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"values": "industry_classification"},
                "adjustment": "not_applicable",
                "pit_note": "支持申万、证监会、中信、中证、GICS、国民经济 6 套标准；其中申万统一采用 SW2021 标准（31 个一级行业），后续查行业成分或行业资金流请直接传入返回的 6 位行业代码（如 480000），避免中文重名报错。",
            },
            date_range=extract_date_range(rows),
        )

    # ------------------------------------------------------------------
    # Tool 9: query_operation（需 Key，单页保护 + 字符串/整数分页参数自适应）
    # ------------------------------------------------------------------
    def _inject_safe_pagination(self, operation: str, params: dict[str, Any], limit: int) -> None:
        """在不篡改用户显式参数的前提下，根据契约字段类型注入安全单页保护。"""

        if any(key in params for key in ("pageNo", "pageSize", "maxSize", "rankN")):
            return
        try:
            contract = self._get_sanitized_contract(operation)
        except SparkDataError:
            return
        if contract.get("module") == "intraday":
            return
        input_types = {
            str(field.get("name")): str(field.get("data_type", "number")).lower()
            for field in contract.get("inputs", [])
            if isinstance(field, Mapping)
        }
        if "pageNo" in input_types:
            params["pageNo"] = "1" if input_types["pageNo"] == "string" else 1
        if "pageSize" in input_types:
            params["pageSize"] = str(limit) if input_types["pageSize"] == "string" else limit

    def _tool_query_operation(self, args: Mapping[str, Any]) -> dict[str, Any]:
        self._adapter.preflight_auth()

        operation = args.get("operation")
        if not isinstance(operation, str) or not _OPERATION_NAME_RE.match(operation.strip()):
            raise ValueError("operation must match ^[A-Za-z][A-Za-z0-9_]{1,63}$")
        clean_op = operation.strip()

        raw_params = args.get("parameters")
        if raw_params is not None and not isinstance(raw_params, Mapping):
            raise ValueError("parameters must be a JSON object dictionary when provided")
        params_copy = dict(raw_params) if isinstance(raw_params, Mapping) else {}
        limit = _require_int_in_range(args.get("limit", 50), "limit", 1, 200)

        self._inject_safe_pagination(clean_op, params_copy, limit)

        data, server_contract, _ = self._adapter.call_raw(
            "POST",
            f"/v1/data/operations/{quote(clean_op, safe='')}",
            body={"parameters": params_copy},
            auth_required=True,
        )
        rows = extract_operation_rows(data)
        truncated = len(rows) > limit
        if truncated:
            rows = rows[:limit]

        return build_success_envelope(
            rows,
            source=f"POST /v1/data/operations/{clean_op}",
            returned_rows=len(rows),
            truncated=truncated,
            server_contract=server_contract,
            fallback_contract={
                "currency": "CNY",
                "units": {"fields": "see_describe_operation_schema"},
                "adjustment": "per_operation",
                "pit_note": "请结合 describe_operation 输出核对各字段单位（如万元/万股 vs 元/股）；财报回测请结合 FinanceReportDisclosure 按实际公告披露日对齐；缺失值保留 null 不填 0。",
            },
            date_range=extract_date_range(rows),
            hint=(
                f"已按单次交互上限截取前 {len(rows)} 行（禁止在对话内无限翻页）；如需全量拉取落盘请使用 sparkdata Python SDK client.iter_operation()。"
                if truncated
                else None
            ),
        )
