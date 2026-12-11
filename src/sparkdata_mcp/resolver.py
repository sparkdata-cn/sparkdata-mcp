"""证券简称与代码一步消歧器：服务端 `/v1/instruments/resolve` 主路径 + 本地 L0 号段防呆兜底。"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from sparkdata.errors import NotFoundError

from .client_adapter import SparkDataAdapter

ALLOWED_ASSET_TYPES = frozenset({"equity", "etf", "index", "fund"})
FALLBACK_TTL_SECONDS = 600.0

_CANONICAL_RE = re.compile(r"^(XSHG|XSHE|XBSE):(\d{6})$", re.IGNORECASE)
_SUFFIX_RE = re.compile(r"^(\d{6})\.(SH|SZ|BJ|OF)$", re.IGNORECASE)
_SIX_DIGIT_RE = re.compile(r"^\d{6}$")

# 核心宽基指数代码（免 Key 无前缀查询时优先识别为上交所指数）
_CORE_SH_INDICES: dict[str, str] = {
    "000300": "沪深300",
    "000905": "中证500",
    "000016": "上证50",
    "000688": "科创50",
    "000852": "中证1000",
}

# 本地静态核心示例池（服务端 404 旧环境回退及 000001 跨市场消歧使用）
_LOCAL_STATIC_POOL: tuple[dict[str, Any], ...] = (
    {
        "instrument_id": "XSHG:000001",
        "code": "000001",
        "name": "上证指数",
        "aliases": ("上证综指", "沪指", "上证综合指数", "000001.SH"),
        "asset_class": "index",
        "exchange": "XSHG",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHE:000001",
        "code": "000001",
        "name": "平安银行",
        "aliases": ("深发展A", "000001.SZ"),
        "asset_class": "equity",
        "exchange": "XSHE",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHG:000300",
        "code": "000300",
        "name": "沪深300",
        "aliases": ("沪深300指数", "000300.SH"),
        "asset_class": "index",
        "exchange": "XSHG",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHE:399001",
        "code": "399001",
        "name": "深证成指",
        "aliases": ("深成指", "399001.SZ"),
        "asset_class": "index",
        "exchange": "XSHE",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHE:399006",
        "code": "399006",
        "name": "创业板指",
        "aliases": ("创业板", "创业板指数", "399006.SZ"),
        "asset_class": "index",
        "exchange": "XSHE",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHG:600519",
        "code": "600519",
        "name": "贵州茅台",
        "aliases": ("茅台", "600519.SH"),
        "asset_class": "equity",
        "exchange": "XSHG",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHG:600036",
        "code": "600036",
        "name": "招商银行",
        "aliases": ("招行", "600036.SH"),
        "asset_class": "equity",
        "exchange": "XSHG",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHE:300750",
        "code": "300750",
        "name": "宁德时代",
        "aliases": ("宁王", "300750.SZ"),
        "asset_class": "equity",
        "exchange": "XSHE",
        "normalized_market_data_supported": True,
    },
    {
        "instrument_id": "XSHG:510300",
        "code": "510300",
        "name": "沪深300ETF",
        "aliases": ("300ETF", "510300.SH"),
        "asset_class": "etf",
        "exchange": "XSHG",
        "normalized_market_data_supported": True,
    },
)


def normalize_explicit_symbol(raw: str) -> str:
    """将带明确交易所前缀或后缀的证券代码归一为 `XSHG:/XSHE:/XBSE:` 格式；歧义裸码原样报错。"""

    token = raw.strip()
    if not token:
        raise ValueError("symbol must not be empty")
    canonical = _CANONICAL_RE.match(token)
    if canonical:
        return f"{canonical.group(1).upper()}:{canonical.group(2)}"
    suffixed = _SUFFIX_RE.match(token)
    if suffixed:
        code, suffix = suffixed.group(1), suffixed.group(2).upper()
        if suffix == "SH":
            return f"XSHG:{code}"
        if suffix == "SZ":
            return f"XSHE:{code}"
        if suffix == "BJ":
            return f"XBSE:{code}"
        raise ValueError(f"off-exchange fund code '{token}' is only supported in structured fund operations")
    if _SIX_DIGIT_RE.match(token):
        inferred = infer_unambiguous_code(token)
        if inferred is not None:
            return str(inferred["instrument_id"])
        raise ValueError(
            f"ambiguous 6-digit code '{token}'; call resolve_symbol first or specify exchange prefix (XSHG:/XSHE:/XBSE:)"
        )
    raise ValueError(
        f"unrecognized symbol format '{token}'; call resolve_symbol first to obtain canonical XSHG:/XSHE:/XBSE: ID"
    )


def to_suffix_ticker(raw: str) -> str:
    """将规范 `XSHG:600519` 或 `600519.SH` 转为专题操作常用的 `600519.SH` 后缀格式。"""

    token = raw.strip()
    if not token:
        raise ValueError("symbol must not be empty")
    suffixed = _SUFFIX_RE.match(token)
    if suffixed:
        return f"{suffixed.group(1)}.{suffixed.group(2).upper()}"
    canonical = normalize_explicit_symbol(token)
    exch, code = canonical.split(":", 1)
    suffix = "SH" if exch == "XSHG" else "SZ" if exch == "XSHE" else "BJ"
    return f"{code}.{suffix}"


def infer_unambiguous_code(code: str, asset_type: str | None = None) -> dict[str, Any] | None:
    """基于沪深北交易所明确无重叠的 6 位号段推断候选规范证券身份（零歧义放行）。"""

    if code in _CORE_SH_INDICES and asset_type in {None, "index"}:
        return {
            "instrument_id": f"XSHG:{code}",
            "code": code,
            "name": _CORE_SH_INDICES[code],
            "asset_class": "index",
            "exchange": "XSHG",
            "match_reason": "core_broad_index_code",
            "normalized_market_data_supported": True,
        }

    # 上交所主板 / 科创板 A 股
    if code.startswith(("600", "601", "603", "605", "688", "689")):
        if asset_type not in {None, "equity"}:
            return None
        return {
            "instrument_id": f"XSHG:{code}",
            "code": code,
            "name": f"沪市A股({code})",
            "asset_class": "equity",
            "exchange": "XSHG",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    # 深交所中小企业 / 创业板 A 股（避开 000xxx 与上证指数重叠区间）
    if code.startswith(("001", "002", "003", "300", "301")):
        if asset_type not in {None, "equity"}:
            return None
        return {
            "instrument_id": f"XSHE:{code}",
            "code": code,
            "name": f"深市A股({code})",
            "asset_class": "equity",
            "exchange": "XSHE",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    # 北交所 920 号段 A 股
    if code.startswith("920"):
        if asset_type not in {None, "equity"}:
            return None
        return {
            "instrument_id": f"XBSE:{code}",
            "code": code,
            "name": f"北交所A股({code})",
            "asset_class": "equity",
            "exchange": "XBSE",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    # 上交所场内 ETF
    if code.startswith(("510", "511", "512", "513", "515", "516", "517", "518", "560", "561", "562", "563", "588")):
        if asset_type not in {None, "etf", "fund"}:
            return None
        return {
            "instrument_id": f"XSHG:{code}",
            "code": code,
            "name": f"沪市ETF({code})",
            "asset_class": "etf",
            "exchange": "XSHG",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    # 深交所场内 ETF
    if code.startswith("159"):
        if asset_type not in {None, "etf", "fund"}:
            return None
        return {
            "instrument_id": f"XSHE:{code}",
            "code": code,
            "name": f"深市ETF({code})",
            "asset_class": "etf",
            "exchange": "XSHE",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    # 深证系列指数
    if code.startswith("399"):
        if asset_type not in {None, "index"}:
            return None
        return {
            "instrument_id": f"XSHE:{code}",
            "code": code,
            "name": f"深市指数({code})",
            "asset_class": "index",
            "exchange": "XSHE",
            "match_reason": "local_code_rule_unverified",
            "normalized_market_data_supported": True,
        }

    return None


def _build_000001_ambiguous_payload(limit: int) -> dict[str, Any]:
    """构造未指定 `asset_type` 时 `000001` 的双候选消歧结果，严禁静默挑第一条。"""

    candidates = [
        {
            "instrument_id": "XSHG:000001",
            "code": "000001",
            "name": "上证指数",
            "asset_class": "index",
            "exchange": "XSHG",
            "match_reason": "ambiguous_code_cross_exchange",
            "normalized_market_data_supported": True,
        },
        {
            "instrument_id": "XSHE:000001",
            "code": "000001",
            "name": "平安银行",
            "asset_class": "equity",
            "exchange": "XSHE",
            "match_reason": "ambiguous_code_cross_exchange",
            "normalized_market_data_supported": True,
        },
    ][:limit]
    return {
        "query": "000001",
        "match_status": "ambiguous",
        "resolved_instrument_id": None,
        "candidates": candidates,
        "scope": "disambiguation_guard",
        "hint": "代码 000001 同时对应上证指数（XSHG:000001，index）与平安银行（XSHE:000001，equity），请传入 asset_type='index' 或 'equity' 或直接向用户确认。",
    }


class SymbolResolver:
    """带进程级 404 TTL 降级保护与 L0 号段补充的证券实体消歧器。"""

    def __init__(
        self,
        adapter: SparkDataAdapter,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._adapter = adapter
        self._clock = clock
        self._server_404_until: float = 0.0

    def resolve(
        self,
        query: str,
        *,
        asset_type: str | None = None,
        limit: int = 5,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """解析证券简称或代码并返回 `(resolve_data, server_contract_meta)`。"""

        clean_q = query.strip() if isinstance(query, str) else ""
        if not clean_q or len(clean_q) > 64:
            raise ValueError("query must be between 1 and 64 non-whitespace characters")

        clean_type: str | None = None
        if asset_type is not None:
            clean_type = asset_type.strip().lower()
            if clean_type not in ALLOWED_ASSET_TYPES:
                raise ValueError("asset_type must be one of equity, etf, index, or fund")

        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 10):
            raise ValueError("limit must be an integer between 1 and 10")

        # 刚性防幻觉铁律：未指定 asset_type 的裸 "000001" 强制返回双候选 ambiguous
        if clean_q == "000001" and clean_type is None:
            return _build_000001_ambiguous_payload(limit), None

        now = self._clock()
        if now >= self._server_404_until:
            try:
                params: dict[str, Any] = {"q": clean_q, "limit": limit}
                if clean_type is not None:
                    params["asset_type"] = clean_type
                raw_data, server_contract, _ = self._adapter.call_raw(
                    "GET",
                    "/v1/instruments/resolve",
                    query=params,
                    auth_required=False,
                )
                if isinstance(raw_data, Mapping):
                    result = dict(raw_data)
                    if (
                        result.get("scope") != "full_market"
                        and result.get("match_status") == "not_found"
                        and _SIX_DIGIT_RE.match(clean_q)
                    ):
                        supplemented = self._supplement_local_code(clean_q, clean_type)
                        if supplemented is not None:
                            return supplemented, server_contract
                    return result, server_contract
            except NotFoundError:
                self._server_404_until = now + FALLBACK_TTL_SECONDS

        return self._resolve_locally(clean_q, clean_type, limit), None

    def _supplement_local_code(self, code: str, asset_type: str | None) -> dict[str, Any] | None:
        candidate = infer_unambiguous_code(code, asset_type)
        if candidate is None:
            return None
        is_core_index = candidate["match_reason"] == "core_broad_index_code"
        return {
            "query": code,
            "match_status": "exact",
            "resolved_instrument_id": candidate["instrument_id"],
            "candidates": [candidate],
            "scope": "local_code_rule",
            "hint": (
                "已按宽基指数代码规则解析。"
                if is_core_index
                else "当前处于免登录公开池模式，已按沪深北无歧义号段规则推导规范 ID；运行 sparkdata-mcp login 跳转官网登录（或配置免费 SPARKDATA_API_KEY）可核验全市场证券实名与上市状态。"
            ),
        }

    def _resolve_locally(
        self,
        clean_q: str,
        asset_type: str | None,
        limit: int,
    ) -> dict[str, Any]:
        """当旧环境不支持 `/v1/instruments/resolve`（404）时的本地静态池 + L0 号段回退。"""

        upper_q = clean_q.upper()
        matched: list[dict[str, Any]] = []
        for entry in _LOCAL_STATIC_POOL:
            if asset_type is not None and entry["asset_class"] != asset_type:
                continue
            aliases_upper = {alias.upper() for alias in entry["aliases"]}
            if (
                upper_q == entry["instrument_id"]
                or upper_q == entry["code"]
                or clean_q == entry["name"]
                or upper_q in aliases_upper
            ):
                item = {k: v for k, v in entry.items() if k != "aliases"}
                item["match_reason"] = "local_static_fallback"
                matched.append(item)

        if len(matched) == 1:
            return {
                "query": clean_q,
                "match_status": "exact",
                "resolved_instrument_id": matched[0]["instrument_id"],
                "candidates": matched[:limit],
                "scope": "local_fallback",
                "hint": "服务端消歧接口不可用（404），已通过本地核心池匹配。",
            }
        if len(matched) > 1:
            return {
                "query": clean_q,
                "match_status": "ambiguous",
                "resolved_instrument_id": None,
                "candidates": matched[:limit],
                "scope": "local_fallback",
                "hint": "存在多个候选证券，请指定 asset_type 或向用户确认。",
            }

        # 尝试显式带前后缀代码或无歧义 6 位代码
        canonical_match = _CANONICAL_RE.match(clean_q)
        suffix_match = _SUFFIX_RE.match(clean_q)
        six_digit = (
            canonical_match.group(2)
            if canonical_match
            else suffix_match.group(1)
            if suffix_match and suffix_match.group(2).upper() != "OF"
            else clean_q
            if _SIX_DIGIT_RE.match(clean_q)
            else None
        )
        if six_digit is not None:
            if canonical_match or (suffix_match and suffix_match.group(2).upper() != "OF"):
                norm_id = normalize_explicit_symbol(clean_q)
                exch, code = norm_id.split(":", 1)
                inferred = infer_unambiguous_code(code, asset_type)
                asset_cls = inferred["asset_class"] if inferred else (asset_type or "equity")
                cand = {
                    "instrument_id": norm_id,
                    "code": code,
                    "name": inferred["name"] if inferred else f"{exch}:{code}",
                    "asset_class": asset_cls,
                    "exchange": exch,
                    "match_reason": "explicit_prefix_or_suffix",
                    "normalized_market_data_supported": True,
                }
                return {
                    "query": clean_q,
                    "match_status": "exact",
                    "resolved_instrument_id": norm_id,
                    "candidates": [cand],
                    "scope": "local_fallback",
                }
            supplemented = self._supplement_local_code(six_digit, asset_type)
            if supplemented is not None:
                return supplemented

        return {
            "query": clean_q,
            "match_status": "not_found",
            "resolved_instrument_id": None,
            "candidates": [],
            "scope": "local_fallback",
            "hint": "本地兜底池未命中该证券；请连接支持 /v1/instruments/resolve 的主站服务，并运行 sparkdata-mcp login 登录或配置免费 SPARKDATA_API_KEY。",
        }
