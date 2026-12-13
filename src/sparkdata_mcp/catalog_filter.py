"""境内核心市场目录过滤与单接口契约字段精简器。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

# 允许在公开目录检索中展示的境内标准资产标签集合（聚焦 A 股、指数、行业/概念板块与公募基金/ETF）
_ALLOWED_DOMESTIC_ASSET_TAGS = frozenset(
    {
        "cn-equity",
        "indices",
        "index",
        "industry",
        "concept",
        "funds",
        "fund",
        "etf",
        "cn-fund",
        "bonds",
        "bond",
        "classifications",
        "macro",
        "macro-research",
        "announcements",
        "business-risk",
        "smart-screening",
        "screening",
        "derivatives",
        "option",
        "wealth-product",
        "wealth-products",
        "research",
        "content",
        "company",
        "neeq",
    }
)

# 过滤非境内 A 股/指数/公募基金与 ETF 范围的目录条目
_NON_DOMESTIC_TITLE_RE = re.compile(
    r"\u6e2f\u80a1|\u7f8e\u80a1|\u6e2f\u7f8e\u80a1|\u6e2f\u4ea4\u6240"
    r"|\u6caa\u6df1\u6e2f\u901a|\u6e2f\u80a1\u901a"
    r"|Hong\s+Kong|\bH" + r"K\b|\bU" + r"S\b|HSGT",
    re.IGNORECASE,
)


def is_domestic_core_operation(item: Mapping[str, Any]) -> bool:
    """判断目录条目是否属于在售且符合境内核心范围的能力。"""

    sale_status = str(item.get("sale_status", "launch")).strip().lower()
    if sale_status not in {"launch", "on_sale", ""}:
        return False

    raw_tags = item.get("asset_tags")
    if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, str):
        tags = [str(tag).strip().lower() for tag in raw_tags if str(tag).strip()]
        if any(tag not in _ALLOWED_DOMESTIC_ASSET_TAGS for tag in tags):
            return False

    title_blob = f"{item.get('title_zh', '')} {item.get('title_en', '')} {item.get('operation', '')}"
    return not bool(_NON_DOMESTIC_TITLE_RE.search(title_blob))


def _compact_text(value: Any, max_len: int = 180) -> str:
    """折叠多余空白并按上限裁剪摘要文本。"""

    clean = re.sub(r"\s+", " ", str(value or "")).strip()
    if len(clean) <= max_len:
        return clean
    return f"{clean[:max_len]}..."


def _resolve_module(*sources: Mapping[str, Any]) -> str:
    """优先读取公开目录顶层权威 `module` 字段，仅在缺失时回退兼容 `subscription_policy.module`，默认 `basic`。"""

    for source in sources:
        top = source.get("module")
        if isinstance(top, str) and top.strip():
            return top.strip()
    for source in sources:
        policy = source.get("subscription_policy")
        if isinstance(policy, Mapping):
            nested = policy.get("module")
            if isinstance(nested, str) and nested.strip():
                return nested.strip()
    return "basic"


def filter_catalog_operations(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """过滤并裁剪在售目录条目，严格以顶层权威 `module` 字段表达权限归属（不依赖已废弃 `required_plan`）。"""

    results: list[dict[str, Any]] = []
    for item in items:
        if not is_domestic_core_operation(item):
            continue
        module = _resolve_module(item)
        summary_source = item.get("summary") or item.get("description") or item.get("title_en") or ""
        results.append(
            {
                "operation": str(item.get("operation", "")),
                "title_zh": str(item.get("title_zh", "")),
                "title_en": str(item.get("title_en", "")),
                "module": module,
                "free_tier_included": module == "basic",
                "category_id": str(item.get("category_id", "")),
                "summary": _compact_text(summary_source, 160),
            }
        )
    return results


def sanitize_operation_contract(
    raw_contract: Mapping[str, Any],
    catalog_entry: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """对单接口契约做白名单精简，隐藏服务端固定默认字段以节省上下文 Token。"""

    entry = catalog_entry if isinstance(catalog_entry, Mapping) else {}
    policy_obj = raw_contract.get("subscription_policy") or entry.get("subscription_policy")
    policy = policy_obj if isinstance(policy_obj, Mapping) else {}

    operation = str(raw_contract.get("operation") or entry.get("operation") or "")
    module = _resolve_module(raw_contract, entry)
    http_method = str(raw_contract.get("http_method") or entry.get("http_method") or "POST").upper()
    http_path = str(
        raw_contract.get("http_path")
        or entry.get("http_path")
        or f"/v1/data/operations/{operation}"
    )

    limits = {
        "max_rows": policy.get("max_rows"),
        "max_bytes": policy.get("max_bytes"),
        "max_span_days": policy.get("max_span_days"),
        "max_page_size": policy.get("max_page_size"),
    }

    raw_inputs = raw_contract.get("inputs")
    input_items = raw_inputs if isinstance(raw_inputs, Sequence) and not isinstance(raw_inputs, str) else []
    sanitized_inputs: list[dict[str, Any]] = []
    for field in input_items:
        if not isinstance(field, Mapping):
            continue
        if field.get("fixed_value") is not None:
            continue
        name = str(field.get("name", ""))
        is_required = bool(field.get("required")) or (module == "intraday" and name == "endTime")
        sanitized_inputs.append(
            {
                "name": name,
                "display_name": str(field.get("display_name", "")),
                "data_type": str(field.get("data_type", "string")),
                "required": is_required,
                "description": _compact_text(field.get("description", ""), 240),
            }
        )

    allowed_raw = policy.get("allowed_output_fields")
    allowed_set = (
        {str(name) for name in allowed_raw if str(name)}
        if isinstance(allowed_raw, Sequence) and not isinstance(allowed_raw, str) and len(allowed_raw) > 0
        else None
    )

    raw_outputs = raw_contract.get("outputs")
    output_items = raw_outputs if isinstance(raw_outputs, Sequence) and not isinstance(raw_outputs, str) else []
    sanitized_outputs: list[dict[str, Any]] = []
    for field in output_items:
        if not isinstance(field, Mapping):
            continue
        name = str(field.get("name", ""))
        if allowed_set is not None and name not in allowed_set:
            continue
        sanitized_outputs.append(
            {
                "name": name,
                "display_name": str(field.get("display_name", "")),
                "data_type": str(field.get("data_type", "string")),
                "description": _compact_text(field.get("description", ""), 240),
            }
        )

    return {
        "operation": operation,
        "title_zh": str(raw_contract.get("title_zh") or entry.get("title_zh") or raw_contract.get("display_name") or ""),
        "title_en": str(raw_contract.get("title_en") or entry.get("title_en") or operation),
        "module": module,
        "free_tier_included": module == "basic",
        "http_method": http_method,
        "http_path": http_path,
        "description": _compact_text(raw_contract.get("description") or entry.get("description") or "", 400),
        "limits": limits,
        "inputs": sanitized_inputs,
        "outputs": sanitized_outputs,
    }
