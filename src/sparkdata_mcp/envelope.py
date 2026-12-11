"""统一防幻觉信封（contract_meta）构造器、全前缀凭据脱敏与细分错误映射。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import re
from typing import Any

from sparkdata.errors import (
    AuthenticationError,
    FeatureNotPurchasedError,
    NetworkError,
    RateLimitError,
    ServerError,
    SparkDataError,
    ValidationError,
)

from .auth import CredentialStateError

_ISO_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_DATE_CANDIDATE_KEYS = ("trading_date", "endDate", "publishDate", "reportDate", "beginDate", "event_time")
_ALL_TOKEN_PREFIX_RE = re.compile(r"\b(?:spk|sda|sdr|sdd)_[A-Za-z0-9_-]{16,}\b")

MISSING_API_KEY_HINT = (
    "当前工具需要登录认证。用户可先免登录体验 resolve_symbol / preview_public_daily_bars / "
    "search_data_catalog / describe_operation；如需直查全市场，请在终端运行 "
    "sparkdata-mcp login（或 uvx sparkdata-mcp login）跳转官网 https://spark-data.cn 登录授权"
    "（无需在配置文件手填密钥），或配置环境变量 SPARKDATA_API_KEY（切勿将密钥贴入聊天框）。"
)

OAUTH_EXPIRED_HINT = (
    "本地官网 OAuth 登录授权已过期或已在官网撤销；请提醒用户在终端运行 "
    "sparkdata-mcp login（或 uvx sparkdata-mcp login）重新跳转官网确认授权，切勿循环重试。"
)

ORIGIN_MISMATCH_HINT = (
    "本地已保存的登录凭据归属源与当前 SPARKDATA_BASE_URL 不一致；请核对地址或运行 "
    "sparkdata-mcp login --base-url <url> 为目标地址单独授权，切勿循环重试。"
)

INVALID_CREDENTIAL_FILE_HINT = (
    "本地凭据文件损坏或权限不安全（要求 Unix 0600 或 Windows 当前用户独占权限）；请提醒用户运行 "
    "sparkdata-mcp logout --local-only 清理后重新执行 sparkdata-mcp login。"
)


def redact_secret(text: str, secret: str = "") -> str:
    """从错误消息中抹除显式活跃凭据及全部 `spk_/sda_/sdr_/sdd_` 令牌前缀。"""

    redacted = text.replace(secret, "[REDACTED]") if secret else text
    return _ALL_TOKEN_PREFIX_RE.sub("[REDACTED]", redacted)


def extract_date_range(rows: Sequence[Mapping[str, Any]]) -> list[str] | None:
    """从记录行列表中提取最小与最大 `YYYY-MM-DD` 日期区间。"""

    dates: list[str] = []
    for row in rows:
        for key in _DATE_CANDIDATE_KEYS:
            raw_val = row.get(key)
            if isinstance(raw_val, str):
                matched = _ISO_DATE_PREFIX_RE.match(raw_val.strip())
                if matched:
                    dates.append(matched.group(1))
                    break
    if not dates:
        return None
    return [min(dates), max(dates)]


def build_success_envelope(
    data: Any,
    *,
    source: str,
    returned_rows: int,
    truncated: bool,
    server_contract: Mapping[str, Any] | None = None,
    fallback_contract: Mapping[str, Any] | None = None,
    date_range: list[str] | None = None,
    hint: str | None = None,
) -> dict[str, Any]:
    """优先融合服务端 `meta.contract`，生成标准 `{data, contract_meta}` 防幻觉响应。"""

    srv = server_contract if isinstance(server_contract, Mapping) else {}
    fb = fallback_contract if isinstance(fallback_contract, Mapping) else {}

    currency = str(srv.get("currency") or fb.get("currency") or "CNY")
    units = dict(srv["units"]) if isinstance(srv.get("units"), Mapping) else dict(fb.get("units") or {})
    adjustment = str(srv.get("adjustment") or fb.get("adjustment") or "not_applicable")
    pit_note = str(
        srv.get("pit")
        or srv.get("pit_note")
        or fb.get("pit_note")
        or "缺失值严格保留 null 不填 0；请核对字段单位与交易日口径。"
    )

    contract_meta: dict[str, Any] = {
        "source": source,
        "currency": currency,
        "units": units,
        "adjustment": adjustment,
        "pit_note": pit_note,
        "date_range": date_range,
        "returned_rows": returned_rows,
        "truncated": truncated,
    }
    if hint:
        contract_meta["hint"] = hint
    return {"data": data, "contract_meta": contract_meta}


def build_missing_api_key_error() -> dict[str, Any]:
    """构造未登录且未配置 `SPARKDATA_API_KEY` 时的结构化引导错误体。"""

    return {
        "error": {
            "code": "missing_api_key",
            "status": 401,
            "message": "Authentication is not configured for this tool; run 'sparkdata-mcp login' or set SPARKDATA_API_KEY.",
            "upgrade_url": "https://spark-data.cn/auth?mode=signup",
            "action_hint": MISSING_API_KEY_HINT,
        }
    }


def build_credential_error(err: CredentialStateError) -> dict[str, Any]:
    """将动态凭据层抛出的细分 `CredentialStateError` 映射为标准结构化动作指引。"""

    safe_msg = redact_secret(err.message)
    if err.code == "missing_api_key":
        return build_missing_api_key_error()

    if err.code == "oauth_session_expired":
        return {
            "error": {
                "code": "oauth_session_expired",
                "status": 401,
                "message": safe_msg,
                "action_hint": OAUTH_EXPIRED_HINT,
            }
        }

    if err.code == "auth_origin_mismatch":
        return {
            "error": {
                "code": "auth_origin_mismatch",
                "status": 401,
                "message": safe_msg,
                "action_hint": ORIGIN_MISMATCH_HINT,
            }
        }

    if err.code == "invalid_credential_file":
        return {
            "error": {
                "code": "invalid_credential_file",
                "status": 401,
                "message": safe_msg,
                "action_hint": INVALID_CREDENTIAL_FILE_HINT,
            }
        }

    if err.code == "rate_limited" or err.status == 429:
        return {
            "error": {
                "code": "rate_limited",
                "status": 429,
                "message": safe_msg,
                "retry_after": err.retry_after,
                "action_hint": "认证令牌刷新请求触发频率限制，请稍后重试，切勿在单轮对话内高频循环调用。",
            }
        }

    return {
        "error": {
            "code": "upstream_unavailable",
            "status": err.status if err.status >= 500 else 503,
            "message": safe_msg,
            "action_hint": "网络或认证服务暂时繁忙，请稍后重试，切勿误判为授权已被撤销或高频死循环重试。",
        }
    }


def build_validation_error(message: str, *, code: str = "invalid_parameter") -> dict[str, Any]:
    """构造客户端入参校验失败的结构化错误体。"""

    return {
        "error": {
            "code": code,
            "status": 400,
            "message": message,
            "action_hint": "请核对入参格式（可先调 resolve_symbol 消歧证券代码或调 describe_operation 查看精确入参定义）后修正调用。",
        }
    }


def map_sparkdata_error(err: SparkDataError, *, secret: str = "") -> dict[str, Any]:
    """将 SparkData RFC 9457 异常精确映射为给大模型的结构化动作指引。"""

    safe_message = redact_secret(err.message, secret)

    if isinstance(err, AuthenticationError):
        return {
            "error": {
                "code": "unauthorized" if err.code == "http_401" else err.code,
                "status": err.status or 401,
                "message": safe_message,
                "request_id": err.request_id,
                "action_hint": "当前认证凭据无效或已失效；请提醒用户在终端运行 sparkdata-mcp login 重新授权，或在 https://spark-data.cn/console/api-keys 核对 SPARKDATA_API_KEY，切勿循环重试。",
            }
        }

    if isinstance(err, FeatureNotPurchasedError):
        upgrade_url = err.upgrade_url or "https://spark-data.cn/plans"
        return {
            "error": {
                "code": "module_not_subscribed",
                "status": err.status or 403,
                "message": safe_message,
                "module": err.module,
                "upgrade_url": upgrade_url,
                "request_id": err.request_id,
                "action_hint": "当前账户尚未开通该数据模块，可前往套餐页按月灵活加购（手动续费无自动扣款），请勿循环重试。",
            }
        }

    if isinstance(err, RateLimitError):
        return {
            "error": {
                "code": err.code,
                "status": err.status or 429,
                "message": safe_message,
                "retry_after": err.retry_after,
                "upgrade_url": err.upgrade_url or "https://spark-data.cn/plans",
                "request_id": err.request_id,
                "action_hint": "已触发当前档位每分钟速率限制，请等待 retry_after 秒后再试，或前往 https://spark-data.cn/plans 升级速率档位。",
            }
        }

    if isinstance(err, ValidationError):
        return {
            "error": {
                "code": err.code if err.code != "http_400" else "invalid_parameter",
                "status": err.status or 400,
                "message": safe_message,
                "request_id": err.request_id,
                "action_hint": "请核对入参格式（可先调 resolve_symbol 消歧证券代码或调 describe_operation 查看精确入参定义）后修正调用。",
            }
        }

    if isinstance(err, (NetworkError, ServerError)) or err.status >= 500 or err.status == 0:
        code = err.code if err.code and not err.code.startswith("http_") else "upstream_unavailable"
        return {
            "error": {
                "code": code,
                "status": err.status or 503,
                "message": safe_message,
                "request_id": err.request_id,
                "action_hint": "服务端暂时繁忙或网络超时，请稍后重试，切勿在单轮对话内高频死循环重试。",
            }
        }

    return {
        "error": {
            "code": err.code,
            "status": err.status,
            "message": safe_message,
            "upgrade_url": err.upgrade_url,
            "request_id": err.request_id,
            "action_hint": err.next_action or "请根据错误码与提示检查请求权限或参数，切勿盲目循环重试。",
        }
    }


def serialize_json(payload: Mapping[str, Any]) -> str:
    """统一紧凑 JSON 序列化（保留中文可读性）。"""

    return json.dumps(payload, ensure_ascii=False)
