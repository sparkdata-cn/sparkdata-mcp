"""封装官方 SparkData 客户端：按单次请求动态注入/剥离鉴权头并保留服务端 meta.contract。"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import time
from typing import Any

from sparkdata import SparkData, __version__ as _SDK_VERSION
from sparkdata.errors import AuthenticationError
from sparkdata.transport import Transport

from .auth import CredentialProvider, ResolvedRequestAuth
from .config import McpConfig
from .transport import default_transport

MCP_VERSION = "0.1.0"
USER_AGENT = f"sparkdata-mcp/{MCP_VERSION} sparkdata-python/{_SDK_VERSION}"


class SparkDataAdapter:
    """面向 MCP 交互场景的动态鉴权只读请求适配器（零静态 api_key 污染、支持 OAuth 401 单次刷新重试）。"""

    def __init__(
        self,
        config: McpConfig,
        *,
        transport: Transport | None = None,
        sleep: Callable[[float], None] | None = None,
        credential_provider: CredentialProvider | None = None,
    ) -> None:
        self._config = config
        # 固定以空 api_key 实例化底层 SDK 且运行期永不修改，彻底避免 optional_public_auth 端点被旧头污染
        self._client = SparkData(
            api_key="",
            base_url=config.base_url,
            timeout=config.timeout,
            max_retries=1,
            max_retry_after=5.0,
            transport=default_transport if transport is None else transport,
            sleep=sleep,
        )
        self._credentials = (
            CredentialProvider(
                config,
                transport=transport,
                sleep_fn=time.sleep if sleep is None else sleep,
            )
            if credential_provider is None
            else credential_provider
        )
        self._last_secret: str = config.api_key

    @property
    def config(self) -> McpConfig:
        """返回脱敏配置对象。"""

        return self._config

    @property
    def credential_provider(self) -> CredentialProvider:
        """返回动态凭据解析器实例。"""

        return self._credentials

    @property
    def last_secret(self) -> str:
        """返回最近一次解析使用的凭据令牌（仅用于内部异常消息脱敏）。"""

        return self._last_secret

    @property
    def has_api_key(self) -> bool:
        """返回构造配置中是否显式携带了静态 `SPARKDATA_API_KEY`。"""

        return self._config.has_api_key

    def preflight_auth(self) -> ResolvedRequestAuth:
        """执行需鉴权工具的前置动态凭据解析（未登录、源冲突、权限违规或会话失效时抛出细分异常）。"""

        resolved = self._credentials.resolve_for_request(auth_required=True)
        self._last_secret = resolved.token
        return resolved

    def _build_request_headers(self, auth_ctx: ResolvedRequestAuth) -> dict[str, str]:
        headers: dict[str, str] = {"User-Agent": USER_AGENT}
        if auth_ctx.authenticated:
            headers["Authorization"] = f"Bearer {auth_ctx.token}"
        return headers

    def call_raw(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | None = None,
        body: Mapping[str, Any] | None = None,
        auth_required: bool = True,
    ) -> tuple[Any, dict[str, Any] | None, dict[str, str]]:
        """执行只读 HTTP JSON 请求并同时解包 `(data, server_contract_meta, headers)`。"""

        auth_ctx = self._credentials.resolve_for_request(auth_required=auth_required)
        self._last_secret = auth_ctx.token
        req_headers = self._build_request_headers(auth_ctx)

        try:
            _, headers, payload = self._client.request_raw(
                method,
                path,
                query=query,
                body=body,
                headers=req_headers,
                auth_required=False,
                idempotent=True,
            )
        except AuthenticationError as err:
            if auth_ctx.mode == "oauth" and auth_ctx.source == "active_login" and err.status == 401:
                refreshed = self._credentials.refresh_after_unauthorized(
                    failed_token=auth_ctx.token,
                    auth_required=auth_required,
                )
                self._last_secret = refreshed.token
                retry_headers = self._build_request_headers(refreshed)
                _, headers, payload = self._client.request_raw(
                    method,
                    path,
                    query=query,
                    body=body,
                    headers=retry_headers,
                    auth_required=False,
                    idempotent=True,
                )
            else:
                raise

        if isinstance(payload, Mapping):
            data = payload.get("data", payload)
            meta = payload.get("meta")
            contract = (
                dict(meta["contract"])
                if isinstance(meta, Mapping) and isinstance(meta.get("contract"), Mapping)
                else None
            )
            return data, contract, headers
        return payload, None, headers
