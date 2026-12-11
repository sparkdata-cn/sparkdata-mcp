"""保护携带鉴权头或请求体的 HTTP 重定向。"""

from __future__ import annotations

from collections.abc import Mapping
from email.message import Message
from typing import BinaryIO
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sparkdata.errors import NetworkError


def _origin(url: str) -> tuple[str, str | None, int | None]:
    parsed = urlsplit(url)
    if parsed.username is not None:
        raise ValueError("Redirect URL must not contain user information")
    port = parsed.port
    if port is None:
        port = {"http": 80, "https": 443}.get(parsed.scheme)
    return parsed.scheme, parsed.hostname, port


class _CredentialRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: BinaryIO, code: int, msg: str, headers: Message, newurl: str
    ) -> Request | None:
        # OAuth 刷新和吊销请求把凭据放在表单里，不能只检查鉴权头。
        if req.has_header("Authorization") or req.data is not None:
            try:
                if _origin(req.full_url) != _origin(newurl):
                    return None
            except ValueError:
                return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_transport(request: Request, timeout: float) -> tuple[int, Mapping[str, str], bytes]:
    """保留 SDK 的 HTTP 响应与网络错误契约，同时限制凭据只能随同源请求发送。"""
    opener = build_opener(_CredentialRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.read()
    except HTTPError as error:
        with error:
            return error.code, dict(error.headers.items()), error.read()
    except (URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise NetworkError(0, f"SparkData is unavailable: {reason}", code="network_error") from error
