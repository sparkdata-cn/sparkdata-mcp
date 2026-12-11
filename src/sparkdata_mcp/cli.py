"""CLI 入口：默认启动纯净本机 stdio MCP 会话，支持 `login` / `logout` / `auth status` / `--check` / `--version`。"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
import getpass
import json
import os
import sys
import time
from typing import Any, NoReturn, TextIO

from sparkdata.errors import SparkDataError
from sparkdata.transport import Transport

from . import __version__
from .auth import (
    CliCommandError,
    SecurityBackend,
    inspect_auth_status,
    run_auth_status_command,
    run_login_command,
    run_logout_command,
)
from .client_adapter import SparkDataAdapter
from .config import load_config, parse_timeout
from .envelope import redact_secret
from .server import run_stdio_server


class _ParserExit(Exception):
    """捕获 `argparse` 退出事件并保留规范退出码，防止污染标准流或误入 stdio 循环。"""

    def __init__(self, exit_code: int) -> None:
        super().__init__(exit_code)
        self.exit_code = exit_code


class _SafeArgumentParser(argparse.ArgumentParser):
    """定向输出到注入 `out` / `err` 流的命令行解析器。"""

    def __init__(self, *args: Any, out_stream: TextIO, err_stream: TextIO, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._out_stream = out_stream
        self._err_stream = err_stream

    def _print_message(self, message: str, file: Any = None) -> None:
        target = self._err_stream if file is sys.stderr else self._out_stream
        target.write(message or "")

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        if message:
            self._err_stream.write(message)
        raise _ParserExit(status)

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")


def build_parser(*, out_stream: TextIO | None = None, err_stream: TextIO | None = None) -> argparse.ArgumentParser:
    """构造支持顶层参数与 `login` / `logout` / `auth status` 子命令的参数解析器。"""

    out = sys.stdout if out_stream is None else out_stream
    err = sys.stderr if err_stream is None else err_stream
    parser_cls = lambda *a, **kw: _SafeArgumentParser(*a, out_stream=out, err_stream=err, **kw)

    parser = _SafeArgumentParser(
        prog="sparkdata-mcp",
        description="SparkData official local read-only MCP server (stdio transport).",
        out_stream=out,
        err_stream=err,
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print sparkdata-mcp version and exit.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration and run a keyless public connectivity probe.",
    )

    subparsers = parser.add_subparsers(dest="command", parser_class=parser_cls)

    login_parser = subparsers.add_parser(
        "login",
        help="Sign in via SparkData website OAuth device flow (recommended) or protected API key.",
    )
    login_parser.add_argument(
        "--mode",
        choices=("oauth", "api-key"),
        default="oauth",
        help="Authentication mode (default: oauth).",
    )
    login_parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Print authorization URL without automatically launching a browser.",
    )
    login_parser.add_argument(
        "--tenant-id",
        default=None,
        help="Require the approved website OAuth grant to belong to this exact tenant UUID.",
    )
    login_parser.add_argument(
        "--api-key-file",
        default=None,
        help="Path to a protected API key file (valid only with --mode api-key).",
    )
    login_parser.add_argument(
        "--api-key-stdin",
        action="store_true",
        help="Read API key from standard input (valid only with --mode api-key).",
    )
    login_parser.add_argument(
        "--base-url",
        default=None,
        help="Override SparkData API origin (HTTPS public domain or explicit localhost).",
    )

    logout_parser = subparsers.add_parser(
        "logout",
        help="Revoke active website OAuth grant and remove local MCP login credentials.",
    )
    logout_parser.add_argument(
        "--base-url",
        default=None,
        help="Verify target origin before remote OAuth revocation.",
    )
    logout_parser.add_argument(
        "--local-only",
        action="store_true",
        help="Remove local credential file without contacting the remote OAuth revoke endpoint.",
    )

    auth_parser = subparsers.add_parser(
        "auth",
        help="Inspect active MCP authentication state.",
    )
    auth_sub = auth_parser.add_subparsers(dest="auth_command", required=True, parser_class=parser_cls)
    status_parser = auth_sub.add_parser(
        "status",
        help="Show credential source, mode, and optional live verification status.",
    )
    status_parser.add_argument(
        "--check",
        dest="status_check",
        action="store_true",
        help="Perform a zero-cost live identity check against /v1/cli/auth/status.",
    )
    status_parser.add_argument(
        "--base-url",
        default=None,
        help="Override SparkData API origin for status verification.",
    )

    return parser


def run_health_check(
    *,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    backend: SecurityBackend | None = None,
    out: TextIO | None = None,
) -> int:
    """执行配置合法性校验、脱敏认证状态诊断与免 Key 公开目录连通性探测（全程零密钥回显）。"""

    stream = sys.stdout if out is None else out
    env_map = os.environ if environ is None else environ
    raw_secret = env_map.get("SPARKDATA_API_KEY", "").strip()
    try:
        config = load_config(environ)
        inspection = inspect_auth_status(environ=env_map, backend=backend)
        auth_state = "anonymous" if inspection.state == "missing" else inspection.state
        adapter = SparkDataAdapter(config, transport=transport)
        data, _, _ = adapter.call_raw("GET", "/v1/public/instruments", auth_required=False)
        instruments = data.get("instruments", []) if isinstance(data, Mapping) else []
        summary = {
            "status": "ok",
            "version": __version__,
            "base_url": config.base_url,
            "timeout_seconds": config.timeout,
            "api_key_configured": auth_state == "configured",
            "auth_mode": inspection.mode,
            "auth_source": inspection.source,
            "auth_state": auth_state,
            "public_instruments_count": len(instruments) if isinstance(instruments, list) else 0,
        }
        stream.write(json.dumps(summary, ensure_ascii=False) + "\n")
        return 0
    except (ValueError, SparkDataError) as exc:
        failure = {
            "status": "error",
            "version": __version__,
            "error": redact_secret(str(exc), raw_secret),
        }
        stream.write(json.dumps(failure, ensure_ascii=False) + "\n")
        return 1


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    backend: SecurityBackend | None = None,
    in_stream: TextIO | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    open_browser: Callable[[str], bool] | None = None,
    prompt_secret: Callable[[str], str] = getpass.getpass,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], datetime] | None = None,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> int:
    """CLI 主入口函数：返回进程退出码。"""

    out_stream = sys.stdout if out is None else out
    err_stream = sys.stderr if err is None else err
    env_map = os.environ if environ is None else environ
    raw_secret = env_map.get("SPARKDATA_API_KEY", "").strip()

    parser = build_parser(out_stream=out_stream, err_stream=err_stream)
    try:
        parsed = parser.parse_args(list(argv) if argv is not None else None)
    except _ParserExit as exc:
        return exc.exit_code

    if parsed.version:
        out_stream.write(f"sparkdata-mcp {__version__}\n")
        return 0

    if parsed.check:
        return run_health_check(environ=environ, transport=transport, backend=backend, out=out_stream)

    if parsed.command in {"login", "logout", "auth"}:
        try:
            timeout = parse_timeout(env_map.get("SPARKDATA_TIMEOUT", "20.0"))
        except ValueError as exc:
            err_stream.write(f"sparkdata-mcp configuration error: {redact_secret(str(exc), raw_secret)}\n")
            return 2

        try:
            if parsed.command == "login":
                return run_login_command(
                    mode=parsed.mode,
                    no_browser=parsed.no_browser,
                    tenant_id=parsed.tenant_id,
                    api_key_file=parsed.api_key_file,
                    api_key_stdin=parsed.api_key_stdin,
                    explicit_base_url=parsed.base_url,
                    environ=env_map,
                    transport=transport,
                    backend=backend,
                    timeout=timeout,
                    in_stream=in_stream,
                    out_stream=out_stream,
                    err_stream=err_stream,
                    open_browser=open_browser,
                    prompt_secret=prompt_secret,
                    sleep_fn=sleep_fn,
                    now_fn=now_fn,
                    monotonic_clock=monotonic_clock,
                )
            if parsed.command == "logout":
                return run_logout_command(
                    explicit_base_url=parsed.base_url,
                    local_only=parsed.local_only,
                    environ=env_map,
                    transport=transport,
                    backend=backend,
                    timeout=timeout,
                    out_stream=out_stream,
                    err_stream=err_stream,
                    sleep_fn=sleep_fn,
                )
            return run_auth_status_command(
                check=parsed.status_check,
                explicit_base_url=parsed.base_url,
                environ=env_map,
                transport=transport,
                backend=backend,
                timeout=timeout,
                out_stream=out_stream,
                sleep_fn=sleep_fn,
                now_fn=now_fn,
            )
        except CliCommandError as exc:
            err_stream.write(f"sparkdata-mcp error: {redact_secret(exc.message, raw_secret)}\n")
            return exc.exit_code

    try:
        config = load_config(environ)
    except ValueError as exc:
        err_stream.write(f"sparkdata-mcp configuration error: {redact_secret(str(exc), raw_secret)}\n")
        return 1

    asyncio.run(run_stdio_server(config=config, transport=transport))
    return 0
