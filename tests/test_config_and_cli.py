"""测试环境变量加载、抗 SSRF 白名单、Key 零回显与 CLI 参数分支。"""

from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest
from sparkdata.errors import NetworkError

from sparkdata_mcp import __main__ as main_mod
from sparkdata_mcp import __version__
from sparkdata_mcp.cli import main, run_health_check
from sparkdata_mcp.client_adapter import USER_AGENT, SparkDataAdapter
from sparkdata_mcp.config import McpConfig, load_config, parse_timeout, validate_base_url
from conftest import MockRouter, json_response


def test_validate_base_url_allows_https_domains_and_explicit_localhost() -> None:
    assert validate_base_url("https://spark-data.cn/") == "https://spark-data.cn"
    assert validate_base_url("https://api.spark-data.cn:8443/") == "https://api.spark-data.cn:8443"
    assert validate_base_url("http://127.0.0.1:8787/") == "http://127.0.0.1:8787"
    assert validate_base_url("http://localhost/") == "http://localhost"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://spark-data.cn",
        "http://spark-data.cn",
        "http://192.168.1.10:8080",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://[::1]",
        "https://localhost",
        "https://api.localhost",
        "https://node.local",
        "https://singlelabel",
        "https://bad_domain.123",
        "https://-invalid.com",
        "https://user:pass@spark-data.cn",
        "https://spark-data.cn/v1",
        "https://spark-data.cn?foo=1",
        "https://spark-data.cn#frag",
        "https://",
    ],
)
def test_validate_base_url_blocks_ssrf_and_malformed_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_base_url(bad_url)


def test_parse_timeout_and_config_secret_redaction() -> None:
    assert parse_timeout("") == 20.0
    assert parse_timeout(" 12.5 ") == 12.5
    for bad in ["abc", "0.5", "60.1", "nan", "inf"]:
        with pytest.raises(ValueError):
            parse_timeout(bad)

    secret = "sensitive_secret_value_999"
    cfg = load_config({"SPARKDATA_API_KEY": f"  {secret}  ", "SPARKDATA_BASE_URL": "  ", "SPARKDATA_TIMEOUT": "15"})
    assert cfg.has_api_key is True
    assert cfg.base_url == "https://spark-data.cn"
    assert cfg.timeout == 15.0
    assert secret not in repr(cfg)
    assert secret not in str(cfg)
    assert "<configured>" in repr(cfg)

    anon = load_config({})
    assert anon.has_api_key is False
    assert "<anonymous>" in repr(anon)


def test_client_adapter_handles_envelope_and_non_mapping_payloads(mock_router: MockRouter) -> None:
    cfg = McpConfig(api_key="", base_url="https://spark-data.cn", timeout=10.0)
    adapter = SparkDataAdapter(cfg, transport=mock_router, sleep=lambda _: None)
    assert adapter.config is cfg
    assert adapter.has_api_key is False

    mock_router.set_handler(
        lambda req: json_response(
            {"meta": {"contract": {"currency": "CNY", "adjustment": "raw"}}, "data": {"ok": True}}
        )
        if "with-meta" in req.full_url
        else json_response([1, 2, 3])
    )
    data, contract, _ = adapter.call_raw("GET", "/v1/public/with-meta", auth_required=False)
    assert data == {"ok": True}
    assert contract == {"currency": "CNY", "adjustment": "raw"}
    assert mock_router.calls[0]["headers"]["user-agent"] == USER_AGENT

    raw_list, list_contract, _ = adapter.call_raw("GET", "/v1/public/raw-list", auth_required=False)
    assert raw_list == [1, 2, 3]
    assert list_contract is None


def test_cli_version_check_and_main_branches(mock_router: MockRouter) -> None:
    out = io.StringIO()
    err = io.StringIO()
    assert main(["--version"], out=out, err=err) == 0
    assert out.getvalue().strip() == f"sparkdata-mcp {__version__}"

    # --check 成功且绝不泄露密钥
    mock_router.set_handler(
        lambda _req: json_response({"data": {"instruments": ["XSHG:000001", "XSHG:600519"]}})
    )
    out_check = io.StringIO()
    secret = "super_private_token_abc"
    code = main(
        ["--check"],
        environ={"SPARKDATA_API_KEY": secret},
        transport=mock_router,
        out=out_check,
        err=err,
    )
    assert code == 0
    raw_out = out_check.getvalue()
    assert secret not in raw_out
    parsed = json.loads(raw_out)
    assert parsed["status"] == "ok"
    assert parsed["api_key_configured"] is True
    assert parsed["public_instruments_count"] == 2

    # --check 非字典响应分支与失败脱敏分支
    mock_router.set_handler(lambda _req: json_response({"data": {"instruments": "not-a-list"}}))
    out_nonlist = io.StringIO()
    assert run_health_check(environ={}, transport=mock_router, out=out_nonlist) == 0
    assert json.loads(out_nonlist.getvalue())["public_instruments_count"] == 0

    def fail_handler(_req: object) -> tuple[int, dict[str, str], bytes]:
        raise NetworkError(0, f"connection failed with token {secret}")

    mock_router.set_handler(fail_handler)
    out_fail = io.StringIO()
    assert run_health_check(environ={"SPARKDATA_API_KEY": secret}, transport=mock_router, out=out_fail) == 1
    assert secret not in out_fail.getvalue()
    assert "[REDACTED]" in out_fail.getvalue()

    # 配置非法时 main 无参数直接写 stderr 并返回 1（不污染 stdout）
    out_clean = io.StringIO()
    err_cfg = io.StringIO()
    assert main([], environ={"SPARKDATA_BASE_URL": "http://10.0.0.1"}, out=out_clean, err=err_cfg) == 1
    assert out_clean.getvalue() == ""
    assert "configuration error" in err_cfg.getvalue()

    # 正常无参数启动调用 run_stdio_server；覆盖 __main__._run_module
    async def fake_run_stdio(**_kwargs: object) -> None:
        return None

    with patch("sparkdata_mcp.cli.run_stdio_server", side_effect=fake_run_stdio):
        out_stdio = io.StringIO()
        assert main([], environ={}, transport=mock_router, out=out_stdio) == 0
        assert out_stdio.getvalue() == ""

    with patch("sparkdata_mcp.__main__.main", return_value=0) as mocked_main:
        assert main_mod._run_module() == 0
        mocked_main.assert_called_once()

    import runpy

    with patch("sparkdata_mcp.cli.main", return_value=0):
        with pytest.raises(SystemExit) as sys_exc:
            runpy.run_module("sparkdata_mcp", run_name="__main__")
        assert sys_exc.value.code == 0
