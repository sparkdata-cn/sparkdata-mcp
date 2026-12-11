"""环境变量解析、跨平台凭据目录定位、脱敏保护与 Base URL 抗 SSRF 白名单校验。"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import ipaddress
import math
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

DEFAULT_BASE_URL = "https://spark-data.cn"
DEFAULT_TIMEOUT = 20.0
MIN_TIMEOUT = 1.0
MAX_TIMEOUT = 60.0

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _is_ip_literal(host: str) -> bool:
    """判断主机名是否为 IPv4 或 IPv6 字面量。"""

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_valid_public_domain(host: str) -> bool:
    """校验主机名是否为合法公网 DNS 域名（非 localhost、非 .local、非纯 IP）。"""

    if host == "localhost" or host.endswith((".localhost", ".local")):
        return False
    if _is_ip_literal(host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    if labels[-1].isdigit():
        return False
    return all(bool(_DNS_LABEL_RE.match(label)) for label in labels)


def validate_base_url(raw_url: str) -> str:
    """执行抗 SSRF 白名单校验并返回去除末尾斜杠的规范 Base URL。"""

    candidate = raw_url.strip().rstrip("/")
    if not candidate:
        raise ValueError("SPARKDATA_BASE_URL must not be empty")

    parsed = urlsplit(candidate)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("SPARKDATA_BASE_URL must not contain userinfo credentials")
    if parsed.query or parsed.fragment or (parsed.path and parsed.path != "/"):
        raise ValueError("SPARKDATA_BASE_URL must be an origin without path, query, or fragment")

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("SPARKDATA_BASE_URL must specify a valid hostname")

    # 校验端口号（若存在）：urlsplit 在非法端口时访问 parsed.port 会抛出 ValueError
    port = parsed.port

    if scheme == "http":
        if host not in {"127.0.0.1", "localhost"}:
            raise ValueError("HTTP SPARKDATA_BASE_URL is only permitted for 127.0.0.1 or localhost")
        return f"http://{host}:{port}" if port is not None else f"http://{host}"

    if scheme == "https":
        if not _is_valid_public_domain(host):
            raise ValueError("HTTPS SPARKDATA_BASE_URL must use a valid public domain name")
        return f"https://{host}:{port}" if port is not None else f"https://{host}"

    raise ValueError("SPARKDATA_BASE_URL scheme must be https (or http for localhost)")


def parse_timeout(raw_timeout: str) -> float:
    """解析并校验请求超时秒数（允许范围 1.0 ~ 60.0 秒）。"""

    text = raw_timeout.strip()
    if not text:
        return DEFAULT_TIMEOUT
    try:
        value = float(text)
    except ValueError as exc:
        raise ValueError("SPARKDATA_TIMEOUT must be a valid number between 1.0 and 60.0") from exc
    if not math.isfinite(value) or value < MIN_TIMEOUT or value > MAX_TIMEOUT:
        raise ValueError("SPARKDATA_TIMEOUT must be between 1.0 and 60.0 seconds")
    return value


def resolve_user_home(
    environ: Mapping[str, str] | None = None,
    *,
    os_name: str | None = None,
    fallback_home: Callable[[], Path] = Path.home,
) -> Path:
    """解析跨平台主目录：Windows 优先取 `USERPROFILE` 防 Git Bash 与 GUI IDE 分裂，POSIX 优先取 `HOME`。"""

    env = os.environ if environ is None else environ
    platform_name = os.name if os_name is None else os_name
    keys = ("USERPROFILE", "HOME") if platform_name == "nt" else ("HOME",)
    for key in keys:
        val = env.get(key, "").strip()
        if val:
            return Path(val)
    return fallback_home()


def resolve_credential_paths(
    environ: Mapping[str, str] | None = None,
    *,
    os_name: str | None = None,
    fallback_home: Callable[[], Path] = Path.home,
) -> tuple[Path, Path]:
    """解析 MCP 独立凭据目录与跨进程锁路径 `(credential_dir, lock_path)`。"""

    env = os.environ if environ is None else environ
    user_home = resolve_user_home(environ, os_name=os_name, fallback_home=fallback_home)
    default_home = user_home / ".sparkdata"
    sparkdata_home_raw = env.get("SPARKDATA_HOME", "").strip()
    sparkdata_home = Path(sparkdata_home_raw) if sparkdata_home_raw else default_home
    cred_dir_raw = env.get("SPARKDATA_MCP_CREDENTIAL_DIR", "").strip()
    credential_dir = Path(cred_dir_raw) if cred_dir_raw else (sparkdata_home / "credentials" / "mcp")
    canonical = os.path.normcase(os.path.realpath(credential_dir))
    default_canonical = os.path.normcase(os.path.realpath(default_home / "credentials" / "mcp"))
    # 同一凭据目录共用一把锁，锁文件与自定义凭据目录分开存放。
    name = "mcp-credentials.lock"
    if canonical != default_canonical:
        digest = hashlib.sha256(os.fsencode(canonical)).hexdigest()
        name = f"mcp-credentials-{digest}.lock"
    lock_path = default_home / "locks" / name
    return credential_dir, lock_path


@dataclass(frozen=True)
class McpConfig:
    """运行期不可变配置对象，确保凭据永不在 repr/str 中明文泄露。"""

    api_key: str = ""
    base_url: str = DEFAULT_BASE_URL
    timeout: float = DEFAULT_TIMEOUT
    api_key_file: str = ""
    credential_dir: str = ""
    lock_path: str = ""

    @property
    def has_api_key(self) -> bool:
        """返回构造期是否显式注入了非空 `SPARKDATA_API_KEY`。"""

        return bool(self.api_key)

    def __repr__(self) -> str:
        masked = "<configured>" if (self.api_key or self.api_key_file) else "<anonymous>"
        return f"McpConfig(api_key={masked!r}, base_url={self.base_url!r}, timeout={self.timeout!r})"

    def __str__(self) -> str:
        return repr(self)


def load_config(environ: Mapping[str, str] | None = None) -> McpConfig:
    """从环境变量加载并校验 MCP 配置及跨平台凭据目录定位。"""

    env = os.environ if environ is None else environ
    api_key = env.get("SPARKDATA_API_KEY", "").strip()
    api_key_file = env.get("SPARKDATA_API_KEY_FILE", "").strip()
    raw_base_url = env.get("SPARKDATA_BASE_URL", DEFAULT_BASE_URL)
    base_url = validate_base_url(raw_base_url if raw_base_url.strip() else DEFAULT_BASE_URL)
    timeout = parse_timeout(env.get("SPARKDATA_TIMEOUT", str(DEFAULT_TIMEOUT)))
    cred_dir, lock_file = resolve_credential_paths(env)
    return McpConfig(
        api_key=api_key,
        base_url=base_url,
        timeout=timeout,
        api_key_file=api_key_file,
        credential_dir=str(cred_dir),
        lock_path=str(lock_file),
    )
