"""官网 OAuth 设备授权流、跨平台纯 SID/POSIX 受保护凭据存储与跨进程双检锁刷新。"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Protocol, TextIO
from urllib.parse import urlencode, urlsplit
from urllib.request import Request
import uuid
import webbrowser

from sparkdata import __version__ as _SDK_VERSION
from sparkdata.errors import NetworkError
from sparkdata.transport import Transport

from .config import (
    DEFAULT_BASE_URL,
    McpConfig,
    resolve_credential_paths,
    resolve_user_home,
    validate_base_url,
)
from .transport import default_transport

MCP_VERSION = "0.1.0"
OAUTH_USER_AGENT = f"sparkdata-mcp/{MCP_VERSION} sparkdata-python/{_SDK_VERSION}"

PRIMARY_CLIENT_ID = "sparkdata-mcp"
FALLBACK_CLIENT_ID = "sparkdata-cli"
OAUTH_SCOPE = "market-data:read"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
REFRESH_GRANT_TYPE = "refresh_token"

MAX_CREDENTIAL_FILE_BYTES = 65536
MAX_API_KEY_CHARS = 4096
REFRESH_SKEW_SECONDS = 30.0
LOCK_ORPHAN_DEAD_PID_AGE = 1.0
LOCK_ORPHAN_HARD_AGE = 30.0
STDIO_LOCK_WAIT_TIMEOUT = 10.0
CLI_LOCK_WAIT_TIMEOUT = 15.0
MAX_REFRESH_HTTP_TIMEOUT = 15.0

WINDOWS_SYSTEM_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})
TERMINAL_OAUTH_ERRORS = frozenset({"invalid_grant", "expired_token", "access_denied", "invalid_client"})

_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_ACCESS_ALLOWED_ACE_TYPE = 0
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259
_ERROR_ACCESS_DENIED = 5


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _AclHeader(ctypes.Structure):
    _fields_ = [
        ("AclRevision", ctypes.c_ubyte),
        ("Sbz1", ctypes.c_ubyte),
        ("AclSize", wintypes.WORD),
        ("AceCount", wintypes.WORD),
        ("Sbz2", wintypes.WORD),
    ]


class _AceHeader(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", wintypes.WORD),
    ]


class CredentialStateError(RuntimeError):
    """运行期凭据不可用、源冲突、文件权限违规或 OAuth 刷新的细分结构化异常。"""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 401,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.message = message
        self.retry_after = retry_after


class CliCommandError(RuntimeError):
    """CLI 认证子命令结构化退出码异常（2=配置/参数，3=认证拒绝/过期，6=网络/服务端）。"""

    def __init__(self, exit_code: int, message: str) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.message = message


@dataclass(frozen=True)
class LoginRecord:
    """持久化于 `login.json` 的本地受保护认证记录。"""

    mode: str
    origin: str
    client_id: str | None = None
    api_key: str | None = None
    api_key_file: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    expires_at: str | None = None
    tenant_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "origin": self.origin,
            "client_id": self.client_id,
            "api_key": self.api_key,
            "api_key_file": self.api_key_file,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "tenant_id": self.tenant_id,
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> LoginRecord:
        mode = raw.get("mode")
        origin = raw.get("origin")
        if mode not in {"oauth", "api-key"} or not isinstance(origin, str) or not origin.strip():
            raise ValueError("invalid login record mode or origin")

        def _opt_str(key: str) -> str | None:
            val = raw.get(key)
            if val is None:
                return None
            if not isinstance(val, str):
                raise ValueError(f"login field {key} must be string or null")
            cleaned = val.strip()
            return cleaned if cleaned else None

        normalized_origin = validate_base_url(origin)
        record = cls(
            mode=mode,
            origin=normalized_origin,
            client_id=_opt_str("client_id"),
            api_key=_opt_str("api_key"),
            api_key_file=_opt_str("api_key_file"),
            access_token=_opt_str("access_token"),
            refresh_token=_opt_str("refresh_token"),
            expires_at=_opt_str("expires_at"),
            tenant_id=_opt_str("tenant_id"),
        )
        if record.mode == "oauth" and (not record.access_token or not record.refresh_token):
            raise ValueError("oauth login record requires access_token and refresh_token")
        if record.mode == "api-key" and not record.api_key and not record.api_key_file:
            raise ValueError("api-key login record requires api_key or api_key_file")
        if record.expires_at is not None and parse_iso_utc(record.expires_at) is None:
            raise ValueError("login record expires_at is not valid ISO-8601 timestamp")
        return record


@dataclass(frozen=True)
class ResolvedRequestAuth:
    """单次 HTTP 请求动态解析出的认证上下文。"""

    token: str
    mode: str
    source: str

    @property
    def authenticated(self) -> bool:
        return bool(self.token)


@dataclass(frozen=True)
class AuthStatusInspection:
    """离线凭据状态诊断快照（零网络请求、零凭据明文）。"""

    state: str
    mode: str
    source: str
    origin: str
    expires_at: str | None = None
    error_message: str | None = None


def parse_iso_utc(raw: str | None) -> datetime | None:
    """将 ISO-8601 时间戳解析为标准 UTC `datetime`；格式非法返回 `None`。"""

    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    normalized = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_iso_utc(dt: datetime) -> str:
    """格式化为以 `Z` 结尾的秒级 UTC ISO-8601 字符串。"""

    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_api_key_token(raw: str) -> str:
    """校验 API Key 非空、无内部空白字符且不超过长度上限。"""

    token = raw.strip()
    if not token or len(token) > MAX_API_KEY_CHARS or any(ch.isspace() for ch in token):
        raise ValueError("API key must be a non-empty token without whitespace (<= 4096 characters)")
    return token


def normalize_tenant_id(raw: str) -> str:
    """前置校验 `--tenant-id` 合法性并归一为标准小写连字符 UUID。"""

    try:
        parsed = uuid.UUID(raw.strip())
    except (ValueError, AttributeError) as exc:
        raise ValueError("tenant-id must be a valid UUID") from exc
    return str(parsed)


def verify_same_origin_url(raw_url: str, expected_origin: str) -> str:
    """强校验服务端返回的授权跳转 URL 与当前 `base_url` 严格同源且不含控制字符。"""

    candidate = raw_url.strip()
    if not candidate or any(ch.isspace() or ord(ch) < 32 for ch in candidate):
        raise ValueError("OAuth verification URL contains invalid whitespace or control characters")
    parsed = urlsplit(candidate)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("OAuth verification URL must not contain userinfo credentials")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        raise ValueError("OAuth verification URL must specify a valid origin")
    port = parsed.port
    raw_origin = f"{scheme}://{host}:{port}" if port is not None else f"{scheme}://{host}"
    normalized = validate_base_url(raw_origin)
    if normalized != expected_origin:
        raise ValueError(f"OAuth verification URL origin {normalized!r} does not match expected {expected_origin!r}")
    return candidate


class SecurityBackend(Protocol):
    """跨平台权限收紧、受保护校验与无误杀 PID 探测策略接口。"""

    def is_pid_alive(self, pid: int) -> bool: ...

    def protect_directory(self, directory: Path) -> None: ...

    def write_protected_temp(self, temp_path: Path, payload: bytes) -> None: ...

    def verify_protected_file(self, file_path: Path) -> os.stat_result: ...


class PosixSecurityBackend:
    """POSIX（Linux / macOS）基于 `0700` / `0600`、`lstat` 防软链与 `os.kill(pid, 0)` 的安全后端。"""

    def __init__(
        self,
        *,
        chmod_fn: Callable[[Path | str, int], None] = os.chmod,
        lstat_fn: Callable[[Path | str], os.stat_result] = os.lstat,
        kill_fn: Callable[[int, int], None] | None = None,
        open_fn: Callable[[str, int, int], int] = os.open,
    ) -> None:
        self._chmod = chmod_fn
        self._lstat = lstat_fn
        self._kill = getattr(os, "kill") if kill_fn is None else kill_fn
        self._open = open_fn

    def is_pid_alive(self, pid: int) -> bool:
        if pid <= 0:
            return False
        try:
            self._kill(pid, 0)
            return True
        except PermissionError:
            return True
        except OSError:
            return False

    def protect_directory(self, directory: Path) -> None:
        missing: list[Path] = []
        cursor = directory
        while not cursor.exists():
            missing.append(cursor)
            parent = cursor.parent
            if parent == cursor:
                break
            cursor = parent
        directory.mkdir(parents=True, exist_ok=True)
        targets = list(reversed(missing))
        if directory not in targets:
            targets.append(directory)
        for item in targets:
            self._chmod(item, 0o700)

    def write_protected_temp(self, temp_path: Path, payload: bytes) -> None:
        fd = self._open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._chmod(temp_path, 0o600)

    def verify_protected_file(self, file_path: Path) -> os.stat_result:
        st = self._lstat(file_path)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("credential file must not be a symbolic link")
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CREDENTIAL_FILE_BYTES:
            raise PermissionError("credential file must be a regular file <= 65536 bytes")
        if (st.st_mode & 0o077) != 0:
            raise PermissionError("credential file mode is too permissive (expected 0600)")
        return st


def _bind_win32_dlls(kernel32: Any, advapi32: Any) -> tuple[Any, Any]:
    """为 64 位 Windows Win32 API 显式绑定句柄与指针签名，防止 32 位截断与内存泄漏。"""

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_uint,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    return kernel32, advapi32


def _load_native_win32_dlls() -> tuple[Any, Any]:
    win_dll = getattr(ctypes, "WinDLL")
    k32 = win_dll("kernel32", use_last_error=True)
    adv = win_dll("advapi32", use_last_error=True)
    return _bind_win32_dlls(k32, adv)


class WindowsSecurityBackend:
    """Windows 纯 SID `advapi32`/`icacls *SID` 权限保护与 `OpenProcess` 零误杀探测后端。"""

    def __init__(
        self,
        *,
        kernel32: Any = None,
        advapi32: Any = None,
        get_last_error: Callable[[], int] | None = None,
        run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
        lstat_fn: Callable[[Path | str], os.stat_result] = os.lstat,
        icacls_path: str | None = None,
        read_sid_at: Callable[[int], str] | None = None,
        parse_dacl_sids: Callable[[int], set[str]] | None = None,
    ) -> None:
        if kernel32 is None or advapi32 is None:
            k32, adv = _load_native_win32_dlls()
        else:
            k32, adv = kernel32, advapi32
        self._k32 = k32
        self._adv = adv
        self._get_last_error = ctypes.get_last_error if get_last_error is None else get_last_error
        self._run_cmd = run_cmd
        self._lstat = lstat_fn
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        self._icacls = icacls_path or str(Path(sys_root) / "System32" / "icacls.exe")
        self._read_sid_at = self._convert_sid_ptr if read_sid_at is None else read_sid_at
        self._parse_dacl_sids = self._extract_dacl_allowed_sids if parse_dacl_sids is None else parse_dacl_sids

    def _convert_sid_ptr(self, sid_addr: int) -> str:
        str_ptr = ctypes.c_void_p()
        if not self._adv.ConvertSidToStringSidW(ctypes.c_void_p(sid_addr), ctypes.byref(str_ptr)):
            raise PermissionError("ConvertSidToStringSidW failed")
        try:
            return ctypes.wstring_at(str_ptr.value)
        finally:
            self._k32.LocalFree(str_ptr)

    def current_user_sid(self) -> str:
        token_handle = wintypes.HANDLE()
        if not self._adv.OpenProcessToken(
            self._k32.GetCurrentProcess(),
            _TOKEN_QUERY,
            ctypes.byref(token_handle),
        ):
            raise PermissionError("OpenProcessToken failed")
        try:
            needed = wintypes.DWORD()
            self._adv.GetTokenInformation(token_handle, _TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                raise PermissionError("GetTokenInformation returned empty buffer length")
            buf = ctypes.create_string_buffer(needed.value)
            if not self._adv.GetTokenInformation(
                token_handle,
                _TOKEN_USER_CLASS,
                buf,
                needed.value,
                ctypes.byref(needed),
            ):
                raise PermissionError("GetTokenInformation failed")
            sid_ptr = _SidAndAttributes.from_buffer(buf).Sid
            if not sid_ptr:
                raise PermissionError("TokenUser SID pointer is null")
            return self._read_sid_at(int(sid_ptr))
        finally:
            self._k32.CloseHandle(token_handle)

    def _extract_dacl_allowed_sids(self, dacl_addr: int) -> set[str]:
        acl = _AclHeader.from_address(dacl_addr)
        sids: set[str] = set()
        for idx in range(acl.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not self._adv.GetAce(ctypes.c_void_p(dacl_addr), idx, ctypes.byref(ace_ptr)):
                raise PermissionError("GetAce failed while inspecting DACL")
            ace_addr = int(ace_ptr.value or 0)
            hdr = _AceHeader.from_address(ace_addr)
            if hdr.AceType == _ACCESS_ALLOWED_ACE_TYPE:
                sids.add(self._read_sid_at(ace_addr + 8))
        return sids

    def get_dacl_allowed_sids(self, target: Path) -> set[str]:
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        rc = self._adv.GetNamedSecurityInfoW(
            str(target),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(dacl_ptr),
            None,
            ctypes.byref(sd_ptr),
        )
        if rc != 0:
            raise PermissionError(f"GetNamedSecurityInfoW failed with error {rc}")
        try:
            dacl_addr = int(dacl_ptr.value or 0)
            if dacl_addr == 0:
                raise PermissionError("credential target has an unrestricted NULL DACL")
            return self._parse_dacl_sids(dacl_addr)
        finally:
            if sd_ptr.value:
                self._k32.LocalFree(sd_ptr)

    def _apply_icacls(self, target: Path, *, is_dir: bool) -> None:
        me_sid = self.current_user_sid()
        allowed = {me_sid, *WINDOWS_SYSTEM_SIDS}
        existing = self.get_dacl_allowed_sids(target)
        extra_sids = sorted(existing - allowed)
        perm_suffix = ":(OI)(CI)F" if is_dir else ":F"
        cmd = [
            self._icacls,
            str(target),
            "/inheritance:r",
            "/grant:r",
            f"*{me_sid}{perm_suffix}",
            f"*S-1-5-18{perm_suffix}",
            f"*S-1-5-32-544{perm_suffix}",
        ]
        if extra_sids:
            cmd.append("/remove:g")
            cmd.extend(f"*{sid}" for sid in extra_sids)
        proc = self._run_cmd(cmd, capture_output=True, check=False)
        if proc.returncode != 0:
            raise PermissionError("icacls failed to restrict credential permissions")

    def is_pid_alive(self, pid: int) -> bool:
        if pid <= 0:
            return False
        handle = self._k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return self._get_last_error() == _ERROR_ACCESS_DENIED
        try:
            exit_code = wintypes.DWORD()
            ok = bool(self._k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)))
            return ok and exit_code.value == _STILL_ACTIVE
        finally:
            self._k32.CloseHandle(handle)

    def protect_directory(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        self._apply_icacls(directory, is_dir=True)

    def write_protected_temp(self, temp_path: Path, payload: bytes) -> None:
        fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._apply_icacls(temp_path, is_dir=False)

    def verify_protected_file(self, file_path: Path) -> os.stat_result:
        st = self._lstat(file_path)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("credential file must not be a symbolic link")
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CREDENTIAL_FILE_BYTES:
            raise PermissionError("credential file must be a regular file <= 65536 bytes")
        me_sid = self.current_user_sid()
        allowed = {me_sid, *WINDOWS_SYSTEM_SIDS}
        actual_sids = self.get_dacl_allowed_sids(file_path)
        disallowed = actual_sids - allowed
        if disallowed:
            raise PermissionError("credential file DACL permits unauthorized SIDs")
        return st


def build_default_security_backend(*, os_name: str | None = None) -> SecurityBackend:
    """按运行平台返回默认受保护安全后端。"""

    platform_name = os.name if os_name is None else os_name
    if platform_name == "nt":
        return WindowsSecurityBackend()
    return PosixSecurityBackend()


def protected_read_text(file_path: Path, backend: SecurityBackend) -> tuple[str, os.stat_result]:
    """在校验符号链接、大小与独占权限后读取 UTF-8 凭据文本。"""

    st = backend.verify_protected_file(file_path)
    text = file_path.read_text(encoding="utf-8")
    return text, st


def protected_write_json(file_path: Path, payload: Mapping[str, Any], backend: SecurityBackend) -> None:
    """收紧目录与随机临时文件权限后，通过 `os.replace` 原子写入受保护 JSON。"""

    directory = file_path.parent
    backend.protect_directory(directory)
    temp_path = directory / f".{file_path.name}.{uuid.uuid4().hex}.tmp"
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    try:
        backend.write_protected_temp(temp_path, encoded)
        os.replace(temp_path, file_path)
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_lock_metadata(lock_path: Path) -> tuple[int, float]:
    """读取锁文件内的 `(pid, created_at)`；损坏时以文件 `st_mtime` 兜底。"""

    st = lock_path.stat()
    raw = lock_path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw)
    except ValueError:
        return -1, float(st.st_mtime)
    if not isinstance(parsed, Mapping):
        return -1, float(st.st_mtime)
    raw_pid = parsed.get("pid")
    pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else -1
    raw_created = parsed.get("created_at")
    created_at = (
        float(raw_created)
        if isinstance(raw_created, (int, float)) and not isinstance(raw_created, bool)
        else float(st.st_mtime)
    )
    return pid, created_at


@contextmanager
def acquire_credential_lock(
    lock_path: Path,
    backend: SecurityBackend,
    *,
    wait_timeout: float = STDIO_LOCK_WAIT_TIMEOUT,
    sleep_fn: Callable[[float], None] = time.sleep,
    wall_clock: Callable[[], float] = time.time,
    monotonic_clock: Callable[[], float] = time.monotonic,
    getpid_fn: Callable[[], int] = os.getpid,
) -> Iterator[None]:
    """获取跨进程原子文件锁，支持 `(age >= 1s 且死 PID) OR (age >= 30s)` 快速孤儿锁回收。"""

    backend.protect_directory(lock_path.parent)
    deadline = monotonic_clock() + max(0.1, wait_timeout)

    while True:
        try:
            fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                meta = json.dumps({"pid": getpid_fn(), "created_at": wall_clock()}).encode("utf-8")
                os.write(fd, meta)
            finally:
                os.close(fd)
            break
        except FileExistsError:
            try:
                pid, created_at = _read_lock_metadata(lock_path)
            except FileNotFoundError:
                continue
            age = max(0.0, wall_clock() - created_at)
            if (age >= LOCK_ORPHAN_DEAD_PID_AGE and not backend.is_pid_alive(pid)) or age >= LOCK_ORPHAN_HARD_AGE:
                try:
                    lock_path.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            if monotonic_clock() >= deadline:
                raise TimeoutError("timed out waiting for MCP credential lock")
            sleep_fn(0.05)

    try:
        yield
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _decode_json_bytes(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}
    return dict(val) if isinstance(val, Mapping) else {}


def post_oauth_form(
    base_url: str,
    path: str,
    form_fields: Mapping[str, str],
    *,
    transport: Transport,
    timeout: float,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """以标准 `application/x-www-form-urlencoded` 发送 OAuth 端点请求并解析响应字典。"""

    payload = urlencode(form_fields).encode("utf-8")
    req = Request(
        f"{base_url}{path}",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": OAUTH_USER_AGENT,
        },
    )
    status, headers, raw_bytes = transport(req, timeout)
    return status, dict(headers), _decode_json_bytes(raw_bytes)


def fetch_cli_auth_status(
    base_url: str,
    token: str,
    *,
    transport: Transport,
    timeout: float,
) -> tuple[int, dict[str, Any]]:
    """调用零计费 `GET /v1/cli/auth/status` 核验令牌有效性并返回解包字典。"""

    req = Request(
        f"{base_url}/v1/cli/auth/status",
        method="GET",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": OAUTH_USER_AGENT,
        },
    )
    status, _, raw_bytes = transport(req, timeout)
    return status, _decode_json_bytes(raw_bytes)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class CredentialProvider:
    """长驻 `stdio` 进程的动态凭据解析器：支持 `mtime` 热感知、跨进程双检锁刷新与终态负缓存。"""

    def __init__(
        self,
        config: McpConfig,
        *,
        transport: Transport | None = None,
        backend: SecurityBackend | None = None,
        now_fn: Callable[[], datetime] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        wall_clock: Callable[[], float] = time.time,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._transport = default_transport if transport is None else transport
        self._backend = build_default_security_backend() if backend is None else backend
        self._now_fn = (lambda: datetime.now(timezone.utc)) if now_fn is None else now_fn
        self._sleep_fn = sleep_fn
        self._wall_clock = wall_clock
        self._monotonic_clock = monotonic_clock
        self._thread_lock = threading.Lock()
        self._cached_login: tuple[int, LoginRecord] | None = None
        self._terminal_failure_key: tuple[int, str] | None = None

        if config.credential_dir and config.lock_path:
            self._credential_dir = Path(config.credential_dir)
            self._lock_path = Path(config.lock_path)
        else:
            self._credential_dir, self._lock_path = resolve_credential_paths()

    @property
    def login_file(self) -> Path:
        return self._credential_dir / "login.json"

    @property
    def lock_path(self) -> Path:
        return self._lock_path

    def _fail_or_degrade(self, err: CredentialStateError, *, auth_required: bool) -> ResolvedRequestAuth:
        if not auth_required:
            return ResolvedRequestAuth(token="", mode="anonymous", source="none")
        raise err

    def _read_api_key_file(self, raw_path: str, source_label: str) -> str:
        try:
            content, _ = protected_read_text(Path(raw_path), self._backend)
            return validate_api_key_token(content)
        except (OSError, ValueError) as exc:
            raise CredentialStateError(
                "invalid_credential_file",
                f"Protected API key file from {source_label} is unreadable or insecure: {exc}",
                status=401,
            ) from exc

    def _load_login_record_unlocked(self) -> tuple[int, LoginRecord] | None:
        path = self.login_file
        if not os.path.lexists(path):
            self._cached_login = None
            return None
        try:
            st = self._backend.verify_protected_file(path)
        except OSError as exc:
            self._cached_login = None
            raise CredentialStateError(
                "invalid_credential_file",
                f"Local MCP credential file has insecure permissions or invalid type: {exc}",
                status=401,
            ) from exc

        cached = self._cached_login
        if cached is not None and cached[0] == st.st_mtime_ns:
            return cached

        try:
            raw_obj = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw_obj, Mapping):
                raise ValueError("login.json root must be a JSON object")
            record = LoginRecord.from_mapping(raw_obj)
        except (OSError, ValueError) as exc:
            self._cached_login = None
            raise CredentialStateError(
                "invalid_credential_file",
                f"Local MCP credential file is corrupted: {exc}",
                status=401,
            ) from exc

        self._cached_login = (st.st_mtime_ns, record)
        return self._cached_login

    def _needs_oauth_refresh(self, record: LoginRecord, *, force_failed_token: str | None = None) -> bool:
        if force_failed_token is not None and record.access_token == force_failed_token:
            return True
        expires_dt = parse_iso_utc(record.expires_at)
        if expires_dt is None:
            return True
        return expires_dt <= self._now_fn() + timedelta(seconds=REFRESH_SKEW_SECONDS)

    def _refresh_oauth_locked(
        self,
        *,
        auth_required: bool,
        force_failed_token: str | None = None,
    ) -> ResolvedRequestAuth:
        refresh_timeout = min(self._config.timeout, MAX_REFRESH_HTTP_TIMEOUT)
        try:
            with acquire_credential_lock(
                self._lock_path,
                self._backend,
                wait_timeout=STDIO_LOCK_WAIT_TIMEOUT,
                sleep_fn=self._sleep_fn,
                wall_clock=self._wall_clock,
                monotonic_clock=self._monotonic_clock,
            ):
                # 加锁后执行 Double-Check 重读磁盘最新凭据，若兄弟进程已刷新则零网络复用
                self._cached_login = None
                loaded = self._load_login_record_unlocked()
                if loaded is None:
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "missing_api_key",
                            "No SparkData login or SPARKDATA_API_KEY configured.",
                            status=401,
                        ),
                        auth_required=auth_required,
                    )
                mtime_ns, disk_rec = loaded
                if disk_rec.origin != self._config.base_url:
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "auth_origin_mismatch",
                            f"Active login belongs to {disk_rec.origin}, but SPARKDATA_BASE_URL is {self._config.base_url}.",
                            status=401,
                        ),
                        auth_required=auth_required,
                    )
                if disk_rec.mode == "api-key":
                    token = (
                        self._read_api_key_file(disk_rec.api_key_file, "active_login")
                        if disk_rec.api_key_file
                        else validate_api_key_token(disk_rec.api_key or "")
                    )
                    return ResolvedRequestAuth(token=token, mode="api-key", source="active_login")

                if not self._needs_oauth_refresh(disk_rec, force_failed_token=force_failed_token):
                    return ResolvedRequestAuth(
                        token=disk_rec.access_token or "",
                        mode="oauth",
                        source="active_login",
                    )

                refresh_tok = disk_rec.refresh_token or ""
                neg_key = (mtime_ns, _hash_token(refresh_tok))
                if self._terminal_failure_key == neg_key:
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "oauth_session_expired",
                            "Local website OAuth authorization has expired or been revoked.",
                            status=401,
                        ),
                        auth_required=auth_required,
                    )

                try:
                    status, _, body = post_oauth_form(
                        disk_rec.origin,
                        "/v1/oauth/token",
                        {
                            "grant_type": REFRESH_GRANT_TYPE,
                            "client_id": disk_rec.client_id or PRIMARY_CLIENT_ID,
                            "refresh_token": refresh_tok,
                        },
                        transport=self._transport,
                        timeout=refresh_timeout,
                    )
                except NetworkError as exc:
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "upstream_unavailable",
                            f"Temporary network failure while refreshing OAuth session: {exc.message}",
                            status=503,
                        ),
                        auth_required=auth_required,
                    )

                if 200 <= status < 300:
                    new_access = body.get("access_token")
                    new_refresh = body.get("refresh_token")
                    expires_in = body.get("expires_in")
                    if (
                        not isinstance(new_access, str)
                        or not new_access
                        or not isinstance(new_refresh, str)
                        or not new_refresh
                        or isinstance(expires_in, bool)
                        or not isinstance(expires_in, (int, float))
                        or expires_in <= 0
                    ):
                        return self._fail_or_degrade(
                            CredentialStateError(
                                "upstream_unavailable",
                                "OAuth token endpoint returned an incomplete refresh payload.",
                                status=503,
                            ),
                            auth_required=auth_required,
                        )
                    new_expires = format_iso_utc(self._now_fn() + timedelta(seconds=float(expires_in)))
                    updated = LoginRecord(
                        mode="oauth",
                        origin=disk_rec.origin,
                        client_id=disk_rec.client_id or PRIMARY_CLIENT_ID,
                        access_token=new_access,
                        refresh_token=new_refresh,
                        expires_at=new_expires,
                        tenant_id=disk_rec.tenant_id,
                    )
                    protected_write_json(self.login_file, updated.to_dict(), self._backend)
                    new_st = self._backend.verify_protected_file(self.login_file)
                    self._cached_login = (new_st.st_mtime_ns, updated)
                    self._terminal_failure_key = None
                    return ResolvedRequestAuth(token=new_access, mode="oauth", source="active_login")

                oauth_err = str(body.get("error") or "")
                if status == 400 and oauth_err in TERMINAL_OAUTH_ERRORS:
                    self._terminal_failure_key = neg_key
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "oauth_session_expired",
                            f"OAuth session refresh rejected ({oauth_err}); please run sparkdata-mcp login again.",
                            status=401,
                        ),
                        auth_required=auth_required,
                    )

                if status == 429:
                    return self._fail_or_degrade(
                        CredentialStateError(
                            "rate_limited",
                            "OAuth token refresh is temporarily rate limited; please retry shortly.",
                            status=429,
                        ),
                        auth_required=auth_required,
                    )

                return self._fail_or_degrade(
                    CredentialStateError(
                        "upstream_unavailable",
                        f"OAuth refresh temporarily unavailable (HTTP {status}).",
                        status=503,
                    ),
                    auth_required=auth_required,
                )
        except TimeoutError as exc:
            return self._fail_or_degrade(
                CredentialStateError(
                    "upstream_unavailable",
                    str(exc),
                    status=503,
                ),
                auth_required=auth_required,
            )

    def resolve_for_request(self, *, auth_required: bool) -> ResolvedRequestAuth:
        """按优先级链解析当次请求应使用的认证上下文。"""

        if self._config.api_key:
            try:
                tok = validate_api_key_token(self._config.api_key)
                return ResolvedRequestAuth(token=tok, mode="api-key", source="SPARKDATA_API_KEY")
            except ValueError as exc:
                return self._fail_or_degrade(
                    CredentialStateError("invalid_credential_file", str(exc), status=401),
                    auth_required=auth_required,
                )

        if self._config.api_key_file:
            try:
                tok = self._read_api_key_file(self._config.api_key_file, "SPARKDATA_API_KEY_FILE")
                return ResolvedRequestAuth(token=tok, mode="api-key", source="SPARKDATA_API_KEY_FILE")
            except CredentialStateError as err:
                return self._fail_or_degrade(err, auth_required=auth_required)

        with self._thread_lock:
            try:
                loaded = self._load_login_record_unlocked()
            except CredentialStateError as err:
                return self._fail_or_degrade(err, auth_required=auth_required)

            if loaded is None:
                return self._fail_or_degrade(
                    CredentialStateError(
                        "missing_api_key",
                        "Authentication is required: run 'sparkdata-mcp login' or set SPARKDATA_API_KEY.",
                        status=401,
                    ),
                    auth_required=auth_required,
                )

            mtime_ns, record = loaded
            if record.origin != self._config.base_url:
                return self._fail_or_degrade(
                    CredentialStateError(
                        "auth_origin_mismatch",
                        f"Active login belongs to {record.origin}, not {self._config.base_url}.",
                        status=401,
                    ),
                    auth_required=auth_required,
                )

            if record.mode == "api-key":
                try:
                    tok = (
                        self._read_api_key_file(record.api_key_file, "active_login")
                        if record.api_key_file
                        else validate_api_key_token(record.api_key or "")
                    )
                    return ResolvedRequestAuth(token=tok, mode="api-key", source="active_login")
                except (CredentialStateError, ValueError) as exc:
                    err_obj = (
                        exc
                        if isinstance(exc, CredentialStateError)
                        else CredentialStateError("invalid_credential_file", str(exc), status=401)
                    )
                    return self._fail_or_degrade(err_obj, auth_required=auth_required)

            if not self._needs_oauth_refresh(record):
                return ResolvedRequestAuth(
                    token=record.access_token or "",
                    mode="oauth",
                    source="active_login",
                )

            neg_key = (mtime_ns, _hash_token(record.refresh_token or ""))
            if self._terminal_failure_key == neg_key:
                return self._fail_or_degrade(
                    CredentialStateError(
                        "oauth_session_expired",
                        "Local website OAuth authorization has expired or been revoked.",
                        status=401,
                    ),
                    auth_required=auth_required,
                )

            return self._refresh_oauth_locked(auth_required=auth_required)

    def refresh_after_unauthorized(self, *, failed_token: str, auth_required: bool) -> ResolvedRequestAuth:
        """业务请求首次收到 HTTP `401` 时触发跨进程双检锁安全刷新。"""

        with self._thread_lock:
            return self._refresh_oauth_locked(
                auth_required=auth_required,
                force_failed_token=failed_token,
            )


def inspect_auth_status(
    *,
    environ: Mapping[str, str] | None = None,
    explicit_base_url: str | None = None,
    backend: SecurityBackend | None = None,
    now_fn: Callable[[], datetime] | None = None,
    os_name: str | None = None,
) -> AuthStatusInspection:
    """离线诊断当前凭据优先级链状态（供 `--check` 与 `auth status` 共用，零秘密回显）。"""

    env = os.environ if environ is None else environ
    sec_backend = build_default_security_backend(os_name=os_name) if backend is None else backend
    clock_now = (lambda: datetime.now(timezone.utc)) if now_fn is None else now_fn

    raw_explicit = explicit_base_url if explicit_base_url is not None else env.get("SPARKDATA_BASE_URL", "").strip()
    validated_explicit = validate_base_url(raw_explicit) if raw_explicit else None
    default_origin = validated_explicit or DEFAULT_BASE_URL

    env_key = env.get("SPARKDATA_API_KEY", "").strip()
    if env_key:
        try:
            validate_api_key_token(env_key)
            return AuthStatusInspection(
                state="configured",
                mode="api-key",
                source="SPARKDATA_API_KEY",
                origin=default_origin,
            )
        except ValueError as exc:
            return AuthStatusInspection(
                state="invalid_credential_file",
                mode="api-key",
                source="SPARKDATA_API_KEY",
                origin=default_origin,
                error_message=str(exc),
            )

    env_key_file = env.get("SPARKDATA_API_KEY_FILE", "").strip()
    if env_key_file:
        try:
            content, _ = protected_read_text(Path(env_key_file), sec_backend)
            validate_api_key_token(content)
            return AuthStatusInspection(
                state="configured",
                mode="api-key",
                source="SPARKDATA_API_KEY_FILE",
                origin=default_origin,
            )
        except (OSError, ValueError) as exc:
            return AuthStatusInspection(
                state="invalid_credential_file",
                mode="api-key",
                source="SPARKDATA_API_KEY_FILE",
                origin=default_origin,
                error_message=str(exc),
            )

    cred_dir, _ = resolve_credential_paths(env, os_name=os_name)
    login_file = cred_dir / "login.json"
    if not os.path.lexists(login_file):
        return AuthStatusInspection(
            state="missing",
            mode="anonymous",
            source="none",
            origin=default_origin,
        )

    try:
        raw_text, _ = protected_read_text(login_file, sec_backend)
        parsed = json.loads(raw_text)
        if not isinstance(parsed, Mapping):
            raise ValueError("login.json root must be a JSON object")
        record = LoginRecord.from_mapping(parsed)
    except (OSError, ValueError) as exc:
        return AuthStatusInspection(
            state="invalid_credential_file",
            mode="anonymous",
            source="active_login",
            origin=default_origin,
            error_message=str(exc),
        )

    effective_origin = validated_explicit or record.origin
    if validated_explicit is not None and validated_explicit != record.origin:
        return AuthStatusInspection(
            state="origin_mismatch",
            mode=record.mode,
            source="active_login",
            origin=effective_origin,
            expires_at=record.expires_at,
            error_message=f"AUTH_ORIGIN_MISMATCH: login origin {record.origin} != {validated_explicit}",
        )

    if record.mode == "api-key" and record.api_key_file:
        try:
            content, _ = protected_read_text(Path(record.api_key_file), sec_backend)
            validate_api_key_token(content)
        except (OSError, ValueError) as exc:
            return AuthStatusInspection(
                state="invalid_credential_file",
                mode="api-key",
                source="active_login",
                origin=effective_origin,
                error_message=str(exc),
            )

    if record.mode == "oauth":
        exp_dt = parse_iso_utc(record.expires_at)
        if exp_dt is None or exp_dt <= clock_now():
            return AuthStatusInspection(
                state="expired",
                mode="oauth",
                source="active_login",
                origin=effective_origin,
                expires_at=record.expires_at,
            )

    return AuthStatusInspection(
        state="configured",
        mode=record.mode,
        source="active_login",
        origin=effective_origin,
        expires_at=record.expires_at,
    )


def is_desktop_environment(
    environ: Mapping[str, str],
    *,
    is_tty: bool,
    sys_platform: str | None = None,
) -> bool:
    """检测当前终端是否具备自动拉起本地图形浏览器的条件。"""

    if not is_tty:
        return False
    for remote_flag in ("CI", "SSH_CONNECTION", "SSH_TTY", "container"):
        if environ.get(remote_flag, "").strip():
            return False
    plat = sys.platform if sys_platform is None else sys_platform
    if plat.startswith("win"):
        return environ.get("SESSIONNAME", "Console") != "Services"
    if plat == "darwin":
        return True
    return bool(environ.get("DISPLAY", "").strip() or environ.get("WAYLAND_DISPLAY", "").strip())


def _verify_token_identity(
    base_url: str,
    token: str,
    *,
    transport: Transport,
    timeout: float,
) -> dict[str, Any]:
    try:
        status, payload = fetch_cli_auth_status(base_url, token, transport=transport, timeout=timeout)
    except NetworkError as exc:
        raise CliCommandError(6, f"network error verifying credentials at {base_url}: {exc.message}") from exc

    if status >= 500 or status == 429:
        raise CliCommandError(6, f"credential verification service at {base_url} returned HTTP {status}")
    if not (200 <= status < 300):
        raise CliCommandError(3, "credential verification failed; check your account or run login again")
    identity = payload.get("data")
    if not isinstance(identity, Mapping) or not isinstance(identity.get("tenant_id"), str) or not identity["tenant_id"]:
        raise CliCommandError(6, "credential verification returned an unexpected identity payload")
    return dict(identity)


def _revoke_oauth_grant(
    base_url: str,
    client_id: str,
    token: str,
    *,
    transport: Transport,
    timeout: float,
) -> bool:
    try:
        status, _, _ = post_oauth_form(
            base_url,
            "/v1/oauth/revoke",
            {"client_id": client_id, "token": token},
            transport=transport,
            timeout=min(timeout, MAX_REFRESH_HTTP_TIMEOUT),
        )
    except NetworkError:
        return False
    return 200 <= status < 300


def run_login_command(
    *,
    mode: str = "oauth",
    no_browser: bool = False,
    tenant_id: str | None = None,
    api_key_file: str | None = None,
    api_key_stdin: bool = False,
    explicit_base_url: str | None = None,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    backend: SecurityBackend | None = None,
    timeout: float = 20.0,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    err_stream: TextIO | None = None,
    open_browser: Callable[[str], bool] | None = None,
    prompt_secret: Callable[[str], str] = getpass.getpass,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], datetime] | None = None,
    monotonic_clock: Callable[[], float] = time.monotonic,
    os_name: str | None = None,
) -> int:
    """执行 `sparkdata-mcp login`（官网 OAuth 设备流或受保护 API Key 模式）。"""

    env = os.environ if environ is None else environ
    stdin = sys.stdin if in_stream is None else in_stream
    stdout = sys.stdout if out_stream is None else out_stream
    stderr = sys.stderr if err_stream is None else err_stream
    http_transport = default_transport if transport is None else transport
    sec_backend = build_default_security_backend(os_name=os_name) if backend is None else backend
    browser_fn = (lambda url: webbrowser.open(url, new=2)) if open_browser is None else open_browser
    clock_now = (lambda: datetime.now(timezone.utc)) if now_fn is None else now_fn

    # 1. 前置参数防呆（发任何网络请求前即拦截，退出码 2）
    if api_key_file is not None and api_key_stdin:
        raise CliCommandError(2, "--api-key-file and --api-key-stdin are mutually exclusive")
    if mode == "oauth" and (api_key_file is not None or api_key_stdin):
        raise CliCommandError(2, "--api-key-file / --api-key-stdin cannot be used with --mode oauth")
    if mode == "api-key" and (no_browser or tenant_id is not None):
        raise CliCommandError(2, "--no-browser / --tenant-id cannot be used with --mode api-key")

    normalized_tenant: str | None = None
    if tenant_id is not None:
        try:
            normalized_tenant = normalize_tenant_id(tenant_id)
        except ValueError as exc:
            raise CliCommandError(2, str(exc)) from exc

    raw_base = explicit_base_url if explicit_base_url is not None else env.get("SPARKDATA_BASE_URL", DEFAULT_BASE_URL)
    try:
        base_url = validate_base_url(raw_base if raw_base.strip() else DEFAULT_BASE_URL)
    except ValueError as exc:
        raise CliCommandError(2, str(exc)) from exc

    cred_dir, lock_path = resolve_credential_paths(env, os_name=os_name)
    login_file = cred_dir / "login.json"

    if mode == "api-key":
        persisted_file: str | None = None
        if api_key_file is not None:
            resolved = Path(api_key_file).resolve()
            try:
                raw_key, _ = protected_read_text(resolved, sec_backend)
            except OSError as exc:
                raise CliCommandError(2, f"cannot read protected --api-key-file: {exc}") from exc
            persisted_file = str(resolved)
        elif api_key_stdin:
            raw_key = stdin.read(MAX_API_KEY_CHARS + 1)
        elif env.get("SPARKDATA_API_KEY", "").strip():
            raw_key = env["SPARKDATA_API_KEY"]
        elif env.get("SPARKDATA_API_KEY_FILE", "").strip():
            resolved = Path(env["SPARKDATA_API_KEY_FILE"].strip()).resolve()
            try:
                raw_key, _ = protected_read_text(resolved, sec_backend)
            except OSError as exc:
                raise CliCommandError(2, f"cannot read protected SPARKDATA_API_KEY_FILE: {exc}") from exc
            persisted_file = str(resolved)
        else:
            if not stdin.isatty():
                raise CliCommandError(
                    2,
                    "non-interactive terminal requires --api-key-file, --api-key-stdin, or SPARKDATA_API_KEY",
                )
            raw_key = prompt_secret("SparkData API key: ")

        try:
            token = validate_api_key_token(raw_key)
        except ValueError as exc:
            raise CliCommandError(2, str(exc)) from exc

        identity = _verify_token_identity(base_url, token, transport=http_transport, timeout=timeout)
        verified_tenant = str(identity["tenant_id"])
        record = LoginRecord(
            mode="api-key",
            origin=base_url,
            api_key=None if persisted_file else token,
            api_key_file=persisted_file,
            tenant_id=verified_tenant,
        )
        with acquire_credential_lock(lock_path, sec_backend, wait_timeout=CLI_LOCK_WAIT_TIMEOUT, sleep_fn=sleep_fn):
            protected_write_json(login_file, record.to_dict(), sec_backend)

        stdout.write(
            json.dumps(
                {
                    "state": "authenticated",
                    "mode": "api-key",
                    "origin": base_url,
                    "tenant_id": verified_tenant,
                    "persisted": True,
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        return 0

    # 2. OAuth 官网跳转设备授权流（优先 client_id=sparkdata-mcp，遇 400 invalid_client 自动回退 sparkdata-cli）
    negotiated_client_id = PRIMARY_CLIENT_ID
    try:
        dev_status, _, dev_body = post_oauth_form(
            base_url,
            "/v1/oauth/device/code",
            {"client_id": PRIMARY_CLIENT_ID, "scope": OAUTH_SCOPE},
            transport=http_transport,
            timeout=timeout,
        )
        if dev_status == 400 and dev_body.get("error") == "invalid_client":
            negotiated_client_id = FALLBACK_CLIENT_ID
            dev_status, _, dev_body = post_oauth_form(
                base_url,
                "/v1/oauth/device/code",
                {"client_id": FALLBACK_CLIENT_ID, "scope": OAUTH_SCOPE},
                transport=http_transport,
                timeout=timeout,
            )
    except NetworkError as exc:
        raise CliCommandError(6, f"cannot reach OAuth endpoint at {base_url}: {exc.message}") from exc

    if dev_status >= 500 or dev_status == 429:
        raise CliCommandError(6, f"OAuth device endpoint at {base_url} returned HTTP {dev_status}")
    if not (200 <= dev_status < 300):
        err_code = str(dev_body.get("error") or f"http_{dev_status}")
        raise CliCommandError(3, f"OAuth device authorization rejected ({err_code})")

    device_code = dev_body.get("device_code")
    user_code = dev_body.get("user_code")
    raw_complete_uri = dev_body.get("verification_uri_complete")
    raw_base_uri = dev_body.get("verification_uri")
    if not isinstance(device_code, str) or not device_code or not isinstance(user_code, str) or not user_code:
        raise CliCommandError(6, "OAuth device endpoint returned an incomplete payload")

    candidate_uri = (
        raw_complete_uri
        if isinstance(raw_complete_uri, str) and raw_complete_uri.strip()
        else f"{raw_base_uri}?user_code={user_code}"
        if isinstance(raw_base_uri, str) and raw_base_uri.strip()
        else ""
    )
    try:
        verify_url = verify_same_origin_url(candidate_uri, base_url)
    except ValueError as exc:
        raise CliCommandError(2, str(exc)) from exc

    raw_expires = dev_body.get("expires_in", 600)
    expires_in = (
        int(raw_expires)
        if isinstance(raw_expires, (int, float)) and not isinstance(raw_expires, bool) and raw_expires > 0
        else 600
    )
    raw_interval = dev_body.get("interval", 5)
    interval = (
        max(1.0, float(raw_interval))
        if isinstance(raw_interval, (int, float)) and not isinstance(raw_interval, bool)
        else 5.0
    )

    stderr.write(f"Open this URL to sign in on SparkData: {verify_url}\n")
    stderr.write(f"Confirm code: {user_code} (expires in {expires_in}s; press Ctrl+C to cancel)\n")
    if negotiated_client_id == FALLBACK_CLIENT_ID:
        stderr.write(
            "Note: Website consent screen will display 'SparkData CLI'; "
            "verify the 8-character code above matches and approve.\n"
        )
        stderr.write(
            "If the website stays on the account page after sign-in without redirecting automatically, "
            "click or open the authorization URL above once more to complete approval.\n"
        )

    opened = False
    if not no_browser and is_desktop_environment(env, is_tty=stdin.isatty()):
        try:
            opened = bool(browser_fn(verify_url))
        except Exception:
            opened = False
    if not opened:
        stderr.write("Open the authorization URL above in any browser to approve this session.\n")

    deadline = monotonic_clock() + float(expires_in)
    access_token = ""
    refresh_token = ""
    token_expires_in = 900.0

    while True:
        if monotonic_clock() >= deadline:
            raise CliCommandError(3, "OAuth device authorization timed out before approval")
        try:
            sleep_fn(interval)
        except KeyboardInterrupt:
            stderr.write("Login cancelled by user.\n")
            return 130

        try:
            tok_status, _, tok_body = post_oauth_form(
                base_url,
                "/v1/oauth/token",
                {
                    "grant_type": DEVICE_GRANT_TYPE,
                    "client_id": negotiated_client_id,
                    "device_code": device_code,
                },
                transport=http_transport,
                timeout=timeout,
            )
        except NetworkError as exc:
            raise CliCommandError(6, f"network error polling OAuth token: {exc.message}") from exc

        if 200 <= tok_status < 300:
            raw_acc = tok_body.get("access_token")
            raw_ref = tok_body.get("refresh_token")
            raw_exp = tok_body.get("expires_in", 900)
            if (
                not isinstance(raw_acc, str)
                or not raw_acc
                or not isinstance(raw_ref, str)
                or not raw_ref
                or isinstance(raw_exp, bool)
                or not isinstance(raw_exp, (int, float))
                or raw_exp <= 0
            ):
                raise CliCommandError(6, "OAuth token endpoint returned invalid token fields")
            access_token = raw_acc
            refresh_token = raw_ref
            token_expires_in = float(raw_exp)
            break

        err_code = str(tok_body.get("error") or "")
        if err_code == "authorization_pending":
            continue
        if err_code == "slow_down":
            interval += 5.0
            continue
        if err_code in {"access_denied", "expired_token", "invalid_grant", "invalid_client"}:
            raise CliCommandError(3, f"OAuth device authorization failed ({err_code})")
        if tok_status >= 500 or tok_status == 429:
            raise CliCommandError(6, f"OAuth token endpoint temporarily unavailable (HTTP {tok_status})")
        raise CliCommandError(3, f"OAuth token polling failed (HTTP {tok_status})")

    try:
        identity = _verify_token_identity(base_url, access_token, transport=http_transport, timeout=timeout)
        actual_tenant = str(identity["tenant_id"])
        if normalized_tenant is not None and actual_tenant.lower() != normalized_tenant:
            raise CliCommandError(
                3,
                f"approved tenant {actual_tenant} does not match requested --tenant-id {normalized_tenant}",
            )
        expires_iso = format_iso_utc(clock_now() + timedelta(seconds=token_expires_in))
        oauth_record = LoginRecord(
            mode="oauth",
            origin=base_url,
            client_id=negotiated_client_id,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_iso,
            tenant_id=actual_tenant,
        )
        with acquire_credential_lock(lock_path, sec_backend, wait_timeout=CLI_LOCK_WAIT_TIMEOUT, sleep_fn=sleep_fn):
            protected_write_json(login_file, oauth_record.to_dict(), sec_backend)
    except (CliCommandError, OSError) as exc:
        revoked = _revoke_oauth_grant(
            base_url, negotiated_client_id, refresh_token, transport=http_transport, timeout=timeout
        )
        if revoked:
            stderr.write("New OAuth grant revoked.\n")
        else:
            stderr.write(f"Could not confirm revocation of the new OAuth grant. Review authorizations at {base_url}/oauth/cli.\n")
        if isinstance(exc, CliCommandError):
            raise
        raise CliCommandError(6, "could not save the new OAuth login locally") from exc

    if env.get("SPARKDATA_API_KEY", "").strip() or env.get("SPARKDATA_API_KEY_FILE", "").strip():
        stderr.write(
            "Note: SPARKDATA_API_KEY / SPARKDATA_API_KEY_FILE is set in the current shell and takes precedence over saved login.\n"
        )

    stdout.write(
        json.dumps(
            {
                "state": "authenticated",
                "mode": "oauth",
                "client_id": negotiated_client_id,
                "origin": base_url,
                "tenant_id": actual_tenant,
                "persisted": True,
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    return 0


def run_logout_command(
    *,
    explicit_base_url: str | None = None,
    local_only: bool = False,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    backend: SecurityBackend | None = None,
    timeout: float = 15.0,
    out_stream: TextIO | None = None,
    err_stream: TextIO | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    os_name: str | None = None,
) -> int:
    """执行 `sparkdata-mcp logout`：智能采用 `login.origin` 远端吊销并清理本地凭据。"""

    env = os.environ if environ is None else environ
    stdout = sys.stdout if out_stream is None else out_stream
    stderr = sys.stderr if err_stream is None else err_stream
    http_transport = default_transport if transport is None else transport
    sec_backend = build_default_security_backend(os_name=os_name) if backend is None else backend

    raw_explicit = explicit_base_url if explicit_base_url is not None else env.get("SPARKDATA_BASE_URL", "").strip()
    validated_explicit: str | None = None
    if raw_explicit:
        try:
            validated_explicit = validate_base_url(raw_explicit)
        except ValueError as exc:
            raise CliCommandError(2, str(exc)) from exc

    cred_dir, lock_path = resolve_credential_paths(env, os_name=os_name)
    login_file = cred_dir / "login.json"

    with acquire_credential_lock(lock_path, sec_backend, wait_timeout=CLI_LOCK_WAIT_TIMEOUT, sleep_fn=sleep_fn):
        if local_only:
            login_file.unlink(missing_ok=True)
            stdout.write(
                json.dumps(
                    {
                        "state": "logged_out",
                        "remote_revocation": "skipped",
                        "external_credentials_unchanged": True,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            return 0

        if not os.path.lexists(login_file):
            stdout.write(
                json.dumps(
                    {
                        "state": "logged_out",
                        "remote_revocation": "not_applicable",
                        "external_credentials_unchanged": True,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            return 0

        try:
            raw_text, _ = protected_read_text(login_file, sec_backend)
            parsed = json.loads(raw_text)
            if not isinstance(parsed, Mapping):
                raise ValueError("login.json root must be a JSON object")
            record = LoginRecord.from_mapping(parsed)
        except (OSError, ValueError) as exc:
            raise CliCommandError(
                2,
                f"local credential file is invalid ({exc}); use 'sparkdata-mcp logout --local-only' to remove it",
            ) from exc

        if validated_explicit is not None and validated_explicit != record.origin:
            raise CliCommandError(
                2,
                f"AUTH_ORIGIN_MISMATCH: saved login belongs to {record.origin}; "
                f"pass '--base-url {record.origin}' or '--local-only'",
            )

        remote_revocation = "not_applicable"
        if record.mode == "oauth":
            revoke_token = record.refresh_token or record.access_token or ""
            revoked = _revoke_oauth_grant(
                record.origin,
                record.client_id or PRIMARY_CLIENT_ID,
                revoke_token,
                transport=http_transport,
                timeout=timeout,
            )
            remote_revocation = "revoked" if revoked else "unknown"

        login_file.unlink(missing_ok=True)

    stdout.write(
        json.dumps(
            {
                "state": "logged_out",
                "remote_revocation": remote_revocation,
                "external_credentials_unchanged": True,
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    if remote_revocation == "unknown":
        stderr.write(
            "Warning: local credential removed, but remote OAuth revocation could not be confirmed; "
            "review active authorizations in your SparkData account settings if needed.\n"
        )
        return 6
    return 0


def run_auth_status_command(
    *,
    check: bool = False,
    explicit_base_url: str | None = None,
    environ: Mapping[str, str] | None = None,
    transport: Transport | None = None,
    backend: SecurityBackend | None = None,
    timeout: float = 20.0,
    out_stream: TextIO | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], datetime] | None = None,
    os_name: str | None = None,
) -> int:
    """执行 `sparkdata-mcp auth status [--check]`，支持离线优先级诊断与在线刷新核验。"""

    env = os.environ if environ is None else environ
    stdout = sys.stdout if out_stream is None else out_stream
    http_transport = default_transport if transport is None else transport
    sec_backend = build_default_security_backend(os_name=os_name) if backend is None else backend
    clock_now = (lambda: datetime.now(timezone.utc)) if now_fn is None else now_fn

    try:
        inspection = inspect_auth_status(
            environ=env,
            explicit_base_url=explicit_base_url,
            backend=sec_backend,
            now_fn=clock_now,
            os_name=os_name,
        )
    except ValueError as exc:
        raise CliCommandError(2, str(exc)) from exc

    if not check:
        stdout.write(
            json.dumps(
                {
                    "state": inspection.state,
                    "mode": inspection.mode,
                    "source": inspection.source,
                    "origin": inspection.origin,
                    "expires_at": inspection.expires_at,
                    "last_verified_at": None,
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        return 0

    if inspection.state in {"origin_mismatch", "invalid_credential_file"}:
        raise CliCommandError(2, inspection.error_message or f"invalid credential state: {inspection.state}")
    if inspection.state == "missing":
        raise CliCommandError(3, "no credentials configured; run 'sparkdata-mcp login'")

    cred_dir, lock_path = resolve_credential_paths(env, os_name=os_name)
    cfg = McpConfig(
        api_key=env.get("SPARKDATA_API_KEY", "").strip(),
        api_key_file=env.get("SPARKDATA_API_KEY_FILE", "").strip(),
        base_url=inspection.origin,
        timeout=timeout,
        credential_dir=str(cred_dir),
        lock_path=str(lock_path),
    )
    provider = CredentialProvider(
        cfg,
        transport=http_transport,
        backend=sec_backend,
        now_fn=clock_now,
        sleep_fn=sleep_fn,
    )
    try:
        resolved = provider.resolve_for_request(auth_required=True)
    except CredentialStateError as err:
        if err.code in {"auth_origin_mismatch", "invalid_credential_file"}:
            raise CliCommandError(2, err.message) from err
        if err.status >= 500 or err.status == 429:
            raise CliCommandError(6, err.message) from err
        raise CliCommandError(3, err.message) from err

    identity = _verify_token_identity(
        inspection.origin,
        resolved.token,
        transport=http_transport,
        timeout=timeout,
    )
    post_inspection = inspect_auth_status(
        environ=env,
        explicit_base_url=inspection.origin,
        backend=sec_backend,
        now_fn=clock_now,
        os_name=os_name,
    )
    stdout.write(
        json.dumps(
            {
                "state": "authenticated",
                "mode": resolved.mode,
                "source": resolved.source,
                "origin": inspection.origin,
                "expires_at": post_inspection.expires_at,
                "identity": identity,
                "last_verified_at": format_iso_utc(clock_now()),
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    return 0
