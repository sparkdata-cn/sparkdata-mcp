"""100% 分支覆盖测试：跨平台受保护凭据、纯 SID/POSIX 权限、双检锁刷新、负缓存与 OAuth CLI 子命令。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request
from unittest.mock import Mock

import pytest
from sparkdata.errors import NetworkError

from sparkdata_mcp.auth import (
    CliCommandError,
    CredentialProvider,
    CredentialStateError,
    FALLBACK_CLIENT_ID,
    LoginRecord,
    PRIMARY_CLIENT_ID,
    PosixSecurityBackend,
    WindowsSecurityBackend,
    _AclHeader,
    _AceHeader,
    _SidAndAttributes,
    _decode_json_bytes,
    _read_lock_metadata,
    acquire_credential_lock,
    build_default_security_backend,
    format_iso_utc,
    inspect_auth_status,
    is_desktop_environment,
    normalize_tenant_id,
    parse_iso_utc,
    protected_read_text,
    protected_write_json,
    verify_same_origin_url,
)
from sparkdata_mcp.cli import main, run_health_check
from sparkdata_mcp.client_adapter import SparkDataAdapter
from sparkdata_mcp.config import McpConfig, load_config, resolve_credential_paths, resolve_user_home
from sparkdata_mcp.envelope import build_credential_error, redact_secret
from sparkdata_mcp.resolver import SymbolResolver
from sparkdata_mcp.tools import SparkDataToolService
from conftest import MockRouter, json_response


def _tok(prefix: str, ch: str = "a", length: int = 64) -> str:
    """动态构造符合服务端长度契约的模拟令牌，避免仓库静态扫描误报真实凭据。"""

    return prefix + (ch * length)


def _isolated_user_home(path: Path) -> dict[str, str]:
    return {"HOME": str(path), "USERPROFILE": str(path)}


class MemorySecurityBackend:
    """跨平台确定性安全后端桩，支持按路径模拟软链、宽权限、死活 PID 与写入异常。"""

    def __init__(self) -> None:
        self.alive_pids: set[int] = {os.getpid()}
        self.insecure_paths: set[Path] = set()
        self.fail_write = False

    def is_pid_alive(self, pid: int) -> bool:
        return pid > 0 and pid in self.alive_pids

    def protect_directory(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)

    def write_protected_temp(self, temp_path: Path, payload: bytes) -> None:
        fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        if self.fail_write:
            raise PermissionError("simulated temp tightening failure")

    def verify_protected_file(self, file_path: Path) -> os.stat_result:
        if file_path in self.insecure_paths:
            raise PermissionError("simulated insecure file permissions")
        st = os.lstat(file_path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 65536:
            raise PermissionError("invalid file type or size")
        return st


# ---------------------------------------------------------------------------
# 1. 基础辅助函数、主目录优先级与记录模型校验
# ---------------------------------------------------------------------------
def test_user_home_credential_paths_and_record_validation(tmp_path: Path) -> None:
    win_up = str(tmp_path / "win_up")
    win_home = str(tmp_path / "win_home")
    fb_home = tmp_path / "fallback_home"

    # Windows 优先 USERPROFILE -> 次选 HOME -> 兜底 fallback_home
    assert resolve_user_home({"USERPROFILE": win_up, "HOME": win_home}, os_name="nt") == Path(win_up)
    assert resolve_user_home({"HOME": win_home}, os_name="nt") == Path(win_home)
    assert resolve_user_home({}, os_name="nt", fallback_home=lambda: fb_home) == fb_home

    # POSIX 优先 HOME -> 兜底 fallback_home
    assert resolve_user_home({"USERPROFILE": win_up, "HOME": win_home}, os_name="posix") == Path(win_home)
    assert resolve_user_home({}, os_name="posix", fallback_home=lambda: fb_home) == fb_home

    cred_default, lock_default = resolve_credential_paths({}, os_name="posix", fallback_home=lambda: fb_home)
    assert cred_default == fb_home / ".sparkdata" / "credentials" / "mcp"
    assert lock_default == fb_home / ".sparkdata" / "locks" / "mcp-credentials.lock"

    custom_home = tmp_path / "sd_home"
    custom_cred = tmp_path / "sd_cred"
    overrides = {**_isolated_user_home(fb_home), "SPARKDATA_MCP_CREDENTIAL_DIR": str(custom_cred)}
    c2, l2 = resolve_credential_paths({**overrides, "SPARKDATA_HOME": str(custom_home)}, os_name="posix")
    assert c2 == custom_cred
    assert l2.parent == lock_default.parent
    assert l2 != lock_default
    assert l2 == resolve_credential_paths({**overrides, "SPARKDATA_HOME": str(tmp_path / "other")})[1]
    assert l2 == resolve_credential_paths(
        {**overrides, "SPARKDATA_MCP_CREDENTIAL_DIR": str(tmp_path / "subdir" / ".." / custom_cred.name)}
    )[1]
    assert l2 != resolve_credential_paths(
        {**overrides, "SPARKDATA_MCP_CREDENTIAL_DIR": str(tmp_path / "other_credentials")}
    )[1]
    assert lock_default == resolve_credential_paths(
        {**overrides, "SPARKDATA_MCP_CREDENTIAL_DIR": str(cred_default)}
    )[1]

    # 时间戳、UUID 与同源 URL 校验
    assert parse_iso_utc(None) is None
    assert parse_iso_utc("   ") is None
    assert parse_iso_utc("not-a-timestamp") is None
    naive_dt = parse_iso_utc("2026-12-11T08:00:00")
    assert naive_dt is not None and naive_dt.tzinfo == timezone.utc
    z_dt = parse_iso_utc("2026-12-11T08:00:00Z")
    assert z_dt == naive_dt
    assert format_iso_utc(datetime(2026, 12, 11, 16, 0, 5, 123, tzinfo=timezone(timedelta(hours=8)))) == (
        "2026-12-11T08:00:05Z"
    )

    upper_uuid = "550E8400-E29B-41D4-A716-446655440000"
    assert normalize_tenant_id(f"  {upper_uuid}  ") == upper_uuid.lower()
    with pytest.raises(ValueError):
        normalize_tenant_id("not-a-uuid")

    assert (
        verify_same_origin_url("https://spark-data.cn/oauth/mcp?user_code=ABCD-1234", "https://spark-data.cn")
        == "https://spark-data.cn/oauth/mcp?user_code=ABCD-1234"
    )
    assert (
        verify_same_origin_url("http://127.0.0.1:8787/oauth/cli?user_code=ABCD-1234", "http://127.0.0.1:8787")
        == "http://127.0.0.1:8787/oauth/cli?user_code=ABCD-1234"
    )
    for bad_verify in [
        "",
        "https://spark-data.cn/oauth/cli?code=AB CD",
        "https://spark-data.cn/oauth/\ncli",
        "https://user:pw@spark-data.cn/oauth/cli",
        "/relative/path",
        "https://evil-phish.example.com/oauth/cli",
    ]:
        with pytest.raises(ValueError):
            verify_same_origin_url(bad_verify, "https://spark-data.cn")

    # LoginRecord 校验分支
    valid_rec = LoginRecord.from_mapping(
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn/",
            "client_id": "sparkdata-mcp",
            "access_token": _tok("sda_"),
            "refresh_token": _tok("sdr_"),
            "expires_at": "2026-12-11T10:00:00Z",
            "tenant_id": "  ",
        }
    )
    assert valid_rec.origin == "https://spark-data.cn"
    assert valid_rec.tenant_id is None

    for bad_rec in [
        {"mode": "bad", "origin": "https://spark-data.cn"},
        {"mode": "oauth", "origin": ""},
        {"mode": "oauth", "origin": "https://spark-data.cn", "client_id": 123},
        {"mode": "oauth", "origin": "https://spark-data.cn", "access_token": _tok("sda_")},
        {"mode": "api-key", "origin": "https://spark-data.cn"},
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "access_token": _tok("sda_"),
            "refresh_token": _tok("sdr_"),
            "expires_at": "bad-date",
        },
    ]:
        with pytest.raises(ValueError):
            LoginRecord.from_mapping(bad_rec)

    assert _decode_json_bytes(b"") == {}
    assert _decode_json_bytes(b"not-json") == {}
    assert _decode_json_bytes(b"[1, 2]") == {}
    assert _decode_json_bytes(b'{"ok": 1}') == {"ok": 1}


# ---------------------------------------------------------------------------
# 2. POSIX 与 Windows 双安全后端 100% 分支测试（全路径覆盖无跳过）
# ---------------------------------------------------------------------------
def test_posix_security_backend_all_branches(tmp_path: Path) -> None:
    chmod_calls: list[tuple[str, int]] = []
    kill_state: dict[int, BaseException | None] = {
        101: None,
        102: PermissionError("other user process"),
        103: ProcessLookupError("no such process"),
    }

    def fake_kill(pid: int, _sig: int) -> None:
        err = kill_state.get(pid)
        if err is not None:
            raise err

    def fake_chmod(target: Path | str, mode: int) -> None:
        chmod_calls.append((str(target), mode))

    # 模拟 POSIX st_mode 返回 0o100600 常规受保护文件
    class FakeStat:
        def __init__(self, st_mode: int, st_size: int = 32, st_mtime_ns: int = 1000) -> None:
            self.st_mode = st_mode
            self.st_size = st_size
            self.st_mtime_ns = st_mtime_ns

    stat_map: dict[str, FakeStat] = {}

    def fake_lstat(target: Path | str) -> Any:
        return stat_map[str(target)]

    backend = PosixSecurityBackend(chmod_fn=fake_chmod, lstat_fn=fake_lstat, kill_fn=fake_kill)
    assert isinstance(build_default_security_backend(os_name="posix"), PosixSecurityBackend)

    assert backend.is_pid_alive(0) is False
    assert backend.is_pid_alive(-5) is False
    assert backend.is_pid_alive(101) is True
    assert backend.is_pid_alive(102) is True
    assert backend.is_pid_alive(103) is False

    nested = tmp_path / "p_root" / "sub"
    backend.protect_directory(nested)
    assert nested.is_dir()
    # 已存在目录再次调用以覆盖 `directory not in targets` 分支
    backend.protect_directory(nested)
    # 磁盘根目录已存在边界；以及模拟盘符根不存在时 `parent == cursor` 终止分支
    root_anchor = Path(tmp_path.anchor)
    backend.protect_directory(root_anchor)

    class FakeRootPath:
        @property
        def parent(self) -> FakeRootPath:
            return self

        def exists(self) -> bool:
            return False

        def mkdir(self, **_kw: Any) -> None:
            return None

    backend.protect_directory(FakeRootPath())  # type: ignore[arg-type]

    tmp_file = nested / "cred.tmp"
    backend.write_protected_temp(tmp_file, b'{"ok":true}')
    assert tmp_file.read_bytes() == b'{"ok":true}'

    # 校验：符号链接、非常规目录/超大文件、0644 过宽、0600 合法
    stat_map[str(tmp_file)] = FakeStat(stat.S_IFLNK | 0o777)
    with pytest.raises(PermissionError, match="symbolic link"):
        backend.verify_protected_file(tmp_file)

    stat_map[str(tmp_file)] = FakeStat(stat.S_IFREG | 0o600, st_size=70000)
    with pytest.raises(PermissionError, match="regular file"):
        backend.verify_protected_file(tmp_file)

    stat_map[str(tmp_file)] = FakeStat(stat.S_IFREG | 0o644, st_size=10)
    with pytest.raises(PermissionError, match="permissive"):
        backend.verify_protected_file(tmp_file)

    stat_map[str(tmp_file)] = FakeStat(stat.S_IFREG | 0o600, st_size=10)
    text, _ = protected_read_text(tmp_file, backend)
    assert text == '{"ok":true}'


def test_windows_security_backend_native_and_mocked_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. 若当前在 Windows 上运行，直接执行一次原生 Win32 + icacls 真机端到端落盘与读取校验
    if os.name == "nt":
        native_win = build_default_security_backend(os_name="nt")
        assert isinstance(native_win, WindowsSecurityBackend)
        assert native_win.is_pid_alive(os.getpid()) is True
        assert native_win.is_pid_alive(0) is False
        real_login = tmp_path / "native_win" / "login.json"
        protected_write_json(real_login, {"mode": "api-key", "origin": "https://spark-data.cn"}, native_win)
        txt, _ = protected_read_text(real_login, native_win)
        assert "spark-data.cn" in txt

    # 2. 通过可控 ctypes 内存缓冲区与 Fake Win32 DLL 100% 覆盖全部 Win32 API 正常与失败分支
    import ctypes
    from ctypes import wintypes

    if os.name != "nt":
        monkeypatch.setattr(ctypes, "get_last_error", lambda: 0, raising=False)

    class FakeKernel32:
        def __init__(self) -> None:
            self.open_handle: int = 1234
            self.exit_code_ok: bool = True
            self.exit_code_val: int = 259
            self.freed: list[Any] = []
            self.closed: list[Any] = []

        def GetCurrentProcess(self) -> int:
            return -1

        def OpenProcess(self, _access: int, _inherit: bool, _pid: int) -> int:
            return self.open_handle

        def GetExitCodeProcess(self, _handle: Any, out_code_ptr: Any) -> int:
            out_code_ptr._obj.value = self.exit_code_val
            return 1 if self.exit_code_ok else 0

        def CloseHandle(self, handle: Any) -> int:
            self.closed.append(handle)
            return 1

        def LocalFree(self, ptr: Any) -> int:
            self.freed.append(ptr)
            return 0

    # 准备真实 ctypes 缓冲区以同时测到 `_extract_dacl_allowed_sids` 与 `_convert_sid_ptr`
    wide_sid_buf = ctypes.create_unicode_buffer("S-1-5-21-100-200-300-1001")
    acl_buf = (ctypes.c_ubyte * 64)()
    acl_hdr = _AclHeader.from_buffer(acl_buf)
    acl_hdr.AceCount = 2

    ace0_buf = (ctypes.c_ubyte * 32)()
    ace0 = _AceHeader.from_buffer(ace0_buf)
    ace0.AceType = 0  # ACCESS_ALLOWED_ACE_TYPE

    ace1_buf = (ctypes.c_ubyte * 32)()
    ace1 = _AceHeader.from_buffer(ace1_buf)
    ace1.AceType = 1  # ACCESS_DENIED_ACE_TYPE -> 非 0 分支跳过

    class FakeAdvapi32:
        def __init__(self) -> None:
            self.open_token_ok = True
            self.token_len = ctypes.sizeof(_SidAndAttributes)
            self.second_token_ok = True
            self.sid_ptr_val = 0x1000
            self.convert_sid_ok = True
            self.sec_info_rc = 0
            self.dacl_addr = ctypes.addressof(acl_buf)
            self.sd_addr = 0x5000
            self.get_ace_ok = True

        def OpenProcessToken(self, _proc: Any, _access: int, out_tok_ptr: Any) -> int:
            out_tok_ptr._obj.value = 77
            return 1 if self.open_token_ok else 0

        def GetTokenInformation(
            self, _tok: Any, _cls: int, buf: Any, _buf_len: int, needed_ptr: Any
        ) -> int:
            needed_ptr._obj.value = self.token_len
            if buf is None:
                return 0
            if not self.second_token_ok:
                return 0
            sa = _SidAndAttributes.from_buffer(buf)
            sa.Sid = self.sid_ptr_val
            return 1

        def ConvertSidToStringSidW(self, _sid_ptr: Any, out_str_ptr: Any) -> int:
            if not self.convert_sid_ok:
                return 0
            out_str_ptr._obj.value = ctypes.addressof(wide_sid_buf)
            return 1

        def GetNamedSecurityInfoW(
            self,
            _name: str,
            _obj_type: int,
            _sec_info: int,
            _owner: Any,
            _group: Any,
            dacl_pp: Any,
            _sacl: Any,
            sd_pp: Any,
        ) -> int:
            dacl_pp._obj.value = self.dacl_addr
            sd_pp._obj.value = self.sd_addr
            return self.sec_info_rc

        def GetAce(self, _dacl: Any, idx: int, ace_pp: Any) -> int:
            if not self.get_ace_ok:
                return 0
            target_buf = ace0_buf if idx == 0 else ace1_buf
            ace_pp._obj.value = ctypes.addressof(target_buf)
            return 1

    fk = FakeKernel32()
    fa = FakeAdvapi32()
    last_err = [0]
    icacls_rc = [0]
    recorded_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[bytes]:
        recorded_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, icacls_rc[0], b"", b"")

    dlls = {"kernel32": Mock(wraps=fk), "advapi32": Mock(wraps=fa)}
    with monkeypatch.context() as windows:
        windows.setattr(ctypes, "WinDLL", lambda name, *, use_last_error: dlls[name], raising=False)
        native_backend = build_default_security_backend(os_name="nt")
    assert dlls["kernel32"].OpenProcess.restype == wintypes.HANDLE
    assert dlls["advapi32"].GetAce.restype == wintypes.BOOL

    win_b = WindowsSecurityBackend(
        kernel32=fk,
        advapi32=fa,
        get_last_error=lambda: last_err[0],
        run_cmd=fake_run,
        icacls_path="icacls.exe",
    )

    assert win_b.current_user_sid() == "S-1-5-21-100-200-300-1001"
    assert win_b.get_dacl_allowed_sids(tmp_path) == {"S-1-5-21-100-200-300-1001"}

    login = tmp_path / "win_protected" / "login.json"
    # 复用原有 Win32 行为桩，避免在任何平台上真实修改 ACL。
    win_b.protect_directory(login.parent)
    win_b.write_protected_temp(login, b"{}")
    assert protected_read_text(login, native_backend)[0] == "{}"

    # PID 探测全部分支：<=0、空句柄 last_error==5 vs !=5、存活 259 vs 已退出 0
    assert win_b.is_pid_alive(-1) is False
    fk.open_handle = 0
    last_err[0] = 5
    assert win_b.is_pid_alive(999) is True
    last_err[0] = 87
    assert win_b.is_pid_alive(999) is False
    fk.open_handle = 888
    fk.exit_code_val = 259
    assert win_b.is_pid_alive(999) is True
    fk.exit_code_val = 0
    assert win_b.is_pid_alive(999) is False

    # current_user_sid 失败分支
    fa.open_token_ok = False
    with pytest.raises(PermissionError, match="OpenProcessToken"):
        win_b.current_user_sid()
    fa.open_token_ok = True

    fa.token_len = 0
    with pytest.raises(PermissionError, match="empty buffer"):
        win_b.current_user_sid()
    fa.token_len = ctypes.sizeof(_SidAndAttributes)

    fa.second_token_ok = False
    with pytest.raises(PermissionError, match="GetTokenInformation failed"):
        win_b.current_user_sid()
    fa.second_token_ok = True

    fa.sid_ptr_val = 0
    with pytest.raises(PermissionError, match="null"):
        win_b.current_user_sid()
    fa.sid_ptr_val = 0x1000

    fa.convert_sid_ok = False
    with pytest.raises(PermissionError, match="ConvertSidToStringSidW"):
        win_b.current_user_sid()
    fa.convert_sid_ok = True

    # get_dacl_allowed_sids 失败分支
    fa.sec_info_rc = 5
    with pytest.raises(PermissionError, match="GetNamedSecurityInfoW"):
        win_b.get_dacl_allowed_sids(tmp_path)
    fa.sec_info_rc = 0

    fa.dacl_addr = 0
    fa.sd_addr = 0  # 同时覆盖 sd_ptr.value 为空不调 LocalFree 分支
    with pytest.raises(PermissionError, match="NULL DACL"):
        win_b.get_dacl_allowed_sids(tmp_path)
    fa.dacl_addr = ctypes.addressof(acl_buf)
    fa.sd_addr = 0x5000

    fa.get_ace_ok = False
    with pytest.raises(PermissionError, match="GetAce"):
        win_b.get_dacl_allowed_sids(tmp_path)
    fa.get_ace_ok = True

    # 覆盖额外残留 SID 自动追加 `/remove:g *S-1-1-0`、icacls 非 0 报错与 verify_protected_file 异常分支
    extra_sids_set = {"S-1-5-21-100-200-300-1001", "S-1-1-0"}
    win_extra = WindowsSecurityBackend(
        kernel32=fk,
        advapi32=fa,
        run_cmd=fake_run,
        icacls_path="icacls.exe",
        parse_dacl_sids=lambda _addr: set(extra_sids_set),
    )
    target_dir = tmp_path / "win_extra_dir"
    win_extra.protect_directory(target_dir)
    assert "/remove:g" in recorded_cmds[-1]
    assert "*S-1-1-0" in recorded_cmds[-1]

    sample_file = target_dir / "f.json"
    sample_file.write_text("{}", encoding="utf-8")
    with pytest.raises(PermissionError, match="unauthorized SIDs"):
        win_extra.verify_protected_file(sample_file)

    # verify_protected_file 软链与超大分支
    class FakeLstatObj:
        def __init__(self, st_mode: int, st_size: int = 10) -> None:
            self.st_mode = st_mode
            self.st_size = st_size

    win_lnk = WindowsSecurityBackend(
        kernel32=fk,
        advapi32=fa,
        lstat_fn=lambda _p: FakeLstatObj(stat.S_IFLNK | 0o777),  # type: ignore[arg-type]
    )
    with pytest.raises(PermissionError, match="symbolic link"):
        win_lnk.verify_protected_file(sample_file)

    win_big = WindowsSecurityBackend(
        kernel32=fk,
        advapi32=fa,
        lstat_fn=lambda _p: FakeLstatObj(stat.S_IFREG | 0o600, st_size=99999),  # type: ignore[arg-type]
    )
    with pytest.raises(PermissionError, match="regular file"):
        win_big.verify_protected_file(sample_file)

    # icacls 失败与 protected_write_json 异常清理临时文件（含 unlink OSError 兜底）
    icacls_rc[0] = 1
    with pytest.raises(PermissionError, match="icacls failed"):
        protected_write_json(target_dir / "fail.json", {"a": 1}, win_b)

    mem_b = MemorySecurityBackend()
    mem_b.fail_write = True
    orig_unlink = Path.unlink

    def broken_unlink(self_path: Path, *a: Any, **kw: Any) -> None:
        if self_path.suffix == ".tmp":
            raise OSError("cannot unlink temp")
        orig_unlink(self_path, *a, **kw)

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(Path, "unlink", broken_unlink)
    try:
        with pytest.raises(PermissionError):
            protected_write_json(tmp_path / "broken_unlink" / "login.json", {"a": 1}, mem_b)
    finally:
        monkeypatch.undo()


# ---------------------------------------------------------------------------
# 3. 跨进程原子文件锁与孤儿锁快速回收（死 PID 1s OR 硬超时 30s）
# ---------------------------------------------------------------------------
def test_credential_lock_contention_and_orphan_recovery(tmp_path: Path) -> None:
    backend = MemorySecurityBackend()
    lock_file = tmp_path / "locks" / "mcp-credentials.lock"

    # _read_lock_metadata 损坏 JSON 与非字典 JSON 兜底
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file.write_text("not-json", encoding="utf-8")
    p1, _ = _read_lock_metadata(lock_file)
    assert p1 == -1
    lock_file.write_text("[1, 2]", encoding="utf-8")
    p2, _ = _read_lock_metadata(lock_file)
    assert p2 == -1
    lock_file.unlink()

    # 1. 死 PID 且 age >= 1.0s 立即回收孤儿锁
    wall = [1000.0]
    mono = [10.0]
    lock_file.write_text(json.dumps({"pid": 999999, "created_at": 998.0}), encoding="utf-8")
    with acquire_credential_lock(
        lock_file,
        backend,
        wall_clock=lambda: wall[0],
        monotonic_clock=lambda: mono[0],
        sleep_fn=lambda _: None,
    ):
        assert lock_file.exists()
    assert not lock_file.exists()

    # 2. 存活 PID 但 age >= 30.0s 硬超时强制回收
    backend.alive_pids.add(8888)
    lock_file.write_text(json.dumps({"pid": 8888, "created_at": 960.0}), encoding="utf-8")
    with acquire_credential_lock(
        lock_file,
        backend,
        wall_clock=lambda: wall[0],
        monotonic_clock=lambda: mono[0],
        sleep_fn=lambda _: None,
    ):
        assert lock_file.exists()

    # 3. 存活新鲜锁 -> 等待期间锁被释放 -> 成功获取
    lock_file.write_text(json.dumps({"pid": 8888, "created_at": 999.8}), encoding="utf-8")

    def release_on_sleep(_dt: float) -> None:
        lock_file.unlink(missing_ok=True)

    with acquire_credential_lock(
        lock_file,
        backend,
        wall_clock=lambda: wall[0],
        monotonic_clock=lambda: mono[0],
        sleep_fn=release_on_sleep,
    ):
        assert lock_file.exists()

    # 4. 存活新鲜锁持续不释放 -> 触发 TimeoutError
    lock_file.write_text(json.dumps({"pid": 8888, "created_at": 999.9}), encoding="utf-8")

    def advance_mono(_dt: float) -> None:
        mono[0] += 5.0

    with pytest.raises(TimeoutError):
        with acquire_credential_lock(
            lock_file,
            backend,
            wait_timeout=3.0,
            wall_clock=lambda: wall[0],
            monotonic_clock=lambda: mono[0],
            sleep_fn=advance_mono,
        ):
            pass

    # 5. 覆盖读取锁元数据瞬时 FileNotFoundError 分支及退出/回收时 unlink OSError 分支
    orig_read_meta = _read_lock_metadata
    first_call = [True]

    def race_read_meta(p: Path) -> tuple[int, float]:
        if first_call[0]:
            first_call[0] = False
            p.unlink(missing_ok=True)
            raise FileNotFoundError("lock vanished just before stat")
        return orig_read_meta(p)

    mp = pytest.MonkeyPatch()
    mp.setattr("sparkdata_mcp.auth._read_lock_metadata", race_read_meta)
    try:
        with acquire_credential_lock(lock_file, backend, sleep_fn=lambda _: None):
            assert lock_file.exists()
    finally:
        mp.undo()

    # 覆盖孤儿锁回收 unlink OSError 与 finally unlink OSError 分支
    lock_file.write_text(json.dumps({"pid": 999999, "created_at": 100.0}), encoding="utf-8")
    orig_unlink = Path.unlink
    fail_count = [0]

    def flaky_unlink(self_p: Path, *a: Any, **kw: Any) -> None:
        if self_p == lock_file and fail_count[0] == 0:
            fail_count[0] += 1
            orig_unlink(self_p, *a, **kw)
            raise OSError("simulated post-unlink race")
        if self_p == lock_file and fail_count[0] == 1:
            fail_count[0] += 1
            orig_unlink(self_p, *a, **kw)
            raise OSError("simulated finally unlink warning")
        orig_unlink(self_p, *a, **kw)

    mp2 = pytest.MonkeyPatch()
    mp2.setattr(Path, "unlink", flaky_unlink)
    try:
        with acquire_credential_lock(
            lock_file,
            backend,
            wall_clock=lambda: 1000.0,
            monotonic_clock=lambda: 1.0,
            sleep_fn=lambda _: None,
        ):
            pass
    finally:
        mp2.undo()


# ---------------------------------------------------------------------------
# 4. 动态请求头注入、双检锁刷新、终态负缓存、瞬时错误解耦与 401 重试
# ---------------------------------------------------------------------------
def test_credential_provider_priority_refresh_negative_cache_and_adapter_401_retry(
    tmp_path: Path,
    mock_router: MockRouter,
) -> None:
    backend = MemorySecurityBackend()
    cred_dir = tmp_path / "creds"
    lock_path = tmp_path / "locks" / "mcp.lock"
    login_file = cred_dir / "login.json"
    now_dt = [datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)]

    def make_cfg(
        *,
        api_key: str = "",
        api_key_file: str = "",
        base_url: str = "https://spark-data.cn",
    ) -> McpConfig:
        return McpConfig(
            api_key=api_key,
            api_key_file=api_key_file,
            base_url=base_url,
            timeout=20.0,
            credential_dir=str(cred_dir),
            lock_path=str(lock_path),
        )

    # 默认无显式 credential_dir 时走环境变量默认解析
    default_provider = CredentialProvider(McpConfig(), transport=mock_router, backend=backend)
    assert default_provider.login_file.name == "login.json"
    assert default_provider.lock_path == resolve_credential_paths()[1]

    # A. 静态 SPARKDATA_API_KEY 正常与含空白异常
    p_bad_env = CredentialProvider(make_cfg(api_key="bad key with space"), transport=mock_router, backend=backend)
    assert p_bad_env.resolve_for_request(auth_required=False).authenticated is False
    with pytest.raises(CredentialStateError) as exc_bad_env:
        p_bad_env.resolve_for_request(auth_required=True)
    assert exc_bad_env.value.code == "invalid_credential_file"

    # B. SPARKDATA_API_KEY_FILE 正常与缺失降级
    key_file = tmp_path / "key.txt"
    key_file.write_text(_tok("spk_", "k", 32) + "\n", encoding="utf-8")
    p_file = CredentialProvider(make_cfg(api_key_file=str(key_file)), transport=mock_router, backend=backend)
    assert p_file.resolve_for_request(auth_required=True).source == "SPARKDATA_API_KEY_FILE"

    p_bad_file = CredentialProvider(
        make_cfg(api_key_file=str(tmp_path / "missing.txt")), transport=mock_router, backend=backend
    )
    assert p_bad_file.resolve_for_request(auth_required=False).authenticated is False
    with pytest.raises(CredentialStateError) as exc_bf:
        p_bad_file.resolve_for_request(auth_required=True)
    assert exc_bf.value.code == "invalid_credential_file"

    # C. login.json 损坏 / 非字典 / 权限异常 / origin_mismatch / api-key 模式
    p_dyn = CredentialProvider(
        make_cfg(),
        transport=mock_router,
        backend=backend,
        now_fn=lambda: now_dt[0],
        sleep_fn=lambda _: None,
    )
    with pytest.raises(CredentialStateError) as exc_miss:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_miss.value.code == "missing_api_key"

    cred_dir.mkdir(parents=True, exist_ok=True)
    login_file.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(CredentialStateError) as exc_corrupt:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_corrupt.value.code == "invalid_credential_file"

    backend.insecure_paths.add(login_file)
    with pytest.raises(CredentialStateError) as exc_perm:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_perm.value.code == "invalid_credential_file"
    backend.insecure_paths.clear()

    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://other.spark-data.cn", "api_key": _tok("spk_", "x", 32)},
        backend,
    )
    with pytest.raises(CredentialStateError) as exc_origin:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_origin.value.code == "auth_origin_mismatch"

    # login.json mode="api-key"（直接 key、api_key_file 与非法空白 key）
    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://spark-data.cn", "api_key_file": str(key_file)},
        backend,
    )
    assert p_dyn.resolve_for_request(auth_required=True).mode == "api-key"
    # 第二次调用命中 st_mtime_ns 缓存
    assert p_dyn.resolve_for_request(auth_required=True).source == "active_login"

    time.sleep(0.01)
    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://spark-data.cn", "api_key": "bad token space"},
        backend,
    )
    with pytest.raises(CredentialStateError) as exc_bad_saved:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_bad_saved.value.code == "invalid_credential_file"

    # D. OAuth 未过期 -> 预过期 30s 内自动刷新 -> 终态 400 负缓存（零重复请求） -> 瞬时 503/429/NetworkError 不写负缓存
    valid_sda = _tok("sda_", "1")
    valid_sdr = _tok("sdr_", "1")
    new_sda = _tok("sda_", "2")
    new_sdr = _tok("sdr_", "2")

    time.sleep(0.01)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "client_id": PRIMARY_CLIENT_ID,
            "access_token": valid_sda,
            "refresh_token": valid_sdr,
            "expires_at": format_iso_utc(now_dt[0] + timedelta(minutes=10)),
        },
        backend,
    )
    res_fresh = p_dyn.resolve_for_request(auth_required=True)
    assert res_fresh.token == valid_sda
    assert len(mock_router.calls) == 0

    # 推进时间进入到期前 20 秒（<= 30s 预刷新窗口）
    now_dt[0] = now_dt[0] + timedelta(minutes=9, seconds=40)

    # 先测试瞬时 NetworkError / 429 / 502 / 残缺响应：均不写负缓存，且免 Key 工具安全降级为匿名（不传 Authorization 头）
    refresh_mode = ["net_err"]

    def oauth_refresh_handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/oauth/token" in req.full_url:
            if refresh_mode[0] == "net_err":
                raise NetworkError(0, "temporary dns timeout")
            if refresh_mode[0] == "429":
                return json_response({"error": "slow_down"}, status=429)
            if refresh_mode[0] == "502":
                return json_response({"detail": "bad gateway"}, status=502)
            if refresh_mode[0] == "incomplete":
                return json_response({"access_token": "", "expires_in": 0}, status=200)
            if refresh_mode[0] == "invalid_grant":
                return json_response({"error": "invalid_grant"}, status=400)
            return json_response(
                {"access_token": new_sda, "refresh_token": new_sdr, "token_type": "Bearer", "expires_in": 900},
                status=200,
            )
        # 公开端点断言：当 OAuth 刷新失败降级时，绝不能收到残留的 Authorization 头！
        assert "authorization" not in {k.lower(): v for k, v in req.header_items()}
        return json_response({"data": {"instruments": ["XSHG:000001"]}})

    mock_router.set_handler(oauth_refresh_handler)

    for transient_mode, expected_code in [
        ("net_err", "upstream_unavailable"),
        ("429", "rate_limited"),
        ("502", "upstream_unavailable"),
        ("incomplete", "upstream_unavailable"),
    ]:
        refresh_mode[0] = transient_mode
        assert p_dyn.resolve_for_request(auth_required=False).authenticated is False
        with pytest.raises(CredentialStateError) as exc_tr:
            p_dyn.resolve_for_request(auth_required=True)
        assert exc_tr.value.code == expected_code

    # 紧接着服务恢复正常 -> 因瞬时故障未写负缓存，立即刷新成功并持久化新令牌
    refresh_mode[0] = "ok"
    refreshed_ok = p_dyn.resolve_for_request(auth_required=True)
    assert refreshed_ok.token == new_sda

    # 再次推进时间使其过期，测试终态 `400 invalid_grant` 负缓存防风暴
    now_dt[0] = now_dt[0] + timedelta(minutes=20)
    refresh_mode[0] = "invalid_grant"
    calls_before_term = len(mock_router.calls)
    with pytest.raises(CredentialStateError) as exc_term:
        p_dyn.resolve_for_request(auth_required=True)
    assert exc_term.value.code == "oauth_session_expired"
    assert len(mock_router.calls) == calls_before_term + 1

    # 命中终态负缓存后，连续调用免 Key 与需鉴权工具均不再发出任何 /v1/oauth/token 网络请求！
    adapter_deg = SparkDataAdapter(make_cfg(), transport=mock_router, sleep=lambda _: None, credential_provider=p_dyn)
    pub_data, _, _ = adapter_deg.call_raw("GET", "/v1/public/instruments", auth_required=False)
    assert pub_data == {"instruments": ["XSHG:000001"]}
    token_calls_after = sum(1 for c in mock_router.calls if "/v1/oauth/token" in c["url"])
    with pytest.raises(CredentialStateError):
        p_dyn.resolve_for_request(auth_required=True)
    assert sum(1 for c in mock_router.calls if "/v1/oauth/token" in c["url"]) == token_calls_after

    # E. Adapter 业务请求首次收到 HTTP 401 时自动单次刷新重试 + 非 OAuth 401 原样抛出
    fresh_but_revoked_sda = _tok("sda_", "7")
    rotated_sda = _tok("sda_", "8")
    time.sleep(0.01)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "client_id": PRIMARY_CLIENT_ID,
            "access_token": fresh_but_revoked_sda,
            "refresh_token": _tok("sdr_", "7"),
            "expires_at": format_iso_utc(now_dt[0] + timedelta(minutes=14)),
        },
        backend,
    )

    def handle_401_then_rotate(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/oauth/token" in req.full_url:
            return json_response(
                {"access_token": rotated_sda, "refresh_token": _tok("sdr_", "8"), "expires_in": 900}
            )
        auth_hdr = {k.lower(): v for k, v in req.header_items()}.get("authorization", "")
        if fresh_but_revoked_sda in auth_hdr:
            return json_response({"code": "unauthorized", "detail": "token expired early"}, status=401)
        assert rotated_sda in auth_hdr
        return json_response({"data": [{"instrument_id": "XSHG:600519", "last_price": "1500.0"}]})

    mock_router.set_handler(handle_401_then_rotate)
    p_retry = CredentialProvider(
        make_cfg(), transport=mock_router, backend=backend, now_fn=lambda: now_dt[0], sleep_fn=lambda _: None
    )
    adapter_retry = SparkDataAdapter(
        make_cfg(), transport=mock_router, sleep=lambda _: None, credential_provider=p_retry
    )
    assert adapter_retry.credential_provider is p_retry
    quotes_data, _, _ = adapter_retry.call_raw("GET", "/v1/market-data/quotes/latest", auth_required=True)
    assert quotes_data[0]["instrument_id"] == "XSHG:600519"

    # 非 OAuth 模式收到 401 时不触发 OAuth 刷新，原样向上抛出 AuthenticationError
    from sparkdata.errors import AuthenticationError

    mock_router.set_handler(lambda _r: json_response({"code": "unauthorized", "detail": "bad api key"}, status=401))
    ak_cfg = make_cfg(api_key=_tok("spk_", "b", 28))
    ak_adapter = SparkDataAdapter(ak_cfg, transport=mock_router, sleep=lambda _: None)
    with pytest.raises(AuthenticationError):
        ak_adapter.call_raw("GET", "/v1/market-data/quotes/latest", auth_required=True)


def test_double_check_lock_branches_and_resolver_full_market_no_hallucination(
    tmp_path: Path,
    mock_router: MockRouter,
) -> None:
    backend = MemorySecurityBackend()
    cred_dir = tmp_path / "dc_creds"
    lock_path = tmp_path / "dc_locks" / "mcp.lock"
    login_file = cred_dir / "login.json"
    now_dt = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
    cfg = McpConfig(
        base_url="https://spark-data.cn",
        timeout=10.0,
        credential_dir=str(cred_dir),
        lock_path=str(lock_path),
    )

    # 1. 兄弟进程已在锁等待期间刷新了磁盘令牌 -> Double-Check 直接复用磁盘新令牌，0 次网络请求
    sibling_sda = _tok("sda_", "s")
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "access_token": sibling_sda,
            "refresh_token": _tok("sdr_", "s"),
            "expires_at": format_iso_utc(now_dt + timedelta(minutes=12)),
        },
        backend,
    )
    provider = CredentialProvider(
        cfg, transport=mock_router, backend=backend, now_fn=lambda: now_dt, sleep_fn=lambda _: None
    )
    reused = provider.refresh_after_unauthorized(failed_token=_tok("sda_", "o"), auth_required=True)
    assert reused.token == sibling_sda
    assert len(mock_router.calls) == 0

    # 2. 锁内重读发现①被登出删除 ②源变了 ③切换成了 api-key ④命中负缓存 ⑤等锁超时
    login_file.unlink()
    with pytest.raises(CredentialStateError) as e_del:
        provider.refresh_after_unauthorized(failed_token="old", auth_required=True)
    assert e_del.value.code == "missing_api_key"

    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://other.spark-data.cn", "api_key": _tok("spk_", "m", 32)},
        backend,
    )
    with pytest.raises(CredentialStateError) as e_mis:
        provider.refresh_after_unauthorized(failed_token="old", auth_required=True)
    assert e_mis.value.code == "auth_origin_mismatch"

    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://spark-data.cn", "api_key": _tok("spk_", "m", 32)},
        backend,
    )
    switched = provider.refresh_after_unauthorized(failed_token="old", auth_required=True)
    assert switched.mode == "api-key"

    # 锁内命中负缓存分支 + expires_at 为 None 分支
    time.sleep(0.01)
    exp_sdr = _tok("sdr_", "n")
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "access_token": _tok("sda_", "n"),
            "refresh_token": exp_sdr,
            "expires_at": None,
        },
        backend,
    )
    mock_router.set_handler(lambda _r: json_response({"error": "invalid_grant"}, status=400))
    with pytest.raises(CredentialStateError):
        provider.resolve_for_request(auth_required=True)
    with pytest.raises(CredentialStateError) as e_neg_locked:
        provider.refresh_after_unauthorized(failed_token=_tok("sda_", "n"), auth_required=True)
    assert e_neg_locked.value.code == "oauth_session_expired"

    # 等锁超时转 503 upstream_unavailable
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(json.dumps({"pid": os.getpid(), "created_at": 1000.0}), encoding="utf-8")
    mono = [0.0]

    def bump_mono(_dt: float) -> None:
        mono[0] += 20.0

    p_timeout = CredentialProvider(
        cfg,
        transport=mock_router,
        backend=backend,
        now_fn=lambda: now_dt,
        sleep_fn=bump_mono,
        wall_clock=lambda: 1000.1,
        monotonic_clock=lambda: mono[0],
    )
    with pytest.raises(CredentialStateError) as e_lock_to:
        p_timeout.refresh_after_unauthorized(failed_token="any", auth_required=True)
    assert e_lock_to.value.code == "upstream_unavailable"
    lock_path.unlink(missing_ok=True)

    # 3. Resolver G5 验证：当服务端已按 full_market 检索返回 not_found（如不存在的代码 699999），绝不伪造本地推导！
    time.sleep(0.01)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "access_token": sibling_sda,
            "refresh_token": _tok("sdr_", "s"),
            "expires_at": format_iso_utc(now_dt + timedelta(minutes=12)),
        },
        backend,
    )
    mock_router.set_handler(
        lambda _req: json_response(
            {
                "data": {
                    "query": "699999",
                    "match_status": "not_found",
                    "resolved_instrument_id": None,
                    "candidates": [],
                    "scope": "full_market",
                }
            }
        )
    )
    oauth_adapter = SparkDataAdapter(
        cfg,
        transport=mock_router,
        sleep=lambda _: None,
        credential_provider=CredentialProvider(cfg, transport=mock_router, backend=backend, now_fn=lambda: now_dt),
    )
    resolver = SymbolResolver(oauth_adapter)
    not_found_res, _ = resolver.resolve("699999")
    assert not_found_res["match_status"] == "not_found"
    assert not_found_res["resolved_instrument_id"] is None

    # ToolService 捕获细分 CredentialStateError 并映射为精确错误信封
    bad_cfg = McpConfig(
        base_url="https://other.spark-data.cn",
        timeout=10.0,
        credential_dir=str(cred_dir),
        lock_path=str(lock_path),
    )
    mismatch_adapter = SparkDataAdapter(
        bad_cfg,
        transport=mock_router,
        sleep=lambda _: None,
        credential_provider=CredentialProvider(bad_cfg, transport=mock_router, backend=backend, now_fn=lambda: now_dt),
    )
    tool_svc = SparkDataToolService(mismatch_adapter)
    err_env, is_err = tool_svc.execute_tool("get_latest_quotes", {"symbols": ["XSHG:600519"]})
    assert is_err is True
    assert err_env["error"]["code"] == "auth_origin_mismatch"


# ---------------------------------------------------------------------------
# 5. 全前缀脱敏、细分错误信封与桌面环境判定全分支
# ---------------------------------------------------------------------------
def test_redact_all_token_prefixes_credential_envelopes_and_desktop_detection() -> None:
    sample_msg = (
        f"leak1={_tok('spk_', 'k', 24)} leak2={_tok('sda_', 'a', 30)} "
        f"leak3={_tok('sdr_', 'r', 30)} leak4={_tok('sdd_', 'd', 30)}"
    )
    cleaned = redact_secret(sample_msg)
    for prefix in ("spk_", "sda_", "sdr_", "sdd_"):
        assert prefix not in cleaned
    assert cleaned.count("[REDACTED]") == 4

    for code, expected_status in [
        ("missing_api_key", 401),
        ("oauth_session_expired", 401),
        ("auth_origin_mismatch", 401),
        ("invalid_credential_file", 401),
        ("rate_limited", 429),
        ("upstream_unavailable", 503),
    ]:
        err = CredentialStateError(code, f"failed with {_tok('sda_', 'z', 28)}", status=expected_status)
        mapped = build_credential_error(err)
        assert mapped["error"]["code"] == code
        assert mapped["error"]["status"] == expected_status
        assert "sda_" not in json.dumps(mapped)

    # status < 500 的默认兜底映射到 503
    fallback_503 = build_credential_error(CredentialStateError("other_transient", "busy", status=408))
    assert fallback_503["error"]["status"] == 503

    # 桌面环境判定全分支
    assert is_desktop_environment({}, is_tty=False) is False
    assert is_desktop_environment({"CI": "true"}, is_tty=True) is False
    assert is_desktop_environment({"SSH_TTY": "/dev/pts/0"}, is_tty=True) is False
    assert is_desktop_environment({"SESSIONNAME": "Console"}, is_tty=True, sys_platform="win32") is True
    assert is_desktop_environment({"SESSIONNAME": "Services"}, is_tty=True, sys_platform="win32") is False
    assert is_desktop_environment({}, is_tty=True, sys_platform="darwin") is True
    assert is_desktop_environment({"DISPLAY": ":0"}, is_tty=True, sys_platform="linux") is True
    assert is_desktop_environment({}, is_tty=True, sys_platform="linux") is False


# ---------------------------------------------------------------------------
# 6. CLI `login` / `logout` / `auth status` / `--check` / `argparse` 全分支测试
# ---------------------------------------------------------------------------
class _TtyStringIO(io.StringIO):
    def __init__(self, initial: str = "", *, tty: bool = False) -> None:
        super().__init__(initial)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_cli_argparse_guards_and_login_validation_branches(tmp_path: Path, mock_router: MockRouter) -> None:
    backend = MemorySecurityBackend()
    env = {
        **_isolated_user_home(tmp_path),
        "SPARKDATA_HOME": str(tmp_path / "sd"),
        "SPARKDATA_MCP_CREDENTIAL_DIR": str(tmp_path / "sd" / "credentials" / "mcp"),
    }

    # --help 写 out 返回 0；`sparkdata-mcp auth` 漏写 status 写 err 返回 2，绝不阻塞进 stdio
    out_help = io.StringIO()
    err_help = io.StringIO()
    assert main(["--help"], environ=env, out=out_help, err=err_help) == 0
    assert "login" in out_help.getvalue()

    out_auth = io.StringIO()
    err_auth = io.StringIO()
    assert main(["auth"], environ=env, out=out_auth, err=err_auth) == 2
    assert out_auth.getvalue() == ""
    assert "error" in err_auth.getvalue()

    # 拒绝明文 `--api-key` 参数（退出码 2）与非法 SPARKDATA_TIMEOUT（退出码 2）
    assert main(["login", "--api-key", "secret"], environ=env, out=io.StringIO(), err=io.StringIO()) == 2
    assert (
        main(
            ["auth", "status"],
            environ={**env, "SPARKDATA_TIMEOUT": "invalid"},
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )

    # login 前置防呆参数冲突（全部零网络请求返回退出码 2）
    bad_arg_sets = [
        ["login", "--mode", "api-key", "--api-key-file", "a.txt", "--api-key-stdin"],
        ["login", "--mode", "oauth", "--api-key-stdin"],
        ["login", "--mode", "oauth", "--api-key-file", "a.txt"],
        ["login", "--mode", "api-key", "--no-browser"],
        ["login", "--mode", "api-key", "--tenant-id", "550e8400-e29b-41d4-a716-446655440000"],
        ["login", "--tenant-id", "not-a-valid-uuid"],
        ["login", "--base-url", "http://10.0.0.1"],
        ["login", "--mode", "api-key"],  # 非 TTY 且无输入源
    ]
    for argv in bad_arg_sets:
        rc = main(
            argv,
            environ=env,
            transport=mock_router,
            backend=backend,
            in_stream=_TtyStringIO("", tty=False),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc == 2
    assert len(mock_router.calls) == 0


def test_cli_oauth_login_native_and_fallback_flows(tmp_path: Path, mock_router: MockRouter) -> None:
    backend = MemorySecurityBackend()
    env = {
        **_isolated_user_home(tmp_path),
        "SPARKDATA_HOME": str(tmp_path / "sd"),
        "SPARKDATA_MCP_CREDENTIAL_DIR": str(tmp_path / "sd" / "credentials" / "mcp"),
        "SESSIONNAME": "Console",
        "DISPLAY": ":0",
    }
    tenant_uuid = "550e8400-e29b-41d4-a716-446655440000"
    sda = _tok("sda_", "o")
    sdr = _tok("sdr_", "o")
    sdd = _tok("sdd_", "d")

    # 场景 1：旧服务端不支持 sparkdata-mcp 返回 400 invalid_client -> 自动回退 sparkdata-cli
    # 同时覆盖 verification_uri 回退拼接、桌面浏览器拉起、pending -> slow_down -> 签发成功、环境覆盖提醒
    poll_step = [0]
    opened_urls: list[str] = []

    def fallback_handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        raw = req.data.decode("utf-8") if req.data else ""
        if "/v1/oauth/device/code" in req.full_url:
            if f"client_id={PRIMARY_CLIENT_ID}" in raw:
                return json_response({"error": "invalid_client"}, status=400)
            assert f"client_id={FALLBACK_CLIENT_ID}" in raw
            return json_response(
                {
                    "device_code": sdd,
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://spark-data.cn/oauth/cli",
                    "expires_in": "invalid",  # 覆盖默认 600 回退
                    "interval": "invalid",  # 覆盖默认 5.0 回退
                }
            )
        if "/v1/oauth/token" in req.full_url:
            assert f"client_id={FALLBACK_CLIENT_ID}" in raw
            poll_step[0] += 1
            if poll_step[0] == 1:
                return json_response({"error": "authorization_pending"}, status=400)
            if poll_step[0] == 2:
                return json_response({"error": "slow_down"}, status=429)
            return json_response(
                {"access_token": sda, "refresh_token": sdr, "token_type": "Bearer", "expires_in": 900}
            )
        assert "/v1/cli/auth/status" in req.full_url
        return json_response({"data": {"tenant_id": tenant_uuid.upper(), "mode": "oauth", "billable": False}})

    mock_router.set_handler(fallback_handler)
    sleeps: list[float] = []
    out1 = io.StringIO()
    err1 = io.StringIO()
    rc1 = main(
        ["login", "--tenant-id", tenant_uuid.upper()],
        environ={**env, "SPARKDATA_API_KEY": _tok("spk_", "e", 28)},
        transport=mock_router,
        backend=backend,
        in_stream=_TtyStringIO("", tty=True),
        out=out1,
        err=err1,
        open_browser=lambda u: (opened_urls.append(u) or True),
        sleep_fn=lambda s: sleeps.append(s),
    )
    assert rc1 == 0
    assert opened_urls == ["https://spark-data.cn/oauth/cli?user_code=ABCD-1234"]
    # slow_down 后轮询间隔从 5.0 增至 10.0
    assert sleeps == [5.0, 5.0, 10.0]
    err_text = err1.getvalue()
    assert "SparkData CLI" in err_text
    assert "once more to complete approval" in err_text
    assert "takes precedence" in err_text
    res1 = json.loads(out1.getvalue())
    assert res1["client_id"] == FALLBACK_CLIENT_ID
    assert res1["mode"] == "oauth"

    # 场景 2：原生支持 sparkdata-mcp + 浏览器拉起抛异常优雅降级 + tenant_id 不匹配自动 revoke 且不覆盖原凭据
    def mismatch_tenant_handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/oauth/device/code" in req.full_url:
            return json_response(
                {
                    "device_code": sdd,
                    "user_code": "EF01-2345",
                    "verification_uri_complete": "https://spark-data.cn/oauth/mcp?user_code=EF01-2345",
                    "expires_in": 120,
                    "interval": 2,
                }
            )
        if "/v1/oauth/token" in req.full_url:
            return json_response({"access_token": _tok("sda_", "x"), "refresh_token": _tok("sdr_", "x"), "expires_in": 900})
        if "/v1/cli/auth/status" in req.full_url:
            return json_response({"data": {"tenant_id": "11111111-2222-3333-4444-555555555555"}})
        assert "/v1/oauth/revoke" in req.full_url
        raise NetworkError(0, "revoke network glitch ignored safely")

    mock_router.set_handler(mismatch_tenant_handler)

    def boom_browser(_u: str) -> bool:
        raise RuntimeError("no browser binary")

    mismatch_errors = io.StringIO()
    rc_mis = main(
        ["login", "--tenant-id", tenant_uuid],
        environ=env,
        transport=mock_router,
        backend=backend,
        in_stream=_TtyStringIO("", tty=True),
        out=io.StringIO(),
        err=mismatch_errors,
        open_browser=boom_browser,
        sleep_fn=lambda _: None,
    )
    assert rc_mis == 3
    assert "Could not confirm revocation" in mismatch_errors.getvalue()
    assert "New OAuth grant revoked." not in mismatch_errors.getvalue()
    # 原先保存的 FALLBACK_CLIENT_ID 凭据未被覆盖
    saved_after = json.loads((Path(env["SPARKDATA_MCP_CREDENTIAL_DIR"]) / "login.json").read_text(encoding="utf-8"))
    assert saved_after["client_id"] == FALLBACK_CLIENT_ID

    # 场景 3：无环境变量覆盖的纯净原生 sparkdata-mcp OAuth 登录成功（不输出 CLI 回退提示与覆盖提示）
    def native_ok_handler(req: Request) -> tuple[int, dict[str, str], bytes]:
        if "/v1/oauth/device/code" in req.full_url:
            return json_response(
                {
                    "device_code": sdd,
                    "user_code": "1234-ABCD",
                    "verification_uri_complete": "https://spark-data.cn/oauth/mcp?user_code=1234-ABCD",
                    "expires_in": 120,
                    "interval": 1,
                }
            )
        if "/v1/oauth/token" in req.full_url:
            return json_response({"access_token": sda, "refresh_token": sdr, "expires_in": 900})
        return json_response({"data": {"tenant_id": tenant_uuid}})

    mock_router.set_handler(native_ok_handler)
    out3 = io.StringIO()
    err3 = io.StringIO()
    rc3 = main(
        ["login", "--no-browser"],
        environ=env,
        transport=mock_router,
        backend=backend,
        in_stream=_TtyStringIO("", tty=False),
        out=out3,
        err=err3,
        sleep_fn=lambda _: None,
    )
    assert rc3 == 0
    assert "SparkData CLI" not in err3.getvalue()
    assert "takes precedence" not in err3.getvalue()
    assert json.loads(out3.getvalue())["client_id"] == PRIMARY_CLIENT_ID


@pytest.mark.parametrize(
    ("failure", "revoke_status", "exit_code"),
    [("tenant", 503, 3), ("identity", 200, 6), ("save", 200, 6)],
)
def test_cli_oauth_rolls_back_new_grant(
    tmp_path: Path, mock_router: MockRouter, failure: str, revoke_status: int, exit_code: int
) -> None:
    backend = MemorySecurityBackend()
    env = _isolated_user_home(tmp_path)
    cred_dir, _ = resolve_credential_paths(env)
    login_file = cred_dir / "login.json"
    protected_write_json(
        login_file, {"mode": "api-key", "origin": "https://spark-data.cn", "api_key": "previous-key"}, backend
    )
    previous_login = login_file.read_bytes()
    backend.fail_write = failure == "save"
    tenant = "550e8400-e29b-41d4-a716-446655440000"
    refresh = _tok("sdr_", "r")
    revocations: list[dict[str, list[str]]] = []

    def handler(request: Request) -> tuple[int, dict[str, str], bytes]:
        path = urlsplit(request.full_url).path
        form = parse_qs((request.data or b"").decode())
        if path == "/v1/oauth/device/code":
            if form["client_id"] == [PRIMARY_CLIENT_ID]:
                return json_response({"error": "invalid_client"}, status=400)
            return json_response({
                "device_code": _tok("sdd_", "d"),
                "user_code": "ABCD-1234",
                "verification_uri": "https://spark-data.cn/oauth/cli",
            })
        if path == "/v1/oauth/token":
            return json_response({"access_token": _tok("sda_", "a"), "refresh_token": refresh})
        if path == "/v1/cli/auth/status":
            if failure == "identity":
                return json_response({}, status=503)
            approved = "11111111-2222-3333-4444-555555555555" if failure == "tenant" else tenant
            return json_response({"data": {"tenant_id": approved}})
        assert path == "/v1/oauth/revoke"
        revocations.append(form)
        return json_response({}, status=revoke_status)

    mock_router.set_handler(handler)
    errors = io.StringIO()
    assert main(
        ["login", "--no-browser", "--tenant-id", tenant],
        environ=env,
        transport=mock_router,
        backend=backend,
        out=io.StringIO(),
        err=errors,
        sleep_fn=lambda _: None,
    ) == exit_code
    assert revocations == [{"client_id": [FALLBACK_CLIENT_ID], "token": [refresh]}]
    assert ("New OAuth grant revoked." in errors.getvalue()) == (revoke_status == 200)
    assert ("Could not confirm revocation" in errors.getvalue()) == (revoke_status != 200)
    assert login_file.read_bytes() == previous_login
    assert list(cred_dir.iterdir()) == [login_file]


def test_cli_oauth_error_branches_and_ctrl_c(tmp_path: Path, mock_router: MockRouter) -> None:
    backend = MemorySecurityBackend()
    env = {
        **_isolated_user_home(tmp_path),
        "SPARKDATA_HOME": str(tmp_path / "sd"),
        "SPARKDATA_MCP_CREDENTIAL_DIR": str(tmp_path / "sd" / "credentials" / "mcp"),
    }
    sdd = _tok("sdd_", "e")

    def run_with_handler(fn: Any, *, sleep_fn: Any = lambda _: None, mono_fn: Any = time.monotonic) -> int:
        mock_router.set_handler(fn)
        return main(
            ["login", "--no-browser"],
            environ=env,
            transport=mock_router,
            backend=backend,
            in_stream=_TtyStringIO("", tty=False),
            out=io.StringIO(),
            err=io.StringIO(),
            sleep_fn=sleep_fn,
            monotonic_clock=mono_fn,
        )

    # 设备端点：网络异常 6、503 -> 6、400 other -> 3、残缺响应 -> 6、异源钓鱼 URL -> 2
    def net_fail(_r: Request) -> Any:
        raise NetworkError(0, "offline")

    assert run_with_handler(net_fail) == 6
    assert run_with_handler(lambda _r: json_response({}, status=503)) == 6
    assert run_with_handler(lambda _r: json_response({"error": "forbidden_client"}, status=403)) == 3
    assert run_with_handler(lambda _r: json_response({"device_code": ""}, status=200)) == 6
    assert (
        run_with_handler(
            lambda _r: json_response(
                {
                    "device_code": sdd,
                    "user_code": "ABCD-1234",
                    "verification_uri_complete": "https://attacker.example.com/phish",
                }
            )
        )
        == 2
    )
    # 两个 URI 均缺失 -> 退出码 2
    assert run_with_handler(lambda _r: json_response({"device_code": sdd, "user_code": "ABCD-1234"})) == 2

    def dev_ok() -> tuple[int, dict[str, str], bytes]:
        return json_response(
            {
                "device_code": sdd,
                "user_code": "ABCD-1234",
                "verification_uri_complete": "https://spark-data.cn/oauth/mcp?user_code=ABCD-1234",
                "expires_in": 10,
                "interval": 1,
            }
        )

    # Ctrl+C 取消 -> 130
    def raise_kb(_s: float) -> None:
        raise KeyboardInterrupt

    assert run_with_handler(lambda _r: dev_ok(), sleep_fn=raise_kb) == 130

    # 超时 -> 3
    clock_vals = iter([0.0, 20.0])
    assert run_with_handler(lambda _r: dev_ok(), mono_fn=lambda: next(clock_vals)) == 3

    # 轮询阶段：NetworkError 6、残缺 token 6、access_denied 3、502 6、其他 418 3
    def make_poll_handler(tok_fn: Any) -> Any:
        def _h(req: Request) -> Any:
            if "/v1/oauth/device/code" in req.full_url:
                return dev_ok()
            return tok_fn(req)

        return _h

    assert run_with_handler(make_poll_handler(net_fail)) == 6
    assert run_with_handler(make_poll_handler(lambda _r: json_response({"access_token": ""}, status=200))) == 6
    assert run_with_handler(make_poll_handler(lambda _r: json_response({"error": "access_denied"}, status=400))) == 3
    assert run_with_handler(make_poll_handler(lambda _r: json_response({}, status=502))) == 6
    assert run_with_handler(make_poll_handler(lambda _r: json_response({}, status=418))) == 3

    # 身份校验阶段：NetworkError 6、503 6、401 3、残缺 identity 6
    def make_verify_handler(ver_fn: Any) -> Any:
        def _h(req: Request) -> Any:
            if "/v1/oauth/device/code" in req.full_url:
                return dev_ok()
            if "/v1/oauth/token" in req.full_url:
                return json_response({"access_token": _tok("sda_"), "refresh_token": _tok("sdr_"), "expires_in": 900})
            return ver_fn(req)

        return _h

    assert run_with_handler(make_verify_handler(net_fail)) == 6
    assert run_with_handler(make_verify_handler(lambda _r: json_response({}, status=503))) == 6
    assert run_with_handler(make_verify_handler(lambda _r: json_response({}, status=401))) == 3
    assert run_with_handler(make_verify_handler(lambda _r: json_response({"data": {}}, status=200))) == 6


def test_cli_api_key_login_logout_auth_status_and_health_check_all_modes(
    tmp_path: Path,
    mock_router: MockRouter,
) -> None:
    backend = MemorySecurityBackend()
    cred_dir = tmp_path / "sd" / "credentials" / "mcp"
    env = {
        **_isolated_user_home(tmp_path),
        "SPARKDATA_HOME": str(tmp_path / "sd"),
        "SPARKDATA_MCP_CREDENTIAL_DIR": str(cred_dir),
    }
    tenant_id = "550e8400-e29b-41d4-a716-446655440000"
    mock_router.set_handler(
        lambda req: json_response({"data": {"tenant_id": tenant_id, "mode": "api-key"}})
        if "/v1/cli/auth/status" in req.full_url
        else json_response({"data": {"instruments": ["XSHG:000001"]}})
    )

    # 1. api-key 模式：--api-key-file（异常与成功）、--api-key-stdin（空白报错与成功）、SPARKDATA_API_KEY、SPARKDATA_API_KEY_FILE（异常与成功）、TTY prompt
    assert (
        main(
            ["login", "--mode", "api-key", "--api-key-file", str(tmp_path / "no.txt")],
            environ=env,
            transport=mock_router,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )

    kf = tmp_path / "valid_key.txt"
    kf.write_text(_tok("spk_", "f", 32), encoding="utf-8")
    out_kf = io.StringIO()
    assert (
        main(
            ["login", "--mode", "api-key", "--api-key-file", str(kf)],
            environ=env,
            transport=mock_router,
            backend=backend,
            out=out_kf,
            err=io.StringIO(),
        )
        == 0
    )
    assert json.loads(out_kf.getvalue())["mode"] == "api-key"

    # --api-key-stdin 空白非法 -> 2，合法 -> 0
    assert (
        main(
            ["login", "--mode", "api-key", "--api-key-stdin"],
            environ=env,
            transport=mock_router,
            backend=backend,
            in_stream=_TtyStringIO("has space\n"),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )
    assert (
        main(
            ["login", "--mode", "api-key", "--api-key-stdin"],
            environ=env,
            transport=mock_router,
            backend=backend,
            in_stream=_TtyStringIO(_tok("spk_", "i", 32) + "\n"),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )

    # 环境变量 SPARKDATA_API_KEY / SPARKDATA_API_KEY_FILE / TTY prompt
    assert (
        main(
            ["login", "--mode", "api-key"],
            environ={**env, "SPARKDATA_API_KEY": _tok("spk_", "v", 32)},
            transport=mock_router,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    assert (
        main(
            ["login", "--mode", "api-key"],
            environ={**env, "SPARKDATA_API_KEY_FILE": str(tmp_path / "missing_env.txt")},
            transport=mock_router,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )
    assert (
        main(
            ["login", "--mode", "api-key"],
            environ={**env, "SPARKDATA_API_KEY_FILE": str(kf)},
            transport=mock_router,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    assert (
        main(
            ["login", "--mode", "api-key"],
            environ=env,
            transport=mock_router,
            backend=backend,
            in_stream=_TtyStringIO("", tty=True),
            prompt_secret=lambda _p: _tok("spk_", "p", 32),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )

    # api-key 模式 logout -> remote_revocation == "not_applicable"
    out_lo_ak = io.StringIO()
    assert main(["logout"], environ=env, transport=mock_router, backend=backend, out=out_lo_ak, err=io.StringIO()) == 0
    assert json.loads(out_lo_ak.getvalue())["remote_revocation"] == "not_applicable"

    # 无文件再次 logout -> not_applicable
    out_lo_none = io.StringIO()
    assert (
        main(["logout"], environ=env, transport=mock_router, backend=backend, out=out_lo_none, err=io.StringIO()) == 0
    )
    assert json.loads(out_lo_none.getvalue())["remote_revocation"] == "not_applicable"

    # 2. 自定义源 OAuth 登录后的智能源解析（无参 auth status / logout 自动采用 login.origin）
    login_file = cred_dir / "login.json"
    custom_origin = "https://custom.spark-data.cn"
    now_fixed = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": custom_origin,
            "client_id": PRIMARY_CLIENT_ID,
            "access_token": _tok("sda_", "c"),
            "refresh_token": _tok("sdr_", "c"),
            "expires_at": format_iso_utc(now_fixed + timedelta(minutes=10)),
        },
        backend,
    )

    # 离线 auth status 自动读取 custom.spark-data.cn
    out_st = io.StringIO()
    assert (
        main(
            ["auth", "status"],
            environ=env,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=out_st,
            err=io.StringIO(),
        )
        == 0
    )
    st_json = json.loads(out_st.getvalue())
    assert st_json["state"] == "configured"
    assert st_json["origin"] == custom_origin

    # 显式异源离线 auth status 输出 origin_mismatch (退出码 0)；加 --check 则返回退出码 2
    out_mis = io.StringIO()
    assert (
        main(
            ["auth", "status", "--base-url", "https://spark-data.cn"],
            environ=env,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=out_mis,
            err=io.StringIO(),
        )
        == 0
    )
    assert json.loads(out_mis.getvalue())["state"] == "origin_mismatch"
    assert (
        main(
            ["auth", "status", "--check", "--base-url", "https://spark-data.cn"],
            environ=env,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )
    assert (
        main(
            ["auth", "status", "--base-url", "http://10.0.0.1"],
            environ=env,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )

    # 在线 `auth status --check` 无参直连 custom_origin 核验成功
    out_chk = io.StringIO()
    assert (
        main(
            ["auth", "status", "--check"],
            environ=env,
            transport=mock_router,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=out_chk,
            err=io.StringIO(),
        )
        == 0
    )
    assert json.loads(out_chk.getvalue())["state"] == "authenticated"

    # `--check` 健康检查输出新增脱敏字段 `auth_mode` / `auth_source` / `auth_state`
    out_hc = io.StringIO()
    assert (
        run_health_check(
            environ={**env, "SPARKDATA_BASE_URL": custom_origin},
            transport=mock_router,
            backend=backend,
            out=out_hc,
        )
        == 0
    )
    hc_json = json.loads(out_hc.getvalue())
    assert hc_json["auth_mode"] == "oauth"
    assert hc_json["auth_source"] == "active_login"
    assert hc_json["auth_state"] == "configured"

    # logout 异源拦截（不删文件，退出码 2）与非法 --base-url（退出码 2）
    assert (
        main(
            ["logout", "--base-url", "http://10.0.0.1"],
            environ=env,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )
    assert (
        main(
            ["logout", "--base-url", "https://spark-data.cn"],
            environ=env,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 2
    )
    assert login_file.exists()

    # 无参 logout 自动发往 custom_origin 吊销成功 -> 0 (revoked)
    mock_router.set_handler(lambda req: json_response({}) if "/v1/oauth/revoke" in req.full_url else json_response({}))
    out_rev = io.StringIO()
    assert (
        main(["logout"], environ=env, transport=mock_router, backend=backend, out=out_rev, err=io.StringIO()) == 0
    )
    assert json.loads(out_rev.getvalue())["remote_revocation"] == "revoked"
    assert not login_file.exists()

    # logout 远端吊销网络错误 -> 清理本地文件但返回退出码 6 (unknown)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": custom_origin,
            "access_token": _tok("sda_", "u"),
            "refresh_token": _tok("sdr_", "u"),
            "expires_at": format_iso_utc(now_fixed + timedelta(minutes=10)),
        },
        backend,
    )

    def fail_revoke(_r: Request) -> Any:
        raise NetworkError(0, "revoke unreachable")

    mock_router.set_handler(fail_revoke)
    out_unk = io.StringIO()
    err_unk = io.StringIO()
    assert main(["logout"], environ=env, transport=mock_router, backend=backend, out=out_unk, err=err_unk) == 6
    assert json.loads(out_unk.getvalue())["remote_revocation"] == "unknown"
    assert "Warning" in err_unk.getvalue()

    # 损坏凭据文件时：普通 logout 返回 2；`logout --local-only` 强清返回 0 (skipped)
    login_file.write_text("[999]", encoding="utf-8")
    assert main(["logout"], environ=env, backend=backend, out=io.StringIO(), err=io.StringIO()) == 2
    out_skip = io.StringIO()
    assert main(["logout", "--local-only"], environ=env, backend=backend, out=out_skip, err=io.StringIO()) == 0
    assert json.loads(out_skip.getvalue())["remote_revocation"] == "skipped"
    assert not login_file.exists()


def test_inspect_auth_status_and_online_check_remaining_branches(
    tmp_path: Path,
    mock_router: MockRouter,
) -> None:
    backend = MemorySecurityBackend()
    cred_dir = tmp_path / "sd" / "credentials" / "mcp"
    env = {
        **_isolated_user_home(tmp_path),
        "SPARKDATA_HOME": str(tmp_path / "sd"),
        "SPARKDATA_MCP_CREDENTIAL_DIR": str(cred_dir),
    }
    now_fixed = datetime(2026, 12, 11, 15, 0, 0, tzinfo=timezone.utc)

    # 1. missing 状态下 `auth status --check` 返回退出码 3
    assert (
        main(
            ["auth", "status", "--check"],
            environ=env,
            transport=mock_router,
            backend=backend,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 3
    )

    # 2. SPARKDATA_API_KEY 含空白 / SPARKDATA_API_KEY_FILE 正常与损坏
    s_bad_k = inspect_auth_status(environ={**env, "SPARKDATA_API_KEY": "bad space"}, backend=backend)
    assert s_bad_k.state == "invalid_credential_file"

    kf = tmp_path / "k.txt"
    kf.write_text(_tok("spk_", "g", 32), encoding="utf-8")
    s_ok_kf = inspect_auth_status(environ={**env, "SPARKDATA_API_KEY_FILE": str(kf)}, backend=backend)
    assert s_ok_kf.state == "configured"

    s_bad_kf = inspect_auth_status(
        environ={**env, "SPARKDATA_API_KEY_FILE": str(tmp_path / "missing_kf.txt")}, backend=backend
    )
    assert s_bad_kf.state == "invalid_credential_file"

    # 3. login.json 非字典、api_key_file 缺失、OAuth expired（离线 expired + 在线刷新终态 3 / 瞬时 6）
    cred_dir.mkdir(parents=True, exist_ok=True)
    login_file = cred_dir / "login.json"
    login_file.write_text("[1]", encoding="utf-8")
    assert inspect_auth_status(environ=env, backend=backend).state == "invalid_credential_file"

    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://spark-data.cn", "api_key_file": str(tmp_path / "gone.txt")},
        backend,
    )
    assert inspect_auth_status(environ=env, backend=backend).state == "invalid_credential_file"
    protected_write_json(
        login_file,
        {"mode": "api-key", "origin": "https://spark-data.cn", "api_key_file": str(kf)},
        backend,
    )
    assert inspect_auth_status(environ=env, backend=backend).state == "configured"

    time.sleep(0.01)
    protected_write_json(
        login_file,
        {
            "mode": "oauth",
            "origin": "https://spark-data.cn",
            "access_token": _tok("sda_", "e"),
            "refresh_token": _tok("sdr_", "e"),
            "expires_at": format_iso_utc(now_fixed - timedelta(minutes=5)),
        },
        backend,
    )
    assert inspect_auth_status(environ=env, backend=backend, now_fn=lambda: now_fixed).state == "expired"

    # 在线 `auth status --check` 刷新返回 503 -> 退出码 6；刷新返回 400 invalid_grant -> 退出码 3
    mock_router.set_handler(lambda _r: json_response({}, status=503))
    assert (
        main(
            ["auth", "status", "--check"],
            environ=env,
            transport=mock_router,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 6
    )

    mock_router.set_handler(lambda _r: json_response({"error": "invalid_grant"}, status=400))
    assert (
        main(
            ["auth", "status", "--check"],
            environ=env,
            transport=mock_router,
            backend=backend,
            now_fn=lambda: now_fixed,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 3
    )

    # 覆盖 run_auth_status_command 中 provider.resolve_for_request 抛 invalid_credential_file -> 2 分支
    mp = pytest.MonkeyPatch()
    mp.setattr(
        CredentialProvider,
        "resolve_for_request",
        lambda *_a, **_kw: (_ for _ in ()).throw(CredentialStateError("invalid_credential_file", "perm changed")),
    )
    try:
        assert (
            main(
                ["auth", "status", "--check"],
                environ=env,
                transport=mock_router,
                backend=backend,
                now_fn=lambda: now_fixed,
                out=io.StringIO(),
                err=io.StringIO(),
            )
            == 2
        )
    finally:
        mp.undo()
