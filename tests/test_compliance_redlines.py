"""开源仓库通用凭据（含 OAuth 令牌前缀）、本机路径、极限词与仓库归属安全自检单测。"""

from __future__ import annotations

from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parents[1]
SELF_PATH = Path(__file__).resolve()

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "build", "dist", "htmlcov", ".venv", "venv"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".whl", ".gz"}

LOCAL_PATH_RE = re.compile(
    r"[A-Za-z]:\\Users\\|/(?:Users|home)/[A-Za-z0-9._-]+|/mnt/[a-z]/[A-Za-z0-9._-]+|~/Documents",
    re.IGNORECASE,
)
SECRET_TOKEN_RE = re.compile(
    r"sk-[A-Za-z0-9_-]{20,}|"
    r"(?:spk|sda|sdr|sdd)_[A-Za-z0-9_-]{24,}|"
    r"adm_[A-Za-z0-9_-]{24,}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"LTAI[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
PERSONAL_EMAIL_RE = re.compile(r"@(?:gmail|qq|163|126|foxmail)\.com", re.IGNORECASE)
SUPERLATIVE_AD_RE = re.compile(r"首选|最优|最安全|最全|稳赚|零延迟|永久免费")
GITHUB_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.-]+))?", re.IGNORECASE)


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or path.resolve() == SELF_PATH:
            continue
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        files.append(path)
    return sorted(files)


def test_no_local_paths_secrets_superlatives_or_personal_emails() -> None:
    violations: list[str] = []
    for file_path in _iter_repo_text_files():
        rel = file_path.relative_to(REPO_ROOT)
        text = file_path.read_text(encoding="utf-8")
        if LOCAL_PATH_RE.search(text):
            violations.append(f"{rel}: matched local machine path")
        if SECRET_TOKEN_RE.search(text):
            violations.append(f"{rel}: matched potential credential token")
        if PERSONAL_EMAIL_RE.search(text):
            violations.append(f"{rel}: matched personal email domain")
        if SUPERLATIVE_AD_RE.search(text):
            violations.append(f"{rel}: matched prohibited superlative expression")
    assert violations == [], f"Sanitization check failed: {violations}"


def test_github_links_belong_solely_to_official_org() -> None:
    unexpected: list[str] = []
    for file_path in _iter_repo_text_files():
        rel = file_path.relative_to(REPO_ROOT)
        text = file_path.read_text(encoding="utf-8")
        for match in GITHUB_URL_RE.finditer(text):
            owner = match.group(1)
            if owner.lower() != "sparkdata-cn":
                unexpected.append(f"{rel}: non-official GitHub owner {owner!r}")
    assert unexpected == [], f"Unexpected GitHub URLs found: {unexpected}"


def test_package_versions_stay_synchronized() -> None:
    import json

    from sparkdata_mcp import __version__
    from sparkdata_mcp.auth import MCP_VERSION as AUTH_VERSION
    from sparkdata_mcp.client_adapter import MCP_VERSION as ADAPTER_VERSION

    pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.MULTILINE)
    assert match is not None
    pyproject_ver = match.group(1)

    server_meta = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert __version__ == pyproject_ver
    assert AUTH_VERSION == pyproject_ver
    assert ADAPTER_VERSION == pyproject_ver
    assert server_meta["version_detail"]["version"] == pyproject_ver
    assert server_meta["packages"][0]["version"] == pyproject_ver
