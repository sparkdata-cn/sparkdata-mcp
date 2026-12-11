"""支持通过 `python -m sparkdata_mcp` 直接启动本机 stdio MCP 服务。"""

from __future__ import annotations

import sys

from .cli import main


def _run_module() -> int:
    return main()


if __name__ == "__main__":
    sys.exit(_run_module())
