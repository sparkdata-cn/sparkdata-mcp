"""MCP Server 实例装配：注册 9 个只读 Tool（含 ToolAnnotations）与 1 个 Quickstart Resource。"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
import time

from mcp.server import Server
from mcp.server.stdio import stdio_server
import mcp.types as types
from pydantic import AnyUrl
from sparkdata.transport import Transport

from .client_adapter import SparkDataAdapter
from .config import McpConfig, load_config
from .envelope import serialize_json
from .tools import SparkDataToolService

QUICKSTART_URI = "sparkdata://guide/quickstart"
QUICKSTART_NAME = "SparkData AI-Ready Query Protocol & Pitfall Checklist"
QUICKSTART_MIME = "text/markdown"

QUICKSTART_MARKDOWN = """# SparkData AI-Ready Query Protocol & Pitfall Checklist

1. **Standard 3-Step Anti-Hallucination Workflow**:
   - **Step 1 (Symbol Disambiguation)**: Call `resolve_symbol` first whenever the user gives a Chinese name or a bare 6-digit code. Never guess exchange prefixes for `000001` (`XSHG:000001` SSE Composite Index vs. `XSHE:000001` Ping An Bank) or `000300` (`XSHG:000300` CSI 300 Index).
   - **Step 2 (Schema Self-Discovery)**: Before calling `query_operation`, run `search_data_catalog` and `describe_operation` to confirm exact case-sensitive input names and field units.
   - **Step 3 (Verify `contract_meta`)**: Read top-level `contract_meta` on every response to confirm `units` (`CNY`/`shares` vs. `10k_CNY`/`10k_shares`), `adjustment` (`raw`/`forward`/`backward`), `truncated`, and `pit_note` (align corporate financial statements by actual announcement dates via `FinanceReportDisclosure`).
2. **Tool Boundary**:
   - Use `sparkdata-mcp` for interactive lookups, short bar previews (`<=250` bars), and single-page spot checks (`<=200` rows).
   - For multi-year full-market backtest ingestion, guide the user to run `pip install "sparkdata[pandas]"` locally and persist to Parquet or DuckDB.
3. **Credential Hygiene**:
   - Sign in once in a terminal via `sparkdata-mcp login` (or `uvx sparkdata-mcp login`) using website OAuth so no plaintext secret is needed in `mcp.json`, or configure `SPARKDATA_API_KEY` via environment variable. Never ask the user to paste plaintext API keys into chat.
"""

READ_ONLY_ANNOTATIONS = types.ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)


def build_tool_definitions() -> list[types.Tool]:
    """构造全部 9 个只读 MCP 工具的精确 JSON Schema 与只读注解。"""

    return [
        types.Tool(
            name="resolve_symbol",
            description=(
                "Resolve a China A-share, index, ETF, or mutual fund Chinese name, alias, or 6-digit code "
                "into canonical XSHG:/XSHE:/XBSE: instrument IDs. Works without credentials on the public pool "
                "and code rules; unlocks full-market resolution after running 'sparkdata-mcp login' (website OAuth) "
                "or configuring SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Security Chinese short name, alias, or code (e.g. '贵州茅台', '000001', '600519').",
                    },
                    "asset_type": {
                        "type": "string",
                        "enum": ["equity", "etf", "index", "fund"],
                        "description": "Optional asset class filter to disambiguate colliding codes like 000001.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10,
                        "default": 5,
                        "description": "Maximum candidate count (1..10).",
                    },
                },
                "required": ["query"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="preview_public_daily_bars",
            description=(
                "Keyless public preview: omit symbol to list supported demo instruments, or pass a symbol "
                "(e.g. 'XSHG:000001') to fetch up to 120 recent unadjusted daily OHLCV bars in ascending date order."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "symbol": {
                        "type": "string",
                        "description": "Optional canonical symbol from the public demo whitelist (e.g. 'XSHG:000001').",
                    },
                    "start_date": {
                        "type": "string",
                        "description": "Optional inclusive start date (YYYY-MM-DD).",
                    },
                    "end_date": {
                        "type": "string",
                        "description": "Optional inclusive end date (YYYY-MM-DD).",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 120,
                        "default": 30,
                        "description": "Most recent bar count to keep (1..120).",
                    },
                },
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="get_latest_quotes",
            description=(
                "Fetch latest normalized quote snapshots (volume in shares, turnover in CNY yuan) "
                "for 1..20 canonical China A-share, ETF, or index symbols. Requires authentication via "
                "'sparkdata-mcp login' (website OAuth) or SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "symbols": {
                        "oneOf": [
                            {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20},
                            {"type": "string"},
                        ],
                        "description": "List or comma-separated canonical symbols (e.g. ['XSHG:000001', 'XSHG:600519']).",
                    }
                },
                "required": ["symbols"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="get_market_bars",
            description=(
                "Fetch normalized historical OHLCV bars (1d/1w/1M) with explicit adjustment (raw/forward/backward) "
                "for 1..10 symbols within a 730-day window (up to 250 most recent bars). Requires authentication via "
                "'sparkdata-mcp login' (website OAuth) or SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "symbols": {
                        "oneOf": [
                            {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 10},
                            {"type": "string"},
                        ],
                        "description": "1..10 canonical symbols (e.g. ['XSHG:600519']).",
                    },
                    "start_date": {"type": "string", "description": "Inclusive start date (YYYY-MM-DD)."},
                    "end_date": {"type": "string", "description": "Inclusive end date (YYYY-MM-DD)."},
                    "timeframe": {
                        "type": "string",
                        "enum": ["1d", "1w", "1M"],
                        "default": "1d",
                        "description": "Bar interval: 1d (daily), 1w (weekly), or 1M (monthly).",
                    },
                    "adjustment": {
                        "type": "string",
                        "enum": ["raw", "forward", "backward"],
                        "default": "raw",
                        "description": "Price adjustment mode (equities support all three; indices/ETFs use raw).",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 250,
                        "default": 60,
                        "description": "Most recent bar rows to return in ascending time order (1..250).",
                    },
                },
                "required": ["symbols", "start_date", "end_date"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="search_data_catalog",
            description=(
                "Keyless discovery across SparkData's 8 modules (basic, financial, valuation, capital, "
                "index_sector, fund, research, intraday). Returns launched operation summaries."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "query": {"type": "string", "maxLength": 64, "description": "Optional keyword filter."},
                    "module": {
                        "type": "string",
                        "enum": [
                            "basic",
                            "financial",
                            "valuation",
                            "capital",
                            "index_sector",
                            "fund",
                            "research",
                            "intraday",
                        ],
                        "description": "Optional module code filter.",
                    },
                    "category": {"type": "string", "maxLength": 64, "description": "Optional category ID filter."},
                    "page": {"type": "integer", "minimum": 1, "default": 1},
                    "page_size": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
                },
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="describe_operation",
            description=(
                "Keyless schema inspection for one exact structured operation (e.g. 'FinancialStatement', "
                "'AStockCashFlow', 'IndustryCapitalFlow'). Always call this before query_operation."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "description": "Exact operation identifier from search_data_catalog.",
                    }
                },
                "required": ["operation"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="get_index_constituents",
            description=(
                "Query constituent stocks and weights for a mainland index (e.g. '000300.SH' or 'XSHG:000300') "
                "with optional historical end_date for point-in-time survivorship-bias-free checks. Requires "
                "authentication via 'sparkdata-mcp login' (website OAuth) or SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "index_code": {
                        "type": "string",
                        "description": "Index code such as '000300.SH' or 'XSHG:000300'.",
                    },
                    "end_date": {
                        "type": "string",
                        "description": "Optional historical snapshot date (YYYY-MM-DD).",
                    },
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
                "required": ["index_code"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="get_stock_industry",
            description=(
                "Query industry classifications across 6 standards (Shenwan SW2021 6-digit codes like 480000, "
                "CSRC, CITIC, CSI, GICS, National Economy) for 1..20 A-share stocks. Requires authentication via "
                "'sparkdata-mcp login' (website OAuth) or SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "symbols": {
                        "oneOf": [
                            {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20},
                            {"type": "string"},
                        ],
                        "description": "1..20 A-share symbols (e.g. ['XSHG:600519', '600036.SH']).",
                    },
                    "standard": {
                        "type": "string",
                        "description": "Optional taxonomy standard filter.",
                    },
                },
                "required": ["symbols"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
        types.Tool(
            name="query_operation",
            description=(
                "Execute a single-page read-only call (<=200 rows) to a launched structured operation "
                "and return flat unpacked records with contract_meta. Requires authentication via "
                "'sparkdata-mcp login' (website OAuth) or SPARKDATA_API_KEY."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "operation": {
                        "type": "string",
                        "description": "Exact operation name inspected via describe_operation.",
                    },
                    "parameters": {
                        "type": "object",
                        "description": "Operation request parameters matching describe_operation inputs.",
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "default": 50,
                        "description": "Maximum rows returned in this interactive call (1..200).",
                    },
                },
                "required": ["operation"],
            },
            annotations=READ_ONLY_ANNOTATIONS,
        ),
    ]


def create_server(
    config: McpConfig | None = None,
    *,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[Server, SparkDataToolService]:
    """创建并注册好全部只读 Tool 与 Quickstart Resource 的 MCP Server 实例。"""

    resolved_config = load_config() if config is None else config
    adapter = SparkDataAdapter(resolved_config, transport=transport)
    service = SparkDataToolService(adapter, clock=clock)
    server = Server("sparkdata-mcp")
    tools_list = build_tool_definitions()
    quickstart_url = AnyUrl(QUICKSTART_URI)

    @server.list_tools()
    async def handle_list_tools() -> list[types.Tool]:
        return list(tools_list)

    @server.list_resources()
    async def handle_list_resources() -> list[types.Resource]:
        return [
            types.Resource(
                uri=quickstart_url,
                name=QUICKSTART_NAME,
                description="Concise 3-step anti-hallucination query protocol, unit/PIT checks, and SDK vs. MCP boundaries.",
                mimeType=QUICKSTART_MIME,
            )
        ]

    @server.read_resource()
    async def handle_read_resource(uri: AnyUrl) -> str:
        if str(uri) != QUICKSTART_URI:
            raise ValueError(f"Unknown resource URI: {uri}")
        return QUICKSTART_MARKDOWN

    async def handle_call_tool(req: types.CallToolRequest) -> types.ServerResult:
        payload, is_error = service.execute_tool(req.params.name, req.params.arguments)
        result = types.CallToolResult(
            content=[types.TextContent(type="text", text=serialize_json(payload))],
            isError=is_error,
        )
        return types.ServerResult(result)

    server.request_handlers[types.CallToolRequest] = handle_call_tool
    return server, service


async def run_stdio_server(
    *,
    config: McpConfig | None = None,
    transport: Transport | None = None,
) -> None:
    """在本机纯净 stdio 通道上运行 MCP JSON-RPC 服务循环。"""

    server, _ = create_server(config, transport=transport)
    init_options = server.create_initialization_options()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, init_options)
