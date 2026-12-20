# SparkData MCP Server (`sparkdata-mcp`)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-sparkdata-cn-sparkdata-mcp-d1a1561f/badge.svg)](https://www.tensorblock.co/mcp/servers/github-sparkdata-cn-sparkdata-mcp-d1a1561f)

[中文文档](https://github.com/sparkdata-cn/sparkdata-mcp/blob/main/README.zh-CN.md)

Official lightweight local read-only **Model Context Protocol (MCP)** server for **[SparkData](https://spark-data.cn)** — connecting Claude Desktop, Cursor, Antigravity, Windsurf, Cline, Cherry Studio, and other MCP-compatible agents to structured China A-share, index, and mutual fund / ETF market & corporate data over local `stdio`.

> **Read-only local `stdio` adapter** — Apache-2.0 licensed, zero network listening ports, built on the zero-dependency [`sparkdata`](https://pypi.org/project/sparkdata/) Python SDK (`>=0.2.2`), with one-command website OAuth sign-in (`sparkdata-mcp login`), automatic symbol disambiguation, and inline unit / adjustment / point-in-time (PIT) `contract_meta` envelopes.

---

## Why `sparkdata-mcp`?

1. **Website OAuth sign-in**. Four discovery and preview tools work without sign-up. Sign in once as shown below to use your SparkData account without putting an API key in `mcp.json` or using an API key slot.
2. **Eliminates ticker prefix hallucinations**: `resolve_symbol` resolves Chinese short names (such as `"贵州茅台"` or `"沪深300"`) and explicitly flags cross-exchange code collisions such as `"000001"` (`XSHG:000001` SSE Composite Index vs. `XSHE:000001` Ping An Bank) instead of silently guessing.
3. **Eliminates unit, adjustment & PIT hallucinations**: Every data tool returns `{ "data": ..., "contract_meta": ... }`, propagating server-verified units (`CNY` / `shares` vs. `10k_CNY` / `10k_shares`), price adjustment (`raw` / `forward` / `backward`), date ranges, truncation status, and PIT filing-date guidance.

---

## Quick Configuration

### Option A (Recommended): Website OAuth Login via `uvx` + Secret-Free JSON

The current installation commands use the GitHub repository as the package source.

1. Run once in a terminal to authorize in your browser (credentials are stored locally under `~/.sparkdata/credentials/mcp/login.json` or `%USERPROFILE%\.sparkdata\credentials\mcp\login.json` with strict owner-only permissions and automatic background token rotation):

```bash
uvx --from git+https://github.com/sparkdata-cn/sparkdata-mcp.git sparkdata-mcp login
```

2. Add this minimal `env`-free block to your MCP client configuration (`claude_desktop_config.json`, `.cursor/mcp.json`, or your IDE's MCP settings):

```json
{
  "mcpServers": {
    "sparkdata": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sparkdata-cn/sparkdata-mcp.git", "sparkdata-mcp"]
    }
  }
}
```

> For anonymous preview, skip step 1. Running the login command later takes effect on the next tool call.

### Option B: Environment Variable `SPARKDATA_API_KEY` (CI / Headless)

```json
{
  "mcpServers": {
    "sparkdata": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/sparkdata-cn/sparkdata-mcp.git", "sparkdata-mcp"],
      "env": {
        "SPARKDATA_API_KEY": "your_api_key_here"
      }
    }
  }
}
```

### Option C: Standard `pip` + `python -m`

```bash
pip install git+https://github.com/sparkdata-cn/sparkdata-mcp.git
sparkdata-mcp login
sparkdata-mcp --check
```

```json
{
  "mcpServers": {
    "sparkdata": {
      "command": "python",
      "args": ["-m", "sparkdata_mcp"]
    }
  }
}
```

---

## CLI Authentication & Diagnostics Quick Reference

| Command | Description |
| --- | --- |
| `sparkdata-mcp` | Start the local `stdio` MCP JSON-RPC server (default when invoked without flags or subcommands) |
| `sparkdata-mcp login` | Launch website OAuth device authorization (`--no-browser` for SSH/headless, `--tenant-id UUID` to pin a workspace) |
| `sparkdata-mcp login --mode api-key` | Save a verified API key locally via interactive prompt, `--api-key-file PATH`, or `--api-key-stdin` (no plaintext CLI flag) |
| `sparkdata-mcp auth status [--check]` | Inspect active credential source/mode offline, or add `--check` for a zero-cost live identity check |
| `sparkdata-mcp logout [--local-only]` | Revoke the remote OAuth grant and remove local `login.json` |
| `sparkdata-mcp --check` | Validate configuration, report redacted auth status, and run a keyless public connectivity probe |

---

## Read-Only Tools (9) & Quickstart Resource (1)

All 9 tools are annotated with `readOnlyHint=true`, `destructiveHint=false`, and `idempotentHint=true`. No account, billing, or write endpoints are exposed.

| # | Tool | Keyless? | Purpose |
| :---: | --- | :---: | --- |
| 1 | `resolve_symbol` | **Yes** (public pool + code rules; full market when signed in) | Resolve Chinese security names, aliases, or 6-digit codes into canonical `XSHG:` / `XSHE:` / `XBSE:` IDs |
| 2 | `preview_public_daily_bars` | **Yes** | List public demo instruments or preview up to 120 unadjusted daily bars without signing in |
| 3 | `get_latest_quotes` | Auth required | Fetch latest normalized quote snapshots for up to 20 mainland China securities |
| 4 | `get_market_bars` | Auth required | Fetch normalized `1d` / `1w` / `1M` OHLCV bars (`raw` / `forward` / `backward`, up to 250 bars within 730 days) |
| 5 | `search_data_catalog` | **Yes** | Search launched structured operations across all 8 modules (`basic`, `financial`, `valuation`, `capital`, `index_sector`, `fund`, `research`, `intraday`) |
| 6 | `describe_operation` | **Yes** | Inspect sanitized input parameters, output fields, units, and per-call limits of one exact operation |
| 7 | `get_index_constituents` | Auth required | Query index constituent stocks and weights with optional historical `end_date` for survivorship-bias-free checks |
| 8 | `get_stock_industry` | Auth required | Query 6 industry classification standards (including Shenwan SW2021 6-digit industry codes such as `480000`) |
| 9 | `query_operation` | Auth required | Execute a single-page read-only call (`<=200` rows) to any launched structured operation with automatic flat-row extraction |

- **Built-in MCP Resource**: `sparkdata://guide/quickstart` — concise 3-step anti-hallucination query protocol and tool division guidelines.

---

## Choosing the Right SparkData Tool

| Official Asset | Best For | Runtime Surface |
| --- | --- | --- |
| **`sparkdata-mcp` (this repo)** | Interactive chat lookup, symbol disambiguation, schema inspection, short K-line previews (`<=250` bars), and spot checks (`<=200` rows) | Local `stdio` MCP JSON-RPC |
| **[`sparkdata` Python SDK & Examples](https://github.com/sparkdata-cn/sparkdata-examples)** | Multi-year full-market backtest ingestion, automatic range splitting & pagination, local Parquet / DuckDB / SQLite pipelines | Python scripts, Notebooks, or `sparkdata-cli` |
| **[`SparkData Studio`](https://github.com/sparkdata-cn/sparkdata-studio)** | Local open-source personal quant research workbench with AST-sandboxed Python strategies and China A-share T+1 / 100-share lot backtesting | Single-binary local desktop/web app (`127.0.0.1:8787`) |

---

## Environment Variables & Credential Precedence

Credential precedence: `SPARKDATA_API_KEY` → `SPARKDATA_API_KEY_FILE` → saved `sparkdata-mcp login` session (`~/.sparkdata/credentials/mcp/login.json`) → anonymous keyless mode.

Set `SPARKDATA_MCP_CREDENTIAL_DIR` to a protected directory if you keep credentials separately. The CLI and the MCP client must use the same directory. Locks are shared by credential directory and stored under `~/.sparkdata/locks`. If you use a custom directory, stop earlier MCP processes before upgrading so all processes use the same lock.

| Variable | Required | Default | Description |
| --- | :---: | --- | --- |
| `SPARKDATA_API_KEY` | No | `""` | Read-only API key override. Never echoed in logs, `repr()`, CLI `--check`, or error payloads. |
| `SPARKDATA_API_KEY_FILE` | No | `""` | Path to an owner-only (`0600` / current-user SID DACL) file containing a read-only API key. |
| `SPARKDATA_BASE_URL` | No | `https://spark-data.cn` | SSRF-guarded origin allowlist: permits `https://` public DNS domains only (rejects raw IP literals, private subnets, and URL userinfo), plus explicit `http://127.0.0.1` / `http://localhost` for local testing. |
| `SPARKDATA_TIMEOUT` | No | `20.0` | Per-request HTTP timeout in seconds (`1.0` to `60.0`). |

---

## License & Disclaimer

Licensed under the [Apache License, Version 2.0](https://github.com/sparkdata-cn/sparkdata-mcp/blob/main/LICENSE).

Note: This documentation and MCP server cover read-only market data interfaces and engineering practices only; sample code and symbols are for technical demonstration and do not constitute investment advice.
