# SparkData 官方只读 MCP 服务端（`sparkdata-mcp`）

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-sparkdata-cn-sparkdata-mcp-d1a1561f/badge.svg)](https://www.tensorblock.co/mcp/servers/github-sparkdata-cn-sparkdata-mcp-d1a1561f)

[English](https://github.com/sparkdata-cn/sparkdata-mcp/blob/main/README.md)

面向 **[SparkData](https://spark-data.cn)** 结构化市场与公司财务数据的官方轻量本地只读 **MCP（Model Context Protocol）** 服务端——通过本机 `stdio` 标准协议，让 Claude Desktop、Cursor、Antigravity、Windsurf、Cline、Cherry Studio 等支持 MCP 的客户端实现 **“免手填密钥、零代码即连”** 直查中国 A 股、指数与公募基金/ETF 数据。

> **纯本机 `stdio` 只读适配层** — 采用 `Apache-2.0` 开源协议，零网络端口监听，底层复用官方零依赖 [`sparkdata`](https://pypi.org/project/sparkdata/) Python SDK（`>=0.2.2`），原生支持 `sparkdata-mcp login` 官网跳转 OAuth 授权与长驻自动续期，内置证券简称/代码一步消歧与 `contract_meta` 单位、复权及财报披露日（PIT）防幻觉契约信封。

---

## 核心工程特性

1. **官网 OAuth 登录**。4 个发现和预览工具免注册可用。按下文在终端登录一次，即可使用 SparkData 账号，无需在 `mcp.json` 填写 API Key，也无需占用 API Key 槽位。
2. **协议层消除证券编码幻觉**：内置 `resolve_symbol` 对接现网消歧服务与沪深北号段防呆规则——输入 `"贵州茅台"` 一步解析为 `"XSHG:600519"`；输入未带前缀的歧义代码 `"000001"` 时强制返回双候选（上证指数 `XSHG:000001` 与平安银行 `XSHE:000001`），杜绝模型盲猜前缀。
3. **协议层消除单位与复权口径幻觉**：所有数据工具统一返回 `{ "data": ..., "contract_meta": ... }`，显式携带币种与单位（`元/股` vs `万元/万股`）、复权口径（`raw` / `forward` / `backward`）、实际返回行数、截断标记与时间范围。

---

## 快速配置指南

### 方式一（推荐）用 `uvx` 跳转官网 OAuth 登录，配置无需填写密钥

当前安装命令使用 GitHub 仓库作为包源。

1. 在终端运行一次官网登录授权（凭据以 Unix `0600` 或 Windows 当前用户纯 SID 独占权限保存于 `~/.sparkdata/credentials/mcp/login.json` 或 `%USERPROFILE%\.sparkdata\credentials\mcp\login.json`，长驻会话自动跨进程双检锁无感续期）：

```bash
uvx --from git+https://github.com/sparkdata-cn/sparkdata-mcp.git sparkdata-mcp login
```

2. 将以下极简免 `env` 配置加入客户端的 MCP 配置文件（如 `claude_desktop_config.json`、`.cursor/mcp.json` 或编辑器 MCP 设置）：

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

> 如需先匿名体验，可跳过第 1 步。之后运行登录命令，下一次调用工具时会读取已保存的登录状态。

### 方式二：环境变量 `SPARKDATA_API_KEY` 配置（适用于 CI 或无浏览器环境）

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

### 方式三：标准 `pip` 安装 + `python -m` 启动

```bash
# 从 GitHub 安装
pip install git+https://github.com/sparkdata-cn/sparkdata-mcp.git

# 跳转官网 OAuth 登录并执行连通性自检（绝不回显凭据明文）
sparkdata-mcp login
sparkdata-mcp --check
```

随后在客户端配置中使用标准模块方式启动：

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

## CLI 认证与诊断命令速查表

| 命令 | 用途说明 |
| --- | --- |
| `sparkdata-mcp` | 启动本机纯净 `stdio` MCP JSON-RPC 服务（无参数默认行为） |
| `sparkdata-mcp login` | 发起官网 OAuth 设备流登录（支持 `--no-browser` 无桌面打印链接、`--tenant-id UUID` 锁定指定租户空间） |
| `sparkdata-mcp login --mode api-key` | 通过终端交互隐藏输入、`--api-key-file PATH` 或 `--api-key-stdin` 在线校验并受保护保存 API Key（不接受命令行明文参数） |
| `sparkdata-mcp auth status [--check]` | 离线查看当前生效凭据源与状态；加 `--check` 执行零计费在线身份与自动刷新核验 |
| `sparkdata-mcp logout [--local-only]` | 吊销远端 OAuth 授权并清理本机 `login.json`（`--local-only` 仅清理本机文件） |
| `sparkdata-mcp --check` | 校验配置、输出脱敏认证状态并执行一次免登录公开标的连通性探测 |

---

## 9 个只读 Tool 与 1 个内置指南 Resource

全部 9 个工具均显式声明 `readOnlyHint=true`、`destructiveHint=false`、`idempotentHint=true`，严格物理隔离任何写操作、账单或密钥管理接口。

| 序号 | Tool 名称 | 免登录可用 | 核心用途与交互边界 |
| :---: | --- | :---: | --- |
| 1 | `resolve_symbol` | **是**（免登录查公开池+号段规则；登录后查全市场） | 将证券中文简称、别名或 6 位代码消歧为规范 `XSHG:` / `XSHE:` / `XBSE:` 证券 ID |
| 2 | `preview_public_daily_bars` | **是** | 查看免注册公开试查池清单，或免登录预览单标的最近 1~120 根未复权日线 |
| 3 | `get_latest_quotes` | 否（需登录或 Key） | 批量查询最多 20 只沪深北证券的最新规范化行情快照 |
| 4 | `get_market_bars` | 否（需登录或 Key） | 查询规范化 `1d` / `1w` / `1M` K 线（支持 `raw` / `forward` / `backward` 复权，单次跨度 ≤730 天、返回最近 ≤250 根） |
| 5 | `search_data_catalog` | **是** | 按关键词、模块（8 大在售模块）或分类分页检索已上线结构化数据操作 |
| 6 | `describe_operation` | **是** | 查看单个结构化接口精简后的精确入参、返回字段、单位说明与单次限额 |
| 7 | `get_index_constituents` | 否（需登录或 Key） | 查询指数成分股与权重（支持传入历史 `end_date` 还原历史时点截面，消除幸存者偏差） |
| 8 | `get_stock_industry` | 否（需登录或 Key） | 查询 6 套行业分类体系（申万分类采用 SW2021 标准并返回 `480000` 等 6 位行业代码） |
| 9 | `query_operation` | 否（需登录或 Key） | 对任意已上线专题接口执行单页安全只读查询（≤200 行），自动解包返回平坦记录行列表 |

- **内置只读指南 Resource**：`sparkdata://guide/quickstart` —— 提供标准三步防幻觉查询纪律与工具分工清单。

---

## 官方工具矩阵与场景分工

| 官方开源/客户端资产 | 适用场景 | 运行形态 |
| --- | --- | --- |
| **`sparkdata-mcp`（本仓库）** | 对话窗口内即时查验快照、短周期 K 线（≤250 根）、简称消歧、目录与字段契约自省、小批量专题数据核对（≤200 行） | 本机 `stdio` MCP 原生工具调用（免写脚本） |
| **[`sparkdata` Python SDK 与示例仓](https://github.com/sparkdata-cn/sparkdata-examples)** | 全市场数年历史回测数据同步、长跨度自动分段与分页、本地 Parquet / DuckDB / SQLite 落盘管线 | 本地 Python 脚本、Notebook 或 `sparkdata-cli` |
| **[`SparkData Studio`](https://github.com/sparkdata-cn/sparkdata-studio)** | 个人开源本地量化研究工作台（交易纪律宪法、AI 策略代码静态 AST 沙箱、A 股 T+1 / 100 股整手 / 涨跌停规则本地回测） | 单二进制本地桌面/Web 工作台（`127.0.0.1:8787`） |

---

## 凭据优先级、环境变量与安全边界

凭据解析优先级：`SPARKDATA_API_KEY` → `SPARKDATA_API_KEY_FILE` → 本机 `sparkdata-mcp login` 持久会话（`~/.sparkdata/credentials/mcp/login.json`）→ 匿名免登录模式。

如需单独存放凭据，可将 `SPARKDATA_MCP_CREDENTIAL_DIR` 配置为受保护的目录。终端与 MCP 客户端应使用相同的凭据目录。同一凭据目录共用一把锁，锁文件存放在 `~/.sparkdata/locks`。使用自定义凭据目录时，请先退出旧版 MCP 进程再升级，让所有进程使用同一把锁。

| 环境变量 | 必填 | 默认值 | 校验规则与安全保护 |
| --- | :---: | --- | --- |
| `SPARKDATA_API_KEY` | 否 | `""` | 只读数据 API Key（显式设置时优先于本机登录会话）；全程严禁在任何日志、`repr()`、`--check` 自检或报错体中输出任何明文字符（请勿在聊天框直接粘贴明文密钥）。 |
| `SPARKDATA_API_KEY_FILE` | 否 | `""` | 受保护 API Key 文件路径（强制校验非符号链接与 Unix `0600` / Windows 当前用户独占权限）。 |
| `SPARKDATA_BASE_URL` | 否 | `https://spark-data.cn` | 内置严格抗 SSRF 白名单：正式地址仅允许合法公网 `https://` 域名（拒绝纯 IP 直连、内网保留段与含账号密码的 URL），仅对本地联调显式放行 `http://127.0.0.1` 与 `http://localhost`。 |
| `SPARKDATA_TIMEOUT` | 否 | `20.0` | 单次 HTTP 请求超时秒数（允许范围 `1.0 ~ 60.0` 秒）。 |

---

## 开源许可与说明

本项目采用 [Apache License, Version 2.0](https://github.com/sparkdata-cn/sparkdata-mcp/blob/main/LICENSE) 开源许可证发布。

说明：本文仅讨论数据接口与开发工程实践，示例代码与标的仅作技术演示，不构成投资建议。
