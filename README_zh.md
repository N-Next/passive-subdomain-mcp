# passive-subdomain-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Glama MCP Server](https://glama.ai/mcp/servers/N-Next/passive-subdomain-mcp/badges/score.svg)](https://glama.ai/mcp/servers/N-Next/passive-subdomain-mcp)

[English](README.md) | **简体中文**

**免 Key、零目标触碰的被动子域名收集 MCP Server**。  
将 13 个免费公开数据源（证书透明度、被动 DNS、网页存档、情报聚合）打包为极简 stdio JSON-RPC 2.0 服务，运行时仅依赖 `httpx`，让 AI Agent 在授权侦察的第一步就能直接拿到干净的子域名列表与多源溯源账本。

## 为什么做这个工具（核心优势）

- **真免 Key，开箱即用**：不依赖 FOFA / Shodan / VirusTotal / GitHub Token，装好就能给 Claude Desktop、Cursor、Antigravity、Codex 调用。
- **零目标触碰（严格被动）**：所有请求均为发往第三方数据集的 HTTPS `GET`——**不解析目标 DNS、不扫端口、不发包探测目标 Web**，适合前期纯情报梳理。
- **极简单依赖，不拉全家桶**：运行时只依赖 `httpx`，甚至不强制拉取官方 `mcp` SDK（Python 标准库 ~200 行实现完整 MCP stdio JSON-RPC 2.0），也不需要 MongoDB 或 Redis。
- **失败不装瞎，单源不连坐**：大多数脚本遇到某个免费源 503 或超时就直接跳过或当成“没子域名”。这里把 `success` / `empty` / `failed` / `skipped` 分开记账；某个源连续挂掉只熔断它自己，后面还活着的源照常运行。
- **不被本机代理坑**：默认 `trust_env=False` 直连，防止本地失效的代理环境变量把超时或不通返回成假状态；需要走代理时通过 `PASSIVE_SUBDOMAIN_MCP_TRUST_ENV=1` 或 `--trust-env` 显式打开。
- **每条结果可溯源**：返回去重后且严格属于授权根域的 `subdomains` 的同时，附带 `provenance`（每个子域名由哪些源命中）及各源耗时与状态明细。

## 与 `subfinder` / `ksubdomain` / `amass` 的定位对比

| 工具 | 核心定位 | 是否需要 API Key | 是否直接触碰目标 DNS/IP | 原生 AI Agent MCP 接入 |
| --- | --- | --- | --- | --- |
| **`passive-subdomain-mcp`** | AI Agent 侦察第一步（**OSINT / 暴露面梳理 / Bug Bounty** 被动收集） | **不需要（0 Key）** | **否（100% 第三方 HTTPS GET）** | **是（原生 stdio MCP）** |
| **`subfinder`** | 高覆盖率 CLI 被动子域聚合器 | 可选（配付费 Key 更全） | 仅被动源 | 否（需另包 CLI） |
| **`ksubdomain`** | 超高速无状态主动 DNS 爆破 | 不需要 | **是（主动发 DNS 包）** | 否 |
| **`amass`** | 重型攻击面测绘框架 | 可选 | 可配置 | 否 |

> **互补用法**：让 AI Agent 第一步先用 `passive-subdomain-mcp` 零配置、零打扰地捞出公开子域与来源账本；需要更全覆盖或主动 DNS 爆破时，再把授权目标交给 `subfinder` 或 `ksubdomain`。

## MCP 工具

| 工具 | 作用 |
| --- | --- |
| `passive_subdomain_list_sources()` | 列出全部 13 个免 Key 源、默认超时、权重与端点（不联网）。 |
| `passive_subdomain_collect(domain, sources?, timeout_s?, interval_s?, limit?)` | 对根域执行被动子域收集，返回 `{domain, subdomains, count, total_found, truncated, sources_status, provenance}`。 |

## 13 个免 Key 数据源

| 源 | 类型 | 默认超时 | 权重 | 端点（示意） |
| --- | --- | --- | --- | --- |
| `crtsh` | 证书透明度 | 20s | 3 | `crt.sh/?q=%.{domain}&output=json` |
| `certspotter` | 证书透明度 | 20s | 3 | `api.certspotter.com/v1/issuances` |
| `anubis` | 被动子域 API | 15s | 2 | `anubisdb.com/anubis/subdomains/{domain}` |
| `hackertarget` | Hostsearch CSV | 20s | 2 | `api.hackertarget.com/hostsearch/` |
| `rapiddns` | 被动 DNS 页面 | 20s | 2 | `rapiddns.io/subdomain/{domain}` |
| `robtex` | 被动 DNS（NDJSON） | 20s | 2 | `freeapi.robtex.com/pdns/forward/{domain}` |
| `otx` | AlienVault OTX | 20s | 2 | `otx.alienvault.com/.../passive_dns` |
| `urlscan` | urlscan.io 搜索 | 20s | 2 | `urlscan.io/api/v1/search/` |
| `wayback` | Wayback CDX | 20s | 1 | `web.archive.org/cdx/search/cdx` |
| `commoncrawl` | CommonCrawl 索引 | 20s | 1 | `index.commoncrawl.org` |
| `subdomaincenter` | 免费子域 API | 15s | 2 | `api.subdomain.center/?domain={domain}` |
| `myssl` | MySSL 证书/子域 | 20s | 2 | `myssl.com/api/v1/discover_sub_domain` |
| `hudsonrock` | 情报 URL 聚合 | 20s | 2 | `cavalier.hudsonrock.com/api/json/v2/...` |

> 权重只是置信度提示（证书类 > 被动 DNS > 网页抓取），不会丢弃低权重结果。
> 单源超时硬上限 20 秒；`timeout_s` 可覆盖但同样被限制在 1–20 秒。

## 安装

```bash
# 推荐：隔离安装并生成命令行入口
pipx install .

# 或使用 uv
uv tool install .

# 或开发模式安装
python -m venv .venv && .venv/bin/pip install -e .
```

不安装也可直接从源码运行（仅需当前环境有 `httpx`）：

```bash
PYTHONPATH=src python -m passive_subdomain_mcp
```

## 客户端配置

无参数启动即为 MCP stdio 服务器。若已通过 `pipx install` 安装，可将 `"command"` 直接写成 `"passive-subdomain-mcp"` 并省略 `"args"`。

**Claude Desktop** — `claude_desktop_config.json`（macOS：`~/Library/Application Support/Claude/`，Windows：`%APPDATA%\Claude\`）：

```json
{
  "mcpServers": {
    "passive-subdomain": {
      "command": "python",
      "args": ["-m", "passive_subdomain_mcp"]
    }
  }
}
```

**Cursor** — 项目内 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`：

```json
{
  "mcpServers": {
    "passive-subdomain": {
      "command": "passive-subdomain-mcp"
    }
  }
}
```

**Antigravity** — `~/.gemini/antigravity/mcp_config.json`：

```json
{
  "mcpServers": {
    "passive-subdomain": {
      "command": "python",
      "args": ["-m", "passive_subdomain_mcp"]
    }
  }
}
```

**Codex** — `~/.codex/config.toml`：

```toml
[mcp_servers.passive_subdomain]
command = "python"
args = ["-m", "passive_subdomain_mcp"]
```

> 若 `python` 不在客户端环境变量 `PATH` 中，请填绝对路径（如 `"/Users/me/.local/share/pipx/venvs/passive-subdomain-mcp/bin/python"`）。
> 修改配置后重启客户端，并在首次调用前确认信任该 MCP Server。

## 命令行用法

```bash
# 列出 13 个免 Key 源
passive-subdomain-mcp --list-sources

# 单次收集（指定数据源）
passive-subdomain-mcp --domain example.com --sources crtsh,wayback,otx --limit 200

# 单源快速排障（缩短超时、取消间隔）
passive-subdomain-mcp --domain example.com --sources crtsh --timeout-s 10 --interval-s 0

# 显式使用系统代理（默认直连）
PASSIVE_SUBDOMAIN_MCP_TRUST_ENV=1 passive-subdomain-mcp --domain example.com
```

## 返回结构

```json
{
  "domain": "example.com",
  "subdomains": ["api.example.com", "www.example.com"],
  "count": 2,
  "total_found": 2,
  "truncated": false,
  "sources_status": [
    {"source": "crtsh", "status": "success", "reason": "", "count": 2, "timeout_s": 20, "duration_ms": 812},
    {"source": "wayback", "status": "failed", "reason": "http 503", "count": 0, "timeout_s": 20, "duration_ms": 190}
  ],
  "provenance": {
    "api.example.com": ["crtsh"],
    "www.example.com": ["crtsh", "wayback"]
  }
}
```

- `status`：`success` / `empty` / `failed` / `skipped`（该源自身的熔断已打开）。
- `failed` 一定代表请求/解析层失败，**不会**被伪装成 `empty`。
- `provenance` 为「子域 → 命中源」多源合并映射。
- 只保留查询根域及其子域（后缀匹配，杜绝越界污染）；`limit` 默认 `1000`，传 `0` 表示不截断；截断时 `truncated=true` 且 `total_found` 保留真实总数。

## 安全与合规声明

- 本工具**只做第三方被动查询**：CT 日志、被动 DNS、网页存档/公开情报索引。
- **绝不**对目标域做主动 DNS 解析、端口扫描、路径爆破或 Web 探测。
- 被动数据可能过期、缺失或含误报；结果需结合授权范围人工复核。
- 请仅对**已获授权**的资产使用；使用者需自行遵守当地法律与第三方站点条款。

## 开发与测试

```bash
python -m pytest -q
```

测试覆盖 13 个数据源解析、404/5xx → `failed`、空结果 → `empty`、单源独立熔断、域名归一化与范围过滤、`trust_env=False`、MCP `initialize` / `tools/list` / `tools/call` 真实 stdio 子进程往返，以及零主仓库依赖检查。

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
