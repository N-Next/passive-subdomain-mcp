# passive-subdomain-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![Glama MCP Server](https://glama.ai/mcp/servers/N-Next/passive-subdomain-mcp/badges/score.svg)](https://glama.ai/mcp/servers/N-Next/passive-subdomain-mcp)

**English** | [简体中文](README_zh.md)

**Key-free, zero-target-touch passive subdomain enumeration MCP Server** for AI agents (Claude Desktop, Cursor, Codex, Antigravity). Aggregates **13 public OSINT & certificate-transparency sources** over a minimal stdio JSON-RPC 2.0 server requiring only `httpx`.

## Why this tool

- **Zero API keys required**: Works out of the box without FOFA, Shodan, VirusTotal, or GitHub tokens.
- **Zero target touch (strictly passive)**: Only sends HTTPS `GET` requests to third-party public datasets — never resolves target DNS, scans ports, or probes target web servers.
- **Minimal single dependency**: Only requires `httpx` at runtime. Implements newline-delimited MCP JSON-RPC 2.0 in ~200 lines of Python stdlib (no `mcp` SDK, MongoDB, or Redis needed).
- **Honest failure accounting & per-source isolation**: Separates `success`, `empty`, `failed`, and `skipped`. Repeated failures trip only that source's own circuit breaker; healthy sources keep running.
- **Immune to local proxy pitfalls**: Uses `trust_env=False` by default so broken local `HTTP(S)_PROXY` settings do not fabricate timeouts; opt in explicitly via `PASSIVE_SUBDOMAIN_MCP_TRUST_ENV=1` or `--trust-env`.
- **Full per-source provenance**: Returns deduplicated in-scope `subdomains` alongside `provenance` (which sources found each subdomain) and per-source timing/status diagnostics.

## Positioning vs. `subfinder` / `ksubdomain` / `amass`

| Tool | Primary Role | API Keys Required? | Touches Target DNS/IP? | Native AI Agent MCP? |
| --- | --- | --- | --- | --- |
| **`passive-subdomain-mcp`** | First-step **OSINT / ASM / Bug Bounty** passive recon for AI agents | **No (0 keys)** | **No (100% passive 3rd-party HTTPS GET)** | **Yes (stdio MCP)** |
| **`subfinder`** | High-coverage CLI passive aggregator | Optional (best with paid keys) | Passive sources only | No (CLI wrapper needed) |
| **`ksubdomain`** | Ultra-fast stateless active DNS brute-forcing | No | **Yes (active DNS packets)** | No |
| **`amass`** | Heavyweight attack-surface mapping framework | Optional | Configurable | No |

> **Complementary workflow**: Let your AI agent run `passive-subdomain-mcp` first for zero-key, zero-noise passive discovery with per-source provenance, then hand off authorized targets to `subfinder` or `ksubdomain` when deeper coverage or active DNS brute-forcing is needed.

## MCP Tools

| Tool | Description |
| --- | --- |
| `passive_subdomain_list_sources()` | Lists all 13 key-free sources, default timeouts, weights, and endpoints (offline). |
| `passive_subdomain_collect(domain, sources?, timeout_s?, interval_s?, limit?)` | Collects passive subdomains for a root domain and returns `{domain, subdomains, count, total_found, truncated, sources_status, provenance}`. |

## 13 Key-Free Data Sources

| Source | Type | Default Timeout | Weight | Endpoint (Pattern) |
| --- | --- | --- | --- | --- |
| `crtsh` | Certificate Transparency | 20s | 3 | `crt.sh/?q=%.{domain}&output=json` |
| `certspotter` | Certificate Transparency | 20s | 3 | `api.certspotter.com/v1/issuances` |
| `anubis` | Passive Subdomain API | 15s | 2 | `anubisdb.com/anubis/subdomains/{domain}` |
| `hackertarget` | Hostsearch CSV | 20s | 2 | `api.hackertarget.com/hostsearch/` |
| `rapiddns` | Passive DNS HTML | 20s | 2 | `rapiddns.io/subdomain/{domain}` |
| `robtex` | Passive DNS (NDJSON) | 20s | 2 | `freeapi.robtex.com/pdns/forward/{domain}` |
| `otx` | AlienVault OTX | 20s | 2 | `otx.alienvault.com/.../passive_dns` |
| `urlscan` | urlscan.io Search | 20s | 2 | `urlscan.io/api/v1/search/` |
| `wayback` | Wayback CDX | 20s | 1 | `web.archive.org/cdx/search/cdx` |
| `commoncrawl` | CommonCrawl Index | 20s | 1 | `index.commoncrawl.org` |
| `subdomaincenter` | Free Subdomain API | 15s | 2 | `api.subdomain.center/?domain={domain}` |
| `myssl` | MySSL Cert / Subdomains | 20s | 2 | `myssl.com/api/v1/discover_sub_domain` |
| `hudsonrock` | Intelligence URL Feed | 20s | 2 | `cavalier.hudsonrock.com/api/json/v2/...` |

> Weights indicate confidence hints (CT > passive DNS > web scraping); low-weight findings are never dropped.
> Per-source timeouts are hard-capped at 20s (`timeout_s` can override within 1–20s).

## Installation

```bash
# Recommended: isolated install with console script
pipx install .

# Or using uv
uv tool install .

# Or development editable install
python -m venv .venv && .venv/bin/pip install -e .
```

Run directly from a source checkout without installing (only `httpx` required):

```bash
PYTHONPATH=src python -m passive_subdomain_mcp
```

## Client Configuration

Running without arguments starts the MCP stdio server. If installed via `pipx`, you can set `"command": "passive-subdomain-mcp"` and omit `"args"`.

**Claude Desktop** — `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`):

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

**Cursor** — project `.cursor/mcp.json` or global `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "passive-subdomain": {
      "command": "passive-subdomain-mcp"
    }
  }
}
```

**Antigravity** — `~/.gemini/antigravity/mcp_config.json`:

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

**Codex** — `~/.codex/config.toml`:

```toml
[mcp_servers.passive_subdomain]
command = "python"
args = ["-m", "passive_subdomain_mcp"]
```

> If `python` is not on your MCP client's `PATH`, use the full interpreter path (e.g. `"/Users/me/.local/share/pipx/venvs/passive-subdomain-mcp/bin/python"`).
> Restart the client after editing its config and trust the MCP server when prompted.

## CLI Usage

```bash
# List all 13 key-free sources
passive-subdomain-mcp --list-sources

# Collect from selected sources
passive-subdomain-mcp --domain example.com --sources crtsh,wayback,otx --limit 200

# Quick troubleshooting on a single source
passive-subdomain-mcp --domain example.com --sources crtsh --timeout-s 10 --interval-s 0

# Opt in to system proxy (direct connection by default)
PASSIVE_SUBDOMAIN_MCP_TRUST_ENV=1 passive-subdomain-mcp --domain example.com
```

## Output Schema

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

- `status`: `success` | `empty` | `failed` | `skipped` (per-source circuit breaker is open).
- `failed` always reflects a transport/HTTP/decode error and is never disguised as `empty`.
- Only keeps the queried domain and its in-scope subdomains (suffix matching); `limit` defaults to `1000` (`0` disables truncation; when truncated, `truncated=true` and `total_found` preserves the real total).

## Safety & Compliance

- Strictly passive third-party lookups (CT logs, passive DNS, web archives/intelligence feeds).
- Never performs active DNS resolution, port scanning, directory brute-forcing, or HTTP probing against target hosts.
- Passive records can be stale or contain false positives; always verify against authorized scope and comply with applicable laws and upstream terms.

## Development & Tests

```bash
python -m pytest -q
```

Covers all 13 source parsers, error/empty separation, per-source circuit breakers, domain normalization & scope filtering, `trust_env=False`, live stdio MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`), and zero-external-repo dependency checks.

## License

MIT — see [LICENSE](LICENSE).
