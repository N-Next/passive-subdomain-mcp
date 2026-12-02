"""CLI: MCP stdio server (default) plus one-shot collection for humans."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .collect import Collector
from .mcp_server import MCPServer, serve
from .sources import DEFAULT_INTERVAL, DEFAULT_LIMIT, SOURCES, list_sources


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passive-subdomain-mcp",
        description=(
            "Key-free passive subdomain MCP server. With no arguments it speaks "
            "MCP JSON-RPC 2.0 over stdio (use this in mcpServers config)."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--mcp", action="store_true",
                        help="run the MCP stdio server (default with no arguments)")
    parser.add_argument("--list-sources", action="store_true",
                        help="print the 13 key-free sources as JSON and exit")
    parser.add_argument("--domain", help="collect subdomains for this root domain")
    parser.add_argument("--sources", default=None,
                        help="comma-separated source names (default: all)")
    parser.add_argument("--timeout-s", type=int, default=None,
                        help="per-source timeout override in seconds (1-20)")
    parser.add_argument("--interval-s", type=float, default=None,
                        help=f"minimum gap between source calls (default {DEFAULT_INTERVAL})")
    parser.add_argument("--limit", type=int, default=None,
                        help=f"max returned subdomains (default {DEFAULT_LIMIT}, 0 = unlimited)")
    parser.add_argument("--trust-env", action="store_true",
                        help="honour HTTP(S)_PROXY/NO_PROXY (default: direct, trust_env=False)")
    parser.add_argument("--compact", action="store_true",
                        help="compact JSON output instead of pretty-printed")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    if args.list_sources:
        _print(list_sources(), compact=args.compact)
        return 0

    if args.domain is None:
        # Also the default when no flags are given: act as an MCP stdio server.
        return serve(server=MCPServer(collector=Collector(trust_env=args.trust_env)))

    try:
        collector = Collector(trust_env=args.trust_env)
        payload = collector.collect(
            args.domain,
            sources=args.sources,
            timeout_s=args.timeout_s,
            interval_s=args.interval_s,
            limit=args.limit,
        )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    _print(payload, compact=args.compact)
    failed = [row["source"] for row in payload["sources_status"]
              if row["status"] == "failed"]
    for source in failed:
        row = next(item for item in payload["sources_status"]
                   if item["source"] == source)
        print(f"warn: source {source} failed ({row['reason']})", file=sys.stderr)
    return 0


def _print(payload: object, compact: bool = False) -> None:
    if compact:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


__all__ = ["main", "SOURCES"]
