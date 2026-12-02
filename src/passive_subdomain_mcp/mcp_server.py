"""Minimal MCP stdio server (JSON-RPC 2.0), standard library only.

Implements the wire protocol directly instead of depending on the ``mcp`` SDK:
newline-delimited JSON on stdin/stdout, methods ``initialize``,
``notifications/initialized``, ``ping``, ``tools/list`` and ``tools/call``.
All diagnostics go to stderr; stdout carries protocol frames only.
"""
from __future__ import annotations

import json
import sys
from typing import Any, IO

from . import __version__
from .collect import Collector
from .sources import list_sources

__all__ = [
    "MCPServer",
    "PROTOCOL_VERSION",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TOOLS",
    "serve",
]

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "passive-subdomain-mcp"

INSTRUCTIONS = (
    "Key-free passive subdomain discovery. Every request is an HTTPS GET to a "
    "third-party dataset (CT logs, passive DNS, web crawl). This server never "
    "resolves DNS, scans ports, or probes the queried domain. Only use it on "
    "domains you are authorized to investigate."
)

_TOOL_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "passive_subdomain_list_sources",
        "title": "List key-free passive subdomain sources",
        "description": (
            "List the 13 built-in key-free passive sources with their default "
            "per-source timeout, weight and description. No network access."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": dict(_TOOL_ANNOTATIONS),
    },
    {
        "name": "passive_subdomain_collect",
        "title": "Collect subdomains from passive sources",
        "description": (
            "Run key-free passive subdomain collection for a root domain. "
            "Returns {domain, subdomains, count, sources_status, provenance}. "
            "Each source has its own timeout, rate limit and breaker; a failed "
            "source is reported as failed (never disguised as empty)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Root domain, e.g. example.com",
                },
                "sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Source names to use (default: all 13). Also accepts "
                        "'passive:*' / '*' / 'all'."
                    ),
                },
                "timeout_s": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "description": "Per-source timeout override in seconds (1-20).",
                },
                "interval_s": {
                    "type": "number",
                    "minimum": 0,
                    "description": "Minimum gap between two source calls (default 1.0).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Max returned subdomains (default 1000, 0 = unlimited).",
                },
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
        "annotations": dict(_TOOL_ANNOTATIONS),
    },
]

_TOOL_NAMES = {tool["name"] for tool in TOOLS}


def _error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": error}


def _result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _text_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(
        payload, ensure_ascii=False, indent=2, sort_keys=True,
    )
    result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if is_error:
        result["isError"] = True
    return result


class MCPServer:
    """Stateless dispatcher; pass a shared ``Collector`` to keep breakers."""

    def __init__(self, collector: Collector | None = None) -> None:
        self.collector = collector or Collector()

    # -- JSON-RPC entry points ------------------------------------------
    def handle_message(self, message: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        if isinstance(message, list):
            responses = [resp for resp in
                         (self.handle_message(item) for item in message) if resp]
            return responses or None
        if not isinstance(message, dict):
            return _error(None, -32600, "Invalid Request")
        if message.get("jsonrpc") != "2.0":
            return _error(message.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'")
        method = message.get("method")
        if not isinstance(method, str):
            return _error(message.get("id"), -32600, "Invalid Request: method must be a string")
        is_notification = "id" not in message
        msg_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            return _error(msg_id, -32602, "Invalid params: params must be an object")

        if method == "initialize":
            return None if is_notification else _result(msg_id, self._initialize(params))
        if method in ("notifications/initialized", "initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return None if is_notification else _result(msg_id, {})
        if method == "tools/list":
            return None if is_notification else _result(msg_id, {"tools": TOOLS})
        if method == "tools/call":
            if is_notification:
                return None
            return self._call_tool(msg_id, params)
        if is_notification:
            return None
        return _error(msg_id, -32601, f"Method not found: {method}")

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
            "instructions": INSTRUCTIONS,
        }

    def _call_tool(self, msg_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _error(msg_id, -32602, "Invalid params: 'name' is required")
        if name not in _TOOL_NAMES:
            return _error(msg_id, -32602, f"Unknown tool: {name}")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _error(msg_id, -32602, "Invalid params: 'arguments' must be an object")
        try:
            if name == "passive_subdomain_list_sources":
                return _result(msg_id, _text_result(list_sources()))
            payload = self.collector.collect(
                arguments.get("domain"),
                sources=arguments.get("sources"),
                timeout_s=arguments.get("timeout_s"),
                interval_s=arguments.get("interval_s"),
                limit=arguments.get("limit"),
            )
            return _result(msg_id, _text_result(payload))
        except (TypeError, ValueError) as exc:
            return _result(msg_id, _text_result(f"error: {exc}", is_error=True))
        except Exception as exc:  # noqa: BLE001 - surface as a tool error, keep serving
            return _result(msg_id, _text_result(
                f"error: {type(exc).__name__}: {exc}", is_error=True,
            ))

    # -- transport -------------------------------------------------------
    def serve(self, stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> int:
        return serve(stdin, stdout, server=self)


def serve(stdin: IO[str] | None = None, stdout: IO[str] | None = None,
          server: MCPServer | None = None) -> int:
    """Read newline-delimited JSON-RPC from ``stdin``, write replies to ``stdout``."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    mcp = server or MCPServer()

    def write(payload: Any) -> None:
        out_stream.write(json.dumps(payload, ensure_ascii=False,
                                    separators=(",", ":")) + "\n")
        out_stream.flush()

    while True:
        line = in_stream.readline()
        if not line:
            return 0
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            write(_error(None, -32700, "Parse error", str(exc)))
            continue
        try:
            response = mcp.handle_message(message)
        except Exception as exc:  # noqa: BLE001 - never die on one bad frame
            write(_error(message.get("id") if isinstance(message, dict) else None,
                         -32603, "Internal error", f"{type(exc).__name__}: {exc}"))
            continue
        if response is not None:
            write(response)
