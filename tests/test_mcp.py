"""MCP protocol: in-process dispatch plus a real stdio subprocess round-trip."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from passive_subdomain_mcp import __version__
from passive_subdomain_mcp.collect import Collector
from passive_subdomain_mcp.mcp_server import (
    MCPServer,
    PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    serve,
)

SRC = Path(__file__).resolve().parents[1] / "src"


def noop_sleep(_seconds):
    return None


def fake_server(fetchers=None):
    fetchers = fetchers or {
        "crtsh": lambda d, t, h: ({"www.example.com", "api.example.com"}, True, ""),
        "wayback": lambda d, t, h: ({"www.example.com", "blog.example.com"}, True, ""),
    }
    return MCPServer(collector=Collector(fetchers=fetchers, sleep=noop_sleep))


def call(server, method, params=None, msg_id=1):
    message = {"jsonrpc": "2.0", "method": method}
    if msg_id is not None:
        message["id"] = msg_id
    if params is not None:
        message["params"] = params
    return server.handle_message(message)


def payload_of(response):
    text = response["result"]["content"][0]["text"]
    return json.loads(text)


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------

def test_initialize_echoes_supported_protocol_version():
    for version in SUPPORTED_PROTOCOL_VERSIONS:
        resp = call(fake_server(), "initialize", {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        })
        assert resp["jsonrpc"] == "2.0"
        assert resp["id"] == 1
        result = resp["result"]
        assert result["protocolVersion"] == version
        assert "tools" in result["capabilities"]
        assert result["serverInfo"] == {
            "name": "passive-subdomain-mcp", "version": __version__,
        }
        assert result["instructions"]


def test_initialize_falls_back_on_unknown_protocol_version():
    resp = call(fake_server(), "initialize", {"protocolVersion": "1999-01-01"})
    assert resp["result"]["protocolVersion"] == PROTOCOL_VERSION


def test_initialized_notification_and_ping_have_no_error():
    server = fake_server()
    assert call(server, "notifications/initialized", msg_id=None) is None
    assert call(server, "initialized", msg_id=None) is None
    assert call(server, "ping", msg_id=7) == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_unknown_method_is_jsonrpc_error():
    resp = call(fake_server(), "resources/list", msg_id=9)
    assert resp["error"]["code"] == -32601
    assert resp["id"] == 9


def test_invalid_request_forms():
    server = fake_server()
    assert server.handle_message("nope")["error"]["code"] == -32600
    assert server.handle_message({"id": 1, "method": "ping"})["error"]["code"] == -32600
    assert server.handle_message({"jsonrpc": "2.0", "id": 1})["error"]["code"] == -32600


# ---------------------------------------------------------------------------
# tools/list
# ---------------------------------------------------------------------------

def test_tools_list_exposes_both_tools_with_schemas():
    resp = call(fake_server(), "tools/list", msg_id=2)
    tools = {tool["name"]: tool for tool in resp["result"]["tools"]}
    assert set(tools) == {
        "passive_subdomain_list_sources", "passive_subdomain_collect",
    }
    for tool in tools.values():
        assert tool["inputSchema"]["type"] == "object"
        assert tool["description"]
        assert tool["annotations"]["readOnlyHint"] is True
    collect_schema = tools["passive_subdomain_collect"]["inputSchema"]
    assert collect_schema["required"] == ["domain"]
    assert set(collect_schema["properties"]) == {
        "domain", "sources", "timeout_s", "interval_s", "limit",
    }
    assert tools["passive_subdomain_list_sources"]["inputSchema"]["properties"] == {}


# ---------------------------------------------------------------------------
# tools/call
# ---------------------------------------------------------------------------

def test_tool_list_sources_returns_all_eleven():
    resp = call(fake_server(), "tools/call", {
        "name": "passive_subdomain_list_sources", "arguments": {},
    }, msg_id=3)
    assert "isError" not in resp["result"]
    payload = payload_of(resp)
    assert payload["count"] == 13
    assert len(payload["sources"]) == 13
    assert all(row["requires_key"] is False for row in payload["sources"])


def test_tool_collect_returns_contract_fields():
    resp = call(fake_server(), "tools/call", {
        "name": "passive_subdomain_collect",
        "arguments": {"domain": "example.com", "sources": ["crtsh", "wayback"],
                      "interval_s": 0, "limit": 10},
    }, msg_id=4)
    payload = payload_of(resp)
    assert set(payload) >= {
        "domain", "subdomains", "count", "sources_status", "provenance",
    }
    assert payload["domain"] == "example.com"
    assert payload["subdomains"] == ["api.example.com", "blog.example.com", "www.example.com"]
    assert payload["provenance"]["www.example.com"] == ["crtsh", "wayback"]
    assert [row["status"] for row in payload["sources_status"]] == ["success", "success"]


def test_tool_collect_reports_failed_source_honestly():
    server = fake_server({
        "crtsh": lambda d, t, h: (set(), False, "http 503"),
        "wayback": lambda d, t, h: (set(), True, ""),
    })
    payload = payload_of(call(server, "tools/call", {
        "name": "passive_subdomain_collect",
        "arguments": {"domain": "example.com", "interval_s": 0},
    }))
    statuses = {row["source"]: row for row in payload["sources_status"]}
    assert statuses["crtsh"]["status"] == "failed"
    assert statuses["wayback"]["status"] == "empty"
    assert payload["subdomains"] == []


def test_tool_collect_invalid_domain_is_tool_error():
    resp = call(fake_server(), "tools/call", {
        "name": "passive_subdomain_collect", "arguments": {"domain": "not a domain"},
    })
    assert resp["result"]["isError"] is True
    assert "invalid domain" in resp["result"]["content"][0]["text"]


def test_tool_collect_missing_domain_is_tool_error():
    resp = call(fake_server(), "tools/call", {
        "name": "passive_subdomain_collect", "arguments": {},
    })
    assert resp["result"]["isError"] is True


def test_unknown_tool_is_invalid_params_error():
    resp = call(fake_server(), "tools/call", {"name": "nope", "arguments": {}})
    assert resp["error"]["code"] == -32602


def test_tools_call_without_name_is_invalid_params_error():
    resp = call(fake_server(), "tools/call", {"arguments": {}})
    assert resp["error"]["code"] == -32602


# ---------------------------------------------------------------------------
# Transport framing
# ---------------------------------------------------------------------------

def test_serve_writes_one_json_frame_per_line_and_ignores_notifications():
    server = fake_server()
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(frame) for frame in frames) + "\n\n")
    stdout = io.StringIO()
    assert serve(stdin, stdout, server=server) == 0
    lines = stdout.getvalue().splitlines()
    assert len(lines) == 2
    replies = [json.loads(line) for line in lines]
    assert [reply["id"] for reply in replies] == [1, 2]
    assert replies[0]["result"]["serverInfo"]["name"] == "passive-subdomain-mcp"


def test_serve_parse_error_and_then_keeps_serving():
    stdin = io.StringIO("not-json\n" + json.dumps(
        {"jsonrpc": "2.0", "id": 5, "method": "ping"}) + "\n")
    stdout = io.StringIO()
    serve(stdin, stdout, server=fake_server())
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert replies[0]["error"]["code"] == -32700
    assert replies[0]["id"] is None
    assert replies[1] == {"jsonrpc": "2.0", "id": 5, "result": {}}


# ---------------------------------------------------------------------------
# Real stdio subprocess round-trip
# ---------------------------------------------------------------------------

def test_subprocess_stdio_round_trip():
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "pytest-subprocess", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "passive_subdomain_list_sources", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "ping"},
        {"jsonrpc": "2.0", "id": 5, "method": "does/not/exist"},
    ]
    env = dict(os.environ, PYTHONPATH=str(SRC))
    env.pop("PASSIVE_SUBDOMAIN_MCP_TRUST_ENV", None)
    proc = subprocess.run(
        [sys.executable, "-m", "passive_subdomain_mcp"],
        input="\n".join(json.dumps(frame) for frame in frames) + "\n",
        capture_output=True, text=True, env=env, timeout=120,
        cwd=tempfile.gettempdir(),  # prove the repo is not on sys.path
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {reply["id"]: reply for reply in replies}
    assert set(by_id) == {1, 2, 3, 4, 5}

    assert by_id[1]["jsonrpc"] == "2.0"
    assert by_id[1]["result"]["protocolVersion"] == "2025-06-18"
    assert by_id[1]["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert by_id[1]["result"]["serverInfo"]["name"] == "passive-subdomain-mcp"

    listed = {tool["name"] for tool in by_id[2]["result"]["tools"]}
    assert listed == {"passive_subdomain_list_sources", "passive_subdomain_collect"}

    catalogue = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert catalogue["count"] == 13

    assert by_id[4]["result"] == {}
    assert by_id[5]["error"]["code"] == -32601
