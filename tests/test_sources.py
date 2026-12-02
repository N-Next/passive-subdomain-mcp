"""Parsers, normalization and HTTP client semantics for the 11 key-free sources."""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from passive_subdomain_mcp import sources as s


class FakeHTTP:
    """Route-style fake: first URL substring match wins."""

    def __init__(self, json_by_url=None, text_by_url=None, status=200):
        self.json_by_url = json_by_url or {}
        self.text_by_url = text_by_url or {}
        self.status = status
        self.calls = []

    def _lookup(self, mapping, url):
        for fragment, value in mapping.items():
            if fragment in url:
                return value
        raise s.SourceHTTPError(404, url)

    def get_json(self, url, timeout, params=None):
        self.calls.append(("json", url, timeout, params))
        return self._lookup(self.json_by_url, url)

    def get_text(self, url, timeout, params=None):
        self.calls.append(("text", url, timeout, params))
        return self._lookup(self.text_by_url, url)


# ---------------------------------------------------------------------------
# Catalogue / metadata
# ---------------------------------------------------------------------------

def test_eleven_sources_in_declared_order():
    assert s.SOURCES == (
        "crtsh", "certspotter", "anubis", "hackertarget", "rapiddns",
        "robtex", "otx", "urlscan", "wayback", "commoncrawl", "subdomaincenter",
        "myssl", "hudsonrock",
    )
    assert set(s.FETCHERS) == set(s.SOURCES)
    assert set(s.SOURCE_META) == set(s.SOURCES)
    assert len(s.SOURCES) == 13


def test_list_sources_payload():
    payload = s.list_sources()
    assert payload["count"] == 13
    assert [row["name"] for row in payload["sources"]] == list(s.SOURCES)
    for row in payload["sources"]:
        assert row["requires_key"] is False
        assert row["protocol"] == "https"
        assert row["description"]
        assert 1 <= row["timeout_s"] <= s.MAX_TIMEOUT


def test_timeout_is_capped_per_source():
    assert s.timeout_for("crtsh") == 20
    assert s.timeout_for("anubis") == 15
    assert s.timeout_for("crtsh", 99) == s.MAX_TIMEOUT
    assert s.timeout_for("crtsh", 0) == 1
    assert s.timeout_for("crtsh", "bad") == s.MAX_TIMEOUT


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

def test_normalize_host_handles_wildcards_urls_ports_and_case():
    assert s.normalize_host("*.api.example.com") == "api.example.com"
    assert s.normalize_host("**.api.example.com") == "api.example.com"
    assert s.normalize_host("https://WWW.Example.COM:8443/path?q=1") == "www.example.com"
    assert s.normalize_host("example.com:8080") == "example.com"
    assert s.normalize_host("EXAMPLE.COM.") == "example.com"
    assert s.normalize_host("  example.com  ") == "example.com"


def test_normalize_host_rejects_non_hostnames():
    for raw in ("", None, "1.2.3.4", "not a domain with spaces", "localhost",
                "https://", "foo,bar", "例子.中国"):
        assert s.normalize_host(raw) is None, raw


def test_scope_filter_is_suffix_based():
    assert s.in_scope("example.com", "example.com")
    assert s.in_scope("a.b.example.com", "example.com")
    assert not s.in_scope("notexample.com", "example.com")
    assert not s.in_scope("example.com.evil.org", "example.com")


def test_normalize_sources():
    assert s.normalize_sources(None) == list(s.SOURCES)
    assert s.normalize_sources([]) == list(s.SOURCES)
    assert s.normalize_sources("passive:*") == list(s.SOURCES)
    assert s.normalize_sources("all") == list(s.SOURCES)
    assert s.normalize_sources(["crtsh", "CRTSH", "passive:wayback"]) == ["crtsh", "wayback"]
    assert s.normalize_sources("crtsh,wayback") == ["crtsh", "wayback"]
    with pytest.raises(ValueError, match="unsupported passive sources"):
        s.normalize_sources(["crtsh", "shodan"])


def test_normalize_domain():
    assert s.normalize_domain("https://Example.com/x") == "example.com"
    with pytest.raises(ValueError):
        s.normalize_domain("not a domain")
    with pytest.raises(ValueError):
        s.normalize_domain("1.2.3.4")


# ---------------------------------------------------------------------------
# HttpClient: direct by default, opt-in env proxy
# ---------------------------------------------------------------------------

def _resp(status=200, payload=None, text=""):
    resp = MagicMock(status_code=status)
    resp.json.return_value = payload
    resp.text = text
    return resp


def test_http_client_defaults_to_trust_env_false(monkeypatch):
    captured = {}

    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return _resp(payload={"ok": True})

    monkeypatch.setattr(s.httpx, "get", fake_get)
    http = s.HttpClient()
    assert http.trust_env is False
    http.get_json("https://third-party.example/api", 7)
    assert captured["trust_env"] is False
    assert captured["timeout"] == 7
    assert captured["follow_redirects"] is False
    assert captured["headers"]["User-Agent"].startswith("passive-subdomain-mcp/")


def test_http_client_can_opt_into_env_proxy(monkeypatch):
    captured = {}

    def fake_get(url, **kwargs):
        captured.update(kwargs)
        return _resp(text="ok")

    monkeypatch.setattr(s.httpx, "get", fake_get)
    http = s.HttpClient(trust_env=True)
    assert http.get_text("https://third-party.example/api", 5) == "ok"
    assert captured["trust_env"] is True


def test_http_client_non_200_raises_source_http_error(monkeypatch):
    monkeypatch.setattr(s.httpx, "get", lambda *a, **k: _resp(status=503))
    http = s.HttpClient()
    with pytest.raises(s.SourceHTTPError) as excinfo:
        http.get("https://third-party.example/api", 5)
    assert excinfo.value.status == 503
    assert str(excinfo.value) == "http 503"


# ---------------------------------------------------------------------------
# Per-source parsers (fixtures are trimmed real payload shapes)
# ---------------------------------------------------------------------------

CRTSH = [
    {"common_name": "example.com", "name_value": "example.com\nwww.example.com"},
    {"common_name": "*.api.example.com", "name_value": "*.api.example.com\napi.example.com"},
    {"common_name": "other.org", "name_value": "other.org"},
]
CERTSPOTTER = [{"dns_names": ["example.com", "mail.example.com", "*.cdn.example.com"]}]
ANUBIS = ["example.com", "app.example.com", "dev.example.com", "bad entry"]
HACKERTARGET = "example.com,1.2.3.4\nwww.example.com,1.2.3.4\napi.example.com,5.6.7.8"
RAPIDDNS = (
    "<table><tr><td>example.com</td><td>1.2.3.4</td></tr>"
    "<tr><td>shop.example.com</td><td>5.6.7.8</td></tr>"
    "<script src=\"/static/app.js\"></script></table>"
)
ROBTEX = (
    '{"rrname":"example.com","rrtype":"A"}\n'
    '{"rrname":"vpn.example.com","rrtype":"A"}\n'
    "not-json\n"
)
OTX = {"passive_dns": [{"hostname": "example.com"}, {"hostname": "vpn.example.com"},
                       {"hostname": "invalid entry"}]}
URLSCAN = {"results": [{
    "domain": "example.com",
    "page": {"url": "https://www.example.com/index", "domain": "www.example.com"},
    "task": {"url": "https://api.example.com/v1"},
}]}
WAYBACK = ('[["original"],["https://example.com/"],'
           '["https://blog.example.com/post"],["https://example.com/about"]]')
COMMONCRAWL_INDEX = [{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-01-index"}]
COMMONCRAWL_NDJSON = (
    '{"url":"https://example.com/"}\n'
    '{"url":"https://crawl.example.com/page"}\n'
    '{"url":"https://example.com/about"}\n'
)
SUBDOMAINCENTER = ["example.com", "www.example.com", "shop.example.com", "not a host"]
MYSSL = {"code": 0, "data": [{"domain": "zt.example.com"}, {"domain": "example.com"}]}
HUDSONROCK = {"data": {
    "employees_urls": [{"url": "https://sso.example.com/login"}],
    "clients_urls": [{"url": "https://portal.example.com/"}],
}}


@pytest.mark.parametrize("name,fixture,expected", [
    ("crtsh", CRTSH, {"example.com", "www.example.com", "api.example.com", "other.org"}),
    ("certspotter", CERTSPOTTER, {"example.com", "mail.example.com", "cdn.example.com"}),
    ("anubis", ANUBIS, {"example.com", "app.example.com", "dev.example.com"}),
    ("hackertarget", HACKERTARGET, {"example.com", "www.example.com", "api.example.com"}),
    ("rapiddns", RAPIDDNS, {"example.com", "shop.example.com"}),
    ("robtex", ROBTEX, {"example.com", "vpn.example.com"}),
    ("otx", OTX, {"example.com", "vpn.example.com"}),
    ("urlscan", URLSCAN, {"example.com", "www.example.com", "api.example.com"}),
    ("wayback", WAYBACK, {"example.com", "blog.example.com"}),
    ("subdomaincenter", SUBDOMAINCENTER, {"example.com", "www.example.com", "shop.example.com"}),
    ("myssl", MYSSL, {"example.com", "zt.example.com"}),
    ("hudsonrock", HUDSONROCK, {"sso.example.com", "portal.example.com"}),
])
def test_each_parser_extracts_normalized_hosts(name, fixture, expected):
    if name in ("hackertarget", "rapiddns", "robtex", "wayback"):
        http = FakeHTTP(text_by_url={"": fixture})
    elif name == "commoncrawl":
        http = FakeHTTP(json_by_url={"collinfo": fixture})
    else:
        http = FakeHTTP(json_by_url={"": fixture})
    names, ok, reason = s.FETCHERS[name]("example.com", s.timeout_for(name), http)
    assert ok is True and reason == ""
    assert names == expected


def test_commoncrawl_reads_latest_index_ndjson():
    http = FakeHTTP(
        json_by_url={"collinfo": COMMONCRAWL_INDEX},
        text_by_url={"CC-MAIN": COMMONCRAWL_NDJSON},
    )
    names, ok, reason = s.fetch_commoncrawl("example.com", 20, http)
    assert (ok, reason) == (True, "")
    assert names == {"example.com", "crawl.example.com"}
    assert [call[0] for call in http.calls] == ["json", "text"]


@pytest.mark.parametrize("name", list(s.SOURCES))
def test_every_source_reports_http_failure_as_failed_not_empty(name):
    http = FakeHTTP()  # every lookup raises SourceHTTPError(404)
    names, ok, reason = s.FETCHERS[name]("example.com", 20, http)
    assert names == set()
    assert ok is False
    assert reason in ("http 404", "ReadTimeout", "ConnectError")


@pytest.mark.parametrize("name", list(s.SOURCES))
def test_every_source_reports_successful_empty_payload_as_empty(name):
    empty = {"json": {}, "text": ""}
    http = FakeHTTP(json_by_url={"": []}, text_by_url={"": ""})
    if name == "commoncrawl":
        http = FakeHTTP(json_by_url={"collinfo": []})
    if name in ("crtsh", "certspotter", "otx", "urlscan", "myssl", "hudsonrock"):
        http = FakeHTTP(json_by_url={"": empty["json"]})
    if name == "subdomaincenter":
        http = FakeHTTP(json_by_url={"": []})
    names, ok, reason = s.FETCHERS[name]("example.com", 20, http)
    assert ok is True, (name, reason)
    assert names == set()


def test_subdomaincenter_rejects_unexpected_payload_as_failed():
    http = FakeHTTP(json_by_url={"": {"subdomains": ["example.com"]}})
    names, ok, reason = s.fetch_subdomaincenter("example.com", 15, http)
    assert (names, ok, reason) == (set(), False, "unexpected_payload")


def test_fetchers_pass_timeout_and_domain_through():
    http = FakeHTTP(json_by_url={"anubis": ["example.com"]})
    s.fetch_anubis("example.com", 9, http)
    _, url, timeout, _ = http.calls[0]
    assert "anubis/subdomains/example.com" in url
    assert timeout == 9
