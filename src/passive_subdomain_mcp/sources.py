"""Key-free passive subdomain sources (13 providers).

This module is intentionally self-contained: standard library + ``httpx`` only.
It never resolves DNS, opens ports, or sends requests to the queried target —
every request goes to a third-party passive dataset over HTTPS GET.

Failure contract (kept identical to the original Monitor implementation):
- ``ok=False`` only for network/HTTP failures (non-200, timeouts, bad payloads);
  an empty but successful response is ``ok=True`` with no names;
- each source is an independent function returning ``(names, ok, reason)``;
- results are normalized hostnames; scope filtering happens in ``collect.py``.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlsplit

import httpx

__all__ = [
    "SOURCES",
    "SOURCE_META",
    "FETCHERS",
    "MAX_TIMEOUT",
    "DEFAULT_INTERVAL",
    "DEFAULT_LIMIT",
    "HttpClient",
    "SourceHTTPError",
    "normalize_host",
    "in_scope",
    "normalize_sources",
    "normalize_domain",
    "timeout_for",
    "list_sources",
]

#: Hard cap for a single source request (seconds).
MAX_TIMEOUT = 20
#: Polite default gap between two third-party calls (seconds).
DEFAULT_INTERVAL = 1.0
#: Default cap on returned subdomains (0/None means unlimited).
DEFAULT_LIMIT = 1000

USER_AGENT = "passive-subdomain-mcp/0.1 (passive subdomain enumeration; third-party data only)"

#: Execution order == declaration order.
SOURCES: tuple[str, ...] = (
    "crtsh",
    "certspotter",
    "anubis",
    "hackertarget",
    "rapiddns",
    "robtex",
    "otx",
    "urlscan",
    "wayback",
    "commoncrawl",
    "subdomaincenter",
    "myssl",
    "hudsonrock",
)

#: Per-source metadata. ``timeout`` is the provider-specific default, always
#: capped at :data:`MAX_TIMEOUT`; ``weight`` is a confidence hint (CT logs >
#: passive DNS > web crawl).
SOURCE_META: dict[str, dict[str, Any]] = {
    "crtsh": {
        "weight": 3,
        "timeout": 20,
        "endpoint": "https://crt.sh/?q=%.{domain}&output=json",
        "description": "Certificate Transparency log search (SAN names).",
    },
    "certspotter": {
        "weight": 3,
        "timeout": 20,
        "endpoint": "https://api.certspotter.com/v1/issuances?domain={domain}",
        "description": "SSLMate Cert Spotter CT log API (dns_names).",
    },
    "anubis": {
        "weight": 2,
        "timeout": 15,
        "endpoint": "https://anubisdb.com/anubis/subdomains/{domain}",
        "description": "AnubisDB / jldc.me passive subdomain API.",
    },
    "hackertarget": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://api.hackertarget.com/hostsearch/?q={domain}",
        "description": "HackerTarget hostsearch CSV (host,ip).",
    },
    "rapiddns": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://rapiddns.io/subdomain/{domain}?full=1",
        "description": "RapidDNS passive DNS HTML table.",
    },
    "robtex": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://freeapi.robtex.com/pdns/forward/{domain}",
        "description": "Robtex free passive DNS (NDJSON).",
    },
    "otx": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        "description": "AlienVault OTX passive DNS.",
    },
    "urlscan": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://urlscan.io/api/v1/search/?q=domain:{domain}",
        "description": "urlscan.io public search API.",
    },
    "wayback": {
        "weight": 1,
        "timeout": 20,
        "endpoint": "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*",
        "description": "Wayback Machine CDX snapshot URLs.",
    },
    "commoncrawl": {
        "weight": 1,
        "timeout": 20,
        "endpoint": "https://index.commoncrawl.org/collinfo.json",
        "description": "CommonCrawl index (latest crawl).",
    },
    "subdomaincenter": {
        "weight": 2,
        "timeout": 15,
        "endpoint": "https://api.subdomain.center/?domain={domain}",
        "description": "subdomain.center free subdomain API.",
    },
    "myssl": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://myssl.com/api/v1/discover_sub_domain?domain={domain}",
        "description": "MySSL certificate/subdomain discovery API.",
    },
    "hudsonrock": {
        "weight": 2,
        "timeout": 20,
        "endpoint": "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain={domain}",
        "description": "Hudson Rock Cavalier infostealer URLs-by-domain API.",
    },
}


class SourceHTTPError(RuntimeError):
    """Non-200 response from a third-party source."""

    def __init__(self, status: int, url: str = "") -> None:
        self.status = int(status)
        self.url = url
        super().__init__(f"http {self.status}")


class HttpClient:
    """Tiny ``httpx`` wrapper.

    ``trust_env=False`` is the default so local ``HTTP(S)_PROXY`` / ``NO_PROXY``
    settings cannot silently reroute third-party calls. Pass
    ``trust_env=True`` (or set ``PASSIVE_SUBDOMAIN_MCP_TRUST_ENV=1``) to opt in
    to environment proxies. Tests may inject ``transport=httpx.MockTransport``.
    """

    def __init__(self, trust_env: bool = False, transport: Any = None,
                 user_agent: str = USER_AGENT) -> None:
        self.trust_env = bool(trust_env)
        self.transport = transport
        self.user_agent = user_agent

    def get(self, url: str, timeout: float, params: dict | None = None) -> httpx.Response:
        kwargs: dict[str, Any] = {
            "params": params,
            "timeout": timeout,
            "headers": {"User-Agent": self.user_agent, "Accept": "*/*"},
            "follow_redirects": False,
            "trust_env": self.trust_env,
        }
        if self.transport is not None:
            kwargs["transport"] = self.transport
        resp = httpx.get(url, **kwargs)
        if resp.status_code != 200:
            raise SourceHTTPError(resp.status_code, url)
        return resp

    def get_json(self, url: str, timeout: float, params: dict | None = None) -> Any:
        return self.get(url, timeout, params).json()

    def get_text(self, url: str, timeout: float, params: dict | None = None) -> str:
        return self.get(url, timeout, params).text


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def normalize_host(raw: Any) -> str | None:
    """Normalize one candidate into a bare lowercase hostname.

    Handles wildcards (``*.api.example.com``), scheme URLs with ports/paths,
    uppercase, trailing dots and stray whitespace. Returns ``None`` for
    non-hostnames (IPs, sentences, empty strings) so callers can drop them.
    """
    value = str(raw or "").strip()
    if not value or len(value) > 512:
        return None
    value = value.lower()
    if "://" in value:
        try:
            value = urlsplit(value).hostname or ""
        except ValueError:
            return None
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    value = value.strip().lstrip("*").lstrip(".")
    value = value.split(":", 1)[0].strip().rstrip(".")
    if not _DOMAIN_RE.match(value):
        return None
    if " " in value or "\t" in value:
        return None
    return value


def normalize_domain(raw: Any) -> str:
    """Validate the root domain supplied by the caller."""
    host = normalize_host(raw)
    if not host:
        raise ValueError(f"invalid domain: {raw!r} (expected something like example.com)")
    return host


def in_scope(host: str, root: str) -> bool:
    """True when ``host`` equals the queried root or is one of its subdomains."""
    return host == root or host.endswith("." + root)


def normalize_sources(sources: Iterable[str] | str | None,
                      available: Iterable[str] | None = None) -> list[str]:
    """Normalize the ``sources`` argument.

    - ``None`` / empty / ``"*"`` / ``"all"`` / ``"passive:*"`` -> every source;
    - case-insensitive, ``passive:`` prefix accepted, duplicates collapsed;
    - unknown names raise ``ValueError`` (never silently ignored).
    """
    allowed = list(available if available is not None else SOURCES)
    if sources is None:
        return allowed
    if isinstance(sources, str):
        items: list[str] = [sources]
    else:
        items = list(sources)
    requested: list[str] = []
    for raw in items:
        for part in str(raw).replace(";", ",").split(","):
            value = part.strip().lower()
            if not value:
                continue
            if value in ("*", "all", "passive", "passive:*", "pack"):
                requested.extend(allowed)
                continue
            if value.startswith("passive:"):
                value = value[len("passive:"):]
            requested.append(value)
    ordered = list(dict.fromkeys(requested))
    if not ordered:
        return allowed
    unknown = [name for name in ordered if name not in allowed]
    if unknown:
        raise ValueError(
            "unsupported passive sources: "
            f"{', '.join(unknown)} (allowed: {', '.join(allowed)} or passive:*)"
        )
    return ordered


def timeout_for(source: str, override: float | int | None = None) -> int:
    """Per-source timeout in whole seconds, capped by :data:`MAX_TIMEOUT`."""
    if override is None:
        base = int(SOURCE_META.get(source, {}).get("timeout") or MAX_TIMEOUT)
    else:
        try:
            base = int(override)
        except (TypeError, ValueError):
            base = MAX_TIMEOUT
    return max(1, min(base, MAX_TIMEOUT))


def list_sources() -> dict[str, Any]:
    """Machine-readable catalogue used by the ``passive_subdomain_list_sources`` tool."""
    rows = []
    for name in SOURCES:
        meta = SOURCE_META.get(name, {})
        rows.append({
            "name": name,
            "requires_key": False,
            "protocol": "https",
            "weight": int(meta.get("weight") or 1),
            "timeout_s": timeout_for(name),
            "endpoint": str(meta.get("endpoint") or ""),
            "description": str(meta.get("description") or ""),
        })
    return {"count": len(rows), "sources": rows}


# ---------------------------------------------------------------------------
# Fetchers: (domain, timeout, http) -> (names, ok, reason)
# ---------------------------------------------------------------------------

Fetcher = Callable[[str, int, HttpClient], "tuple[set[str], bool, str]"]


def _reason(exc: BaseException) -> str:
    if isinstance(exc, SourceHTTPError):
        return f"http {exc.status}"
    return type(exc).__name__


def _hosts(values: Iterable[Any]) -> set[str]:
    return {host for host in (normalize_host(value) for value in values) if host}


def _url_host(url: Any) -> str:
    try:
        return urlsplit(str(url or "")).hostname or ""
    except ValueError:
        return ""


def fetch_crtsh(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """crt.sh certificate transparency SAN names."""
    try:
        payload = http.get_json(
            "https://crt.sh/", timeout,
            params={"q": f"%.{domain}", "output": "json"},
        )
    except Exception as exc:  # noqa: BLE001 - reported as failed, never raised
        return set(), False, _reason(exc)
    names: set[str] = set()
    if isinstance(payload, list):
        for rec in payload:
            if not isinstance(rec, dict):
                continue
            for field in ("common_name", "name_value"):
                for raw in str(rec.get(field) or "").split("\n"):
                    names.update(_hosts([raw]))
    return names, True, ""


def fetch_certspotter(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """SSLMate Cert Spotter issuances."""
    try:
        payload = http.get_json(
            "https://api.certspotter.com/v1/issuances", timeout,
            params={
                "domain": domain,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    if isinstance(payload, list):
        for rec in payload:
            if isinstance(rec, dict):
                names.update(_hosts(rec.get("dns_names") or []))
    return names, True, ""


def fetch_anubis(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """AnubisDB (jldc.me) subdomain list."""
    try:
        payload = http.get_json(
            f"https://anubisdb.com/anubis/subdomains/{domain}", timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    if not isinstance(payload, list):
        return set(), True, ""
    return _hosts(payload), True, ""


def fetch_hackertarget(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """HackerTarget hostsearch CSV (``host,ip`` per line)."""
    try:
        text = http.get_text(
            "https://api.hackertarget.com/hostsearch/", timeout,
            params={"q": domain},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    for line in text.splitlines():
        names.update(_hosts([line.split(",", 1)[0].strip()]))
    return names, True, ""


def fetch_rapiddns(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """RapidDNS HTML table (only ``<td>`` cells, never JS/CSS filenames)."""
    try:
        text = http.get_text(
            f"https://rapiddns.io/subdomain/{quote(domain)}?full=1", timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    for raw in re.findall(r"<td[^>]*>([^<]+)</td>", text, re.I):
        names.update(_hosts([raw]))
    return names, True, ""


def fetch_robtex(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """Robtex free passive DNS (NDJSON, ``rrname``)."""
    try:
        text = http.get_text(
            f"https://freeapi.robtex.com/pdns/forward/{domain}", timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(rec, dict):
            names.update(_hosts([rec.get("rrname")]))
    return names, True, ""


def fetch_otx(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """AlienVault OTX passive DNS."""
    try:
        payload = http.get_json(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    if isinstance(payload, dict):
        for rec in payload.get("passive_dns") or []:
            if isinstance(rec, dict):
                names.update(_hosts([rec.get("hostname")]))
    return names, True, ""


def fetch_urlscan(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """urlscan.io search results (``page``/``task`` domains and URLs)."""
    try:
        payload = http.get_json(
            "https://urlscan.io/api/v1/search/", timeout,
            params={"q": f"domain:{domain}", "size": 100},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    if isinstance(payload, dict):
        for rec in payload.get("results") or []:
            if not isinstance(rec, dict):
                continue
            for key in ("domain", "page", "task"):
                value = rec.get(key)
                if isinstance(value, dict):
                    names.update(_hosts([
                        value.get("domain"), value.get("url"),
                    ]))
                    names.update(_hosts([_url_host(value.get("url"))]))
                else:
                    names.update(_hosts([value]))
    return names, True, ""


def fetch_wayback(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """Wayback Machine CDX snapshot URLs."""
    try:
        text = http.get_text(
            "https://web.archive.org/cdx/search/cdx", timeout,
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": "5000",
            },
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    try:
        rows = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        rows = []
    names: set[str] = set()
    if isinstance(rows, list):
        for row in rows[1:]:  # first row is the header
            url = row[0] if isinstance(row, list) and row else None
            names.update(_hosts([_url_host(url)]))
    return names, True, ""


def fetch_commoncrawl(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """CommonCrawl latest index (CDX NDJSON / JSON lines)."""
    try:
        indexes = http.get_json("https://index.commoncrawl.org/collinfo.json", 15)
        if not isinstance(indexes, list) or not indexes:
            return set(), True, ""
        index_url = indexes[0].get("cdx-api") if isinstance(indexes[0], dict) else None
        if not index_url:
            return set(), True, ""
        text = http.get_text(
            index_url, timeout,
            params={"url": f"*.{domain}", "output": "json", "limit": "5000"},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    names: set[str] = set()
    for line in _json_lines(text):
        url = line.get("url") if isinstance(line, dict) else None
        names.update(_hosts([_url_host(url)]))
    return names, True, ""


def _json_lines(text: str) -> list[Any]:
    """Parse NDJSON, a JSON array, or a single JSON object into a list."""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, TypeError):
        parsed = None
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        return [parsed]
    rows: list[Any] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except (json.JSONDecodeError, TypeError):
            continue
    return rows


def fetch_subdomaincenter(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """subdomain.center JSON array. Non-array payloads are failures."""
    try:
        payload = http.get_json(
            "https://api.subdomain.center/", timeout, params={"domain": domain},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    if not isinstance(payload, list):
        return set(), False, "unexpected_payload"
    return _hosts(payload), True, ""


def fetch_myssl(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """MySSL discover_sub_domain JSON ({code: 0, data: [{domain: ...}]})."""
    try:
        payload = http.get_json(
            "https://myssl.com/api/v1/discover_sub_domain",
            timeout,
            params={"domain": domain},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    if not isinstance(payload, dict) or payload.get("code") not in (0, None):
        return set(), False, "unexpected_payload"
    rows = payload.get("data")
    if rows is None:
        return set(), True, ""
    if not isinstance(rows, list):
        return set(), False, "unexpected_payload"
    return _hosts([r.get("domain") for r in rows if isinstance(r, dict)]), True, ""


def fetch_hudsonrock(domain: str, timeout: int, http: HttpClient) -> tuple[set[str], bool, str]:
    """Hudson Rock Cavalier OSINT URLs-by-domain JSON."""
    try:
        payload = http.get_json(
            "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain",
            timeout,
            params={"domain": domain},
        )
    except Exception as exc:  # noqa: BLE001
        return set(), False, _reason(exc)
    if not isinstance(payload, dict):
        return set(), False, "unexpected_payload"
    data = payload.get("data")
    if not isinstance(data, dict):
        return set(), True, ""
    names: set[str] = set()
    for key in ("employees_urls", "clients_urls"):
        rows = data.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if isinstance(row, dict):
                names.update(_hosts([_url_host(row.get("url"))]))
    return names, True, ""


FETCHERS: dict[str, Fetcher] = {
    "crtsh": fetch_crtsh,
    "certspotter": fetch_certspotter,
    "anubis": fetch_anubis,
    "hackertarget": fetch_hackertarget,
    "rapiddns": fetch_rapiddns,
    "robtex": fetch_robtex,
    "otx": fetch_otx,
    "urlscan": fetch_urlscan,
    "wayback": fetch_wayback,
    "commoncrawl": fetch_commoncrawl,
    "subdomaincenter": fetch_subdomaincenter,
    "myssl": fetch_myssl,
    "hudsonrock": fetch_hudsonrock,
}
