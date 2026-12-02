"""Passive collection orchestrator: per-source timeout, rate limit, breaker.

Failure semantics (deliberately explicit):
- ``failed``  -> the third-party call failed (network / non-200 / bad payload);
- ``empty``   -> the call succeeded but returned no hostnames;
- ``success`` -> the call succeeded and returned hostnames;
- ``skipped`` -> this source's own consecutive-failure breaker is open.

Breakers are **per source**. Three consecutive failures of ``crtsh`` only
disable ``crtsh``; every other source still runs. Nothing here ever resolves
DNS, scans ports, or touches the queried domain directly.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable, Iterable

from . import sources as src

__all__ = ["Collector", "collect", "TRUST_ENV_ENV"]

#: Opt-in env switch for environment proxies (default: direct, trust_env=False).
TRUST_ENV_ENV = "PASSIVE_SUBDOMAIN_MCP_TRUST_ENV"

Fetcher = Callable[..., Any]


def _env_trust_env() -> bool:
    return str(os.environ.get(TRUST_ENV_ENV, "")).strip().lower() in {
        "1", "true", "yes", "on",
    }


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


class Collector:
    """Stateful collector so per-source breakers survive across tool calls."""

    def __init__(self, fetchers: dict[str, Fetcher] | None = None,
                 http: src.HttpClient | None = None, *,
                 trust_env: bool | None = None,
                 max_consecutive_failures: int = 3,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.fetchers: dict[str, Fetcher] = dict(fetchers) if fetchers is not None else dict(src.FETCHERS)
        enabled = _env_trust_env() if trust_env is None else _as_bool(trust_env)
        self.http = http or src.HttpClient(trust_env=enabled)
        self.max_consecutive_failures = max(1, int(max_consecutive_failures or 3))
        self._sleep = sleep
        self._clock = clock
        self._last_call: float | None = None
        self._streaks: dict[str, int] = {}
        #: Real third-party calls made (audit/debug only).
        self.calls: list[dict[str, Any]] = []

    # -- breaker ---------------------------------------------------------
    def failure_streak(self, source: str) -> int:
        return self._streaks.get(source, 0)

    def breaker_open(self, source: str) -> bool:
        return self.failure_streak(source) >= self.max_consecutive_failures

    # -- rate limit ------------------------------------------------------
    def delay_for_next(self, interval_s: float) -> float:
        if self._last_call is None or interval_s <= 0:
            return 0.0
        missing = interval_s - (self._clock() - self._last_call)
        return max(0.0, missing)

    # -- single source ---------------------------------------------------
    def _fetch_one(self, domain: str, source: str, timeout_s: float | int | None,
                   interval_s: float) -> dict[str, Any]:
        timeout = src.timeout_for(source, timeout_s)
        if self.breaker_open(source):
            return self._status(source, "skipped", "consecutive_failures",
                                timeout_s=timeout)
        delay = self.delay_for_next(interval_s)
        if delay > 0:
            self._sleep(delay)
        started = self._clock()
        self.calls.append({
            "source": source,
            "domain": domain,
            "timeout_s": timeout,
            "delay_s": round(delay, 3),
        })
        names: set[str] = set()
        ok = False
        reason = ""
        try:
            payload = self.fetchers[source](domain, timeout, self.http)
            parsed, ok, reason = _unpack(payload)
            names = {str(item) for item in parsed if str(item)}
        except Exception as exc:  # noqa: BLE001 - one bad source must not abort the run
            ok = False
            reason = type(exc).__name__
        finished = self._clock()
        duration_ms = int(max(0.0, finished - started) * 1000)
        self._last_call = finished
        if not ok:
            self._streaks[source] = self.failure_streak(source) + 1
            return self._status(source, "failed", reason or "source_error",
                                timeout_s=timeout, duration_ms=duration_ms)
        self._streaks.pop(source, None)
        status = "success" if names else "empty"
        return self._status(source, status, "", names=names,
                            timeout_s=timeout, duration_ms=duration_ms)

    @staticmethod
    def _status(source: str, status: str, reason: str = "",
                names: Iterable[str] | None = None, timeout_s: int = 0,
                duration_ms: int = 0) -> dict[str, Any]:
        values = sorted({str(name) for name in (names or ()) if str(name)})
        return {
            "source": source,
            "status": status,
            "reason": reason,
            "count": len(values),
            "timeout_s": int(timeout_s),
            "duration_ms": int(duration_ms),
            "names": values,
        }

    # -- full run --------------------------------------------------------
    def collect(self, domain: str, sources: Iterable[str] | str | None = None, *,
                timeout_s: float | int | None = None,
                interval_s: float | int | None = None,
                limit: int | None = None) -> dict[str, Any]:
        """Collect in-scope subdomains for ``domain`` from key-free sources."""
        root = src.normalize_domain(domain)
        requested = src.normalize_sources(sources, available=self.fetchers)
        missing = [name for name in requested if name not in self.fetchers]
        if missing:
            raise ValueError(f"no fetcher registered for: {', '.join(missing)}")
        interval = src.DEFAULT_INTERVAL if interval_s is None else max(0.0, float(interval_s))
        cap = src.DEFAULT_LIMIT if limit is None else max(0, int(limit))

        statuses: list[dict[str, Any]] = []
        provenance: dict[str, set[str]] = {}
        for source in requested:
            result = self._fetch_one(root, source, timeout_s, interval)
            statuses.append(result)
            for host in result["names"]:
                if src.in_scope(host, root):
                    provenance.setdefault(host, set()).add(source)

        total_found = len(provenance)
        hosts = sorted(provenance)
        truncated = bool(cap and total_found > cap)
        if truncated:
            hosts = hosts[:cap]
        return {
            "domain": root,
            "subdomains": hosts,
            "count": len(hosts),
            "total_found": total_found,
            "truncated": truncated,
            "sources_status": [
                {key: value for key, value in row.items() if key != "names"}
                for row in statuses
            ],
            "provenance": {host: sorted(provenance[host]) for host in hosts},
        }


def _unpack(payload: Any) -> tuple[set[str], bool, str]:
    """Accept ``(names, ok)`` or ``(names, ok, reason)`` from a fetcher."""
    reason = ""
    if isinstance(payload, tuple):
        if len(payload) >= 3:
            parsed, ok, reason = payload[0], payload[1], str(payload[2] or "")
        elif len(payload) == 2:
            parsed, ok = payload
        else:
            raise ValueError("fetcher must return (names, ok[, reason])")
    else:
        raise ValueError("fetcher must return a tuple")
    return {str(item) for item in (parsed or ()) if str(item)}, bool(ok), reason


def collect(domain: str, sources: Iterable[str] | str | None = None, *,
            timeout_s: float | int | None = None,
            interval_s: float | int | None = None,
            limit: int | None = None,
            trust_env: bool | None = None) -> dict[str, Any]:
    """One-shot convenience wrapper (fresh breaker state)."""
    return Collector(trust_env=trust_env).collect(
        domain, sources, timeout_s=timeout_s, interval_s=interval_s, limit=limit,
    )
