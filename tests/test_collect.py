"""Orchestration: failure semantics, per-source breaker, rate limit, scope, limits."""
from __future__ import annotations

import pytest

from passive_subdomain_mcp import sources as src
from passive_subdomain_mcp.collect import Collector, collect


def noop_sleep(_seconds):
    return None


def make_fetchers(fn):
    return {name: fn(name) for name in src.SOURCES}


def test_all_eleven_sources_run_in_order():
    calls = []

    def factory(name):
        def fetcher(domain, timeout, http):
            calls.append((name, domain, timeout))
            return {f"{name}.example.com"}, True, ""
        return fetcher

    out = Collector(fetchers=make_fetchers(factory), sleep=noop_sleep).collect(
        "example.com", interval_s=0,
    )
    assert [call[0] for call in calls] == list(src.SOURCES)
    assert {call[1] for call in calls} == {"example.com"}
    assert out["count"] == 13
    assert out["total_found"] == 13
    assert out["truncated"] is False
    assert [row["status"] for row in out["sources_status"]] == ["success"] * 13
    assert out["provenance"]["crtsh.example.com"] == ["crtsh"]


def test_first_three_fail_fourth_still_runs():
    calls = []

    def factory(name):
        def fetcher(domain, timeout, http):
            calls.append(name)
            if name == "hackertarget":
                return {"alive.example.com"}, True, ""
            return set(), False, "http 503"
        return fetcher

    out = Collector(fetchers=make_fetchers(factory), sleep=noop_sleep).collect(
        "example.com", interval_s=0,
    )
    assert calls == list(src.SOURCES)
    statuses = {row["source"]: row for row in out["sources_status"]}
    for name in src.SOURCES:
        if name == "hackertarget":
            assert statuses[name]["status"] == "success"
        else:
            assert statuses[name]["status"] == "failed"
            assert statuses[name]["reason"] == "http 503"
    assert out["subdomains"] == ["alive.example.com"]


def test_http_failure_is_failed_and_successful_empty_is_empty():
    def fetchers():
        return {
            "crtsh": lambda d, t, h: (set(), False, "http 404"),
            "certspotter": lambda d, t, h: (set(), True, ""),
            "anubis": lambda d, t, h: ({"a.example.com"}, True, ""),
        }

    out = Collector(fetchers=fetchers(), sleep=noop_sleep).collect(
        "example.com", interval_s=0,
    )
    statuses = {row["source"]: row for row in out["sources_status"]}
    assert statuses["crtsh"]["status"] == "failed"
    assert statuses["crtsh"]["count"] == 0
    assert statuses["certspotter"]["status"] == "empty"
    assert statuses["anubis"]["status"] == "success"
    assert out["count"] == 1


def test_exception_in_one_source_is_failed_and_does_not_abort_run():
    def boom(domain, timeout, http):
        raise RuntimeError("kaboom")

    def ok(domain, timeout, http):
        return {"good.example.com"}, True, ""

    out = Collector(fetchers={"crtsh": boom, "wayback": ok}, sleep=noop_sleep).collect(
        "example.com", interval_s=0,
    )
    statuses = {row["source"]: row for row in out["sources_status"]}
    assert statuses["crtsh"]["status"] == "failed"
    assert statuses["crtsh"]["reason"] == "RuntimeError"
    assert statuses["wayback"]["status"] == "success"
    assert out["subdomains"] == ["good.example.com"]


def test_breaker_is_per_source_and_does_not_take_down_neighbours():
    calls = []

    def bad(domain, timeout, http):
        calls.append("bad")
        return set(), False, "http 500"

    def good(domain, timeout, http):
        calls.append("good")
        return {"a.example.com"}, True, ""

    collector = Collector(
        fetchers={"bad": bad, "good": good},
        max_consecutive_failures=2,
        sleep=noop_sleep,
    )
    for _ in range(2):
        collector.collect("example.com", sources=["bad", "good"], interval_s=0)
    assert calls.count("bad") == 2

    calls.clear()
    out = collector.collect("example.com", sources=["bad", "good"], interval_s=0)
    assert calls == ["good"]  # bad is skipped, good still runs
    statuses = {row["source"]: row for row in out["sources_status"]}
    assert statuses["bad"]["status"] == "skipped"
    assert statuses["bad"]["reason"] == "consecutive_failures"
    assert statuses["good"]["status"] == "success"


def test_success_resets_the_source_breaker():
    outcomes = iter([(set(), False, "http 500"), ({"a.example.com"}, True, "")])

    def flaky(domain, timeout, http):
        return next(outcomes)

    collector = Collector(fetchers={"crtsh": flaky}, max_consecutive_failures=2,
                          sleep=noop_sleep)
    assert collector.collect("example.com", interval_s=0)["sources_status"][0]["status"] == "failed"
    assert collector.failure_streak("crtsh") == 1
    assert collector.collect("example.com", interval_s=0)["sources_status"][0]["status"] == "success"
    assert collector.failure_streak("crtsh") == 0


def test_rate_limit_sleeps_between_sources_only():
    now = [0.0]
    slept = []

    def clock():
        return now[0]

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    def fetcher(domain, timeout, http):
        now[0] += 0.05  # pretend the HTTP call takes 50ms
        return {"a.example.com"}, True, ""

    collector = Collector(fetchers={"crtsh": fetcher, "wayback": fetcher},
                          sleep=sleep, clock=clock)
    collector.collect("example.com", interval_s=1.0)
    assert len(slept) == 1
    assert slept[0] == pytest.approx(1.0)
    assert collector.calls[1]["delay_s"] == pytest.approx(1.0)


def test_timeout_override_and_defaults():
    seen = {}

    def fetcher(domain, timeout, http):
        seen[domain] = timeout
        return set(), True, ""

    collector = Collector(fetchers={"crtsh": fetcher}, sleep=noop_sleep)
    collector.collect("example.com", sources=["crtsh"], timeout_s=5, interval_s=0)
    assert seen["example.com"] == 5
    collector.collect("example.com", sources=["crtsh"], timeout_s=999, interval_s=0)
    assert seen["example.com"] == src.MAX_TIMEOUT


def test_scope_filter_and_provenance_merge():
    def fetcher(domain, timeout, http):
        return {"a.example.com", "b.example.com", "other.org", "example.com.evil.org"}, True, ""

    collector = Collector(fetchers={"crtsh": fetcher, "wayback": fetcher},
                          sleep=noop_sleep)
    out = collector.collect("example.com", interval_s=0)
    assert out["subdomains"] == ["a.example.com", "b.example.com"]
    assert out["total_found"] == 2
    assert out["provenance"] == {
        "a.example.com": ["crtsh", "wayback"],
        "b.example.com": ["crtsh", "wayback"],
    }
    # statuses keep the raw count from each source (scope filtering is separate)
    assert [row["count"] for row in out["sources_status"]] == [4, 4]


def test_limit_truncates_without_losing_total():
    def fetcher(domain, timeout, http):
        return {f"h{i}.example.com" for i in range(10)}, True, ""

    out = Collector(fetchers={"crtsh": fetcher}, sleep=noop_sleep).collect(
        "example.com", interval_s=0, limit=3,
    )
    assert out["count"] == 3
    assert out["total_found"] == 10
    assert out["truncated"] is True
    assert set(out["provenance"]) == set(out["subdomains"])
    unlimited = Collector(fetchers={"crtsh": fetcher}, sleep=noop_sleep).collect(
        "example.com", interval_s=0, limit=0,
    )
    assert unlimited["count"] == 10
    assert unlimited["truncated"] is False


def test_source_selection_and_unknown_source():
    def fetcher(domain, timeout, http):
        return {"a.example.com"}, True, ""

    collector = Collector(fetchers={"crtsh": fetcher, "wayback": fetcher},
                          sleep=noop_sleep)
    out = collector.collect("example.com", sources="passive:*", interval_s=0)
    assert [row["source"] for row in out["sources_status"]] == ["crtsh", "wayback"]
    with pytest.raises(ValueError, match="unsupported passive sources"):
        collector.collect("example.com", sources=["shodan"], interval_s=0)


def test_invalid_domain_is_rejected():
    collector = Collector(fetchers={}, sleep=noop_sleep)
    with pytest.raises(ValueError):
        collector.collect("not a domain")


def test_trust_env_defaults_to_direct_and_env_var_opts_in(monkeypatch):
    monkeypatch.delenv("PASSIVE_SUBDOMAIN_MCP_TRUST_ENV", raising=False)
    assert Collector(fetchers={}, sleep=noop_sleep).http.trust_env is False
    monkeypatch.setenv("PASSIVE_SUBDOMAIN_MCP_TRUST_ENV", "1")
    assert Collector(fetchers={}, sleep=noop_sleep).http.trust_env is True
    assert Collector(fetchers={}, trust_env=False, sleep=noop_sleep).http.trust_env is False


def test_two_tuple_fetchers_are_still_supported():
    out = Collector(fetchers={"crtsh": lambda d, t, h: ({"a.example.com"}, True)},
                    sleep=noop_sleep).collect("example.com", interval_s=0)
    assert out["subdomains"] == ["a.example.com"]
    assert out["sources_status"][0]["status"] == "success"


def test_module_level_collect_wrapper(monkeypatch):
    monkeypatch.setattr(src, "FETCHERS", {"crtsh": lambda d, t, h: ({"a.example.com"}, True, "")})
    out = collect("example.com", sources=["crtsh"], interval_s=0)
    assert out["domain"] == "example.com"
    assert out["count"] == 1
