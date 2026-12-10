"""Rate limiting: client-side token bucket, concurrency cap, and 429 backoff."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx
import pytest

from fmc_mcp.errors import RateLimited
from fmc_mcp.ratelimit import TokenBucket, backoff_delay, parse_retry_after

from .conftest import FakeClock, hosts_path, make_settings


def ok_list(_req):
    return httpx.Response(200, json={"items": [], "paging": {"count": 0}})


def flaky_429(times: int, retry_after: str | None = "2", then=ok_list):
    state = {"n": 0}

    def handler(req):
        state["n"] += 1
        if state["n"] <= times:
            headers = {"Retry-After": retry_after} if retry_after else {}
            return httpx.Response(429, headers=headers, json={"error": {"messages": [{"description": "Too many"}]}})
        return then(req)

    return handler


async def test_429_honours_retry_after_then_succeeds(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), flaky_429(2, "3"))
    out = await make_tools().execute_read("getAllHostObject")
    assert out["http_status"] == 200
    assert clock.sleeps.count(3.0) == 2


async def test_429_without_retry_after_uses_bounded_exponential_backoff(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), flaky_429(3, None))
    tools = make_tools(make_settings(http__max_backoff_seconds=5))
    await tools.execute_read("getAllHostObject")
    backoffs = [s for s in clock.sleeps if s >= 0.5]
    assert len(backoffs) == 3 and all(s <= 5 for s in backoffs)


async def test_persistent_429_gives_up_after_max_retries(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), flaky_429(100, "1"))
    tools = make_tools(make_settings(http__max_rate_limit_retries=2))
    with pytest.raises(RateLimited) as ei:
        await tools.execute_read("getAllHostObject")
    assert fmc.calls("GET", hosts_path()) == 3
    assert ei.value.to_dict()["error"]["retryable"] is True


async def test_retry_after_beyond_cap_fails_immediately(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), flaky_429(1, "600"))
    tools = make_tools(make_settings(http__max_backoff_seconds=30))
    with pytest.raises(RateLimited) as ei:
        await tools.execute_read("getAllHostObject")
    assert ei.value.details["retry_after_seconds"] == 600
    assert fmc.calls("GET", hosts_path()) == 1


async def test_total_backoff_budget_enforced(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), flaky_429(100, "20"))
    tools = make_tools(make_settings(http__max_total_backoff_seconds=45, http__max_rate_limit_retries=10))
    with pytest.raises(RateLimited):
        await tools.execute_read("getAllHostObject")
    assert sum(s for s in clock.sleeps if s >= 20) <= 45


async def test_429_on_write_is_retried_because_it_was_not_processed(make_tools, fmc, clock):
    created = {"id": "new", "name": "a"}
    fmc.route("POST", hosts_path(), flaky_429(1, "1", then=lambda r: httpx.Response(201, json=created)))
    tools = make_tools(make_settings(permissions__allow_writes=True))
    out = await tools.execute_write("createMultipleHostObject", body={"name": "a", "type": "Host", "value": "1.1.1.1"},
                                    confirm=True)
    assert out["http_status"] == 201 and fmc.calls("POST", hosts_path()) == 2


async def test_token_bucket_paces_requests():
    clock = FakeClock()
    bucket = TokenBucket(60, burst=2, clock=clock, sleep=clock.sleep)  # 1 request/second
    for _ in range(5):
        await bucket.acquire()
    # 2 from the burst, then one per second
    assert clock.sleeps == pytest.approx([1.0, 1.0, 1.0])


async def test_client_applies_configured_rate(make_tools, fmc, clock):
    fmc.route("GET", hosts_path(), ok_list)
    tools = make_tools(make_settings(http__requests_per_minute=30))  # burst 10, then 2s apart
    for _ in range(15):
        await tools.execute_read("getAllHostObject")
    waits = [s for s in clock.sleeps if s > 0]
    assert waits and all(w == pytest.approx(2.0) for w in waits)


async def test_concurrency_limit(make_client, fmc, catalog):
    in_flight = {"now": 0, "max": 0}

    async def slow(_req):
        in_flight["now"] += 1
        in_flight["max"] = max(in_flight["max"], in_flight["now"])
        await asyncio.sleep(0.01)
        in_flight["now"] -= 1
        return ok_list(_req)

    fmc.route("GET", hosts_path(), slow)
    client = make_client(make_settings(http__max_concurrency=3))
    from .conftest import GLOBAL

    op = catalog.get("getAllHostObject")

    async def one():
        p = catalog.prepare(op, path_params={"domainUUID": GLOBAL}, query_params=None, header_params=None, body=None)
        await client.execute(p)

    await asyncio.gather(*(one() for _ in range(12)))
    assert in_flight["max"] == 3


def test_parse_retry_after_forms():
    assert parse_retry_after("7") == 7.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("soon") is None
    future = datetime.now(timezone.utc) + timedelta(seconds=30)
    assert 25 <= parse_retry_after(format_datetime(future, usegmt=True)) <= 31


def test_backoff_delay_is_capped():
    assert backoff_delay(10, cap=30) <= 30
    assert backoff_delay(0, retry_after=100, cap=30) == 30
