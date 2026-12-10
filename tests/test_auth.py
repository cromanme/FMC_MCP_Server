"""Authentication, token refresh, serialization and secret handling."""

from __future__ import annotations

import asyncio
import json
import logging

import httpx
import pytest

from fmc_mcp.errors import AuthenticationError, FMCError, RateLimited
from fmc_mcp.redact import RedactingFilter, redact

from .conftest import GLOBAL, PASSWORD, hosts_path, make_settings


async def test_generates_token_with_basic_auth_and_learns_domains(make_client, fmc):
    client = make_client()
    token = await client.auth.get_token()
    assert token.startswith("access-token-")
    assert fmc.generate_calls == 1
    assert client.auth.default_domain_uuid == GLOBAL
    assert [d.name for d in client.auth.domains] == ["Global", "Global/Child"]
    assert client.resolve_domain("global/child") != GLOBAL


async def test_concurrent_callers_share_one_token_generation(make_client, fmc):
    client = make_client()
    tokens = await asyncio.gather(*(client.auth.get_token() for _ in range(20)))
    assert len(set(tokens)) == 1
    assert fmc.generate_calls == 1


async def test_proactive_refresh_then_regenerate_after_three_refreshes(make_client, fmc, clock):
    client = make_client()
    first = await client.auth.get_token()
    seen = [first]
    for _ in range(3):
        clock.now += 1600  # past lifetime(1800) - margin(300)
        seen.append(await client.auth.get_token())
    assert fmc.refresh_calls == 3 and fmc.generate_calls == 1
    clock.now += 1600
    seen.append(await client.auth.get_token())
    assert fmc.generate_calls == 2  # refresh limit reached -> new token
    assert len(set(seen)) == 5
    # Refresh requests carried both tokens.
    refresh_req = next(r for r in fmc.requests if r.url.path.endswith("/refreshtoken"))
    assert refresh_req.headers["X-auth-access-token"] == first
    assert refresh_req.headers["X-auth-refresh-token"].startswith("refresh-token-")


async def test_concurrent_refresh_is_serialized(make_client, fmc, clock):
    client = make_client()
    await client.auth.get_token()
    clock.now += 1600
    tokens = await asyncio.gather(*(client.auth.get_token() for _ in range(10)))
    assert len(set(tokens)) == 1
    assert fmc.refresh_calls == 1


async def test_failed_refresh_falls_back_to_generate(make_client, fmc, clock):
    client = make_client()
    await client.auth.get_token()
    fmc.refresh_fails = True
    clock.now += 1600
    await client.auth.get_token()
    assert fmc.refresh_calls == 1 and fmc.generate_calls == 2


async def test_expired_token_is_regenerated_not_refreshed(make_client, fmc, clock):
    client = make_client()
    await client.auth.get_token()
    clock.now += 4000
    await client.auth.get_token()
    assert fmc.refresh_calls == 0 and fmc.generate_calls == 2


async def test_401_on_api_call_reauthenticates_once_and_retries(make_tools, fmc):
    fmc.route("GET", hosts_path(), {"items": [], "paging": {"count": 0}})
    tools = make_tools()
    await tools.execute_read("getAllHostObject")
    fmc.revoke_all()  # e.g. session displaced by another login
    out = await tools.execute_read("getAllHostObject")
    assert out["http_status"] == 200
    assert fmc.generate_calls + fmc.refresh_calls == 2


async def test_concurrent_401s_trigger_single_reauth(make_tools, fmc):
    fmc.route("GET", hosts_path(), {"items": [], "paging": {"count": 0}})
    tools = make_tools()
    await tools.execute_read("getAllHostObject")
    fmc.revoke_all()
    await asyncio.gather(*(tools.execute_read("getAllHostObject") for _ in range(8)))
    assert fmc.generate_calls + fmc.refresh_calls == 2


async def test_persistent_401_raises_authentication_error(make_tools, fmc):
    fmc.route("GET", hosts_path(), lambda r: httpx.Response(401, json={}))
    tools = make_tools()
    with pytest.raises(AuthenticationError):
        await tools.execute_read("getAllHostObject")
    assert fmc.calls("GET", hosts_path()) == 2  # original + one retry after re-auth


async def test_bad_credentials_fail_fast_without_retry(make_client, fmc):
    fmc.reject_credentials = True
    client = make_client()
    with pytest.raises(AuthenticationError) as ei:
        await client.auth.get_token()
    assert fmc.generate_calls == 1
    assert PASSWORD not in json.dumps(ei.value.to_dict())


async def test_rate_limited_token_request_backs_off(make_client, fmc, clock):
    fmc.auth_status_override = 429
    client = make_client(make_settings(http__max_rate_limit_retries=2))
    with pytest.raises(RateLimited):
        await client.auth.get_token()
    assert fmc.generate_calls == 3
    assert clock.sleeps == [1.0, 1.0]


async def test_tokens_and_password_never_returned_or_logged(make_tools, fmc, caplog):
    fmc.route("GET", hosts_path(), lambda r: httpx.Response(200, json={"echo": r.headers.get("X-auth-access-token"),
                                                                     "items": [], "paging": {}}))
    tools = make_tools()
    caplog.set_level(logging.DEBUG)
    flt = RedactingFilter()
    caplog.handler.addFilter(flt)
    try:
        out = await tools.execute_read("getAllHostObject")
        token = await tools.client.auth.get_token()
        logging.getLogger("test").info("token=%s pw=%s", token, PASSWORD)
        info = await tools.server_info()
    finally:
        caplog.handler.removeFilter(flt)
    blob = json.dumps(info) + caplog.text
    assert token not in blob and PASSWORD not in blob
    # Even if FMC echoes a token, redaction removes it from text that leaves the process.
    assert token not in redact(json.dumps(out))
    assert "access-token" not in repr(tools.client.auth._token)


async def test_tool_errors_are_redacted(make_tools, fmc):
    from fmc_mcp.server import _fail

    tools = make_tools()
    token = await tools.client.auth.get_token()
    err = _fail(FMCError(f"oops {token} {PASSWORD}"))
    assert token not in str(err) and PASSWORD not in str(err)
