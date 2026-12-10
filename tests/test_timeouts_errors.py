"""Timeouts, transient-failure retry policy, response limits and error mapping."""

from __future__ import annotations

import httpx
import pytest

from fmc_mcp.client import build_ssl_context
from fmc_mcp.errors import (
    BadRequest,
    ConnectionFailed,
    Conflict,
    NotFound,
    PermissionDenied,
    ResponseTooLarge,
    ServerError,
    TimeoutError_,
    TLSError,
    UnexpectedResponse,
    VersionMismatch,
)

from .conftest import GLOBAL, hosts_path, make_settings

HOST_BODY = {"name": "a", "type": "Host", "value": "1.1.1.1"}


def fail_then_ok(exc_or_status, times=1):
    state = {"n": 0}

    def handler(req):
        state["n"] += 1
        if state["n"] <= times:
            if isinstance(exc_or_status, int):
                return httpx.Response(exc_or_status, json={})
            raise exc_or_status("boom", request=req)
        return httpx.Response(200 if req.method == "GET" else 201, json={"items": [], "paging": {"count": 0}})

    return handler


def write_tools(make_tools):
    return make_tools(make_settings(permissions__allow_writes=True))


# ----------------------------------------------------------------- timeouts / retries
@pytest.mark.parametrize("exc", [httpx.ReadTimeout, httpx.ConnectTimeout, httpx.RemoteProtocolError, httpx.ConnectError])
async def test_reads_retry_transient_failures(make_tools, fmc, exc):
    fmc.route("GET", hosts_path(), fail_then_ok(exc, times=2))
    out = await make_tools().execute_read("getAllHostObject")
    assert out["http_status"] == 200 and fmc.calls("GET", hosts_path()) == 3


async def test_read_retries_are_bounded(make_tools, fmc):
    fmc.route("GET", hosts_path(), fail_then_ok(httpx.ReadTimeout, times=99))
    with pytest.raises(TimeoutError_):
        await make_tools(make_settings(http__read_retries=1)).execute_read("getAllHostObject")
    assert fmc.calls("GET", hosts_path()) == 2


@pytest.mark.parametrize("exc", [httpx.ReadTimeout, httpx.WriteTimeout, httpx.RemoteProtocolError, httpx.ReadError])
async def test_ambiguous_write_failures_are_not_retried(make_tools, fmc, exc):
    fmc.route("POST", hosts_path(), fail_then_ok(exc, times=1))
    with pytest.raises((TimeoutError_, ConnectionFailed)) as ei:
        await write_tools(make_tools).execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    assert fmc.calls("POST", hosts_path()) == 1
    err = ei.value.to_dict()["error"]
    assert err["outcome_uncertain"] is True and err["retryable"] is False
    assert "verify" in err["advice"]


async def test_write_connect_failure_not_retried_but_not_uncertain(make_tools, fmc):
    fmc.route("POST", hosts_path(), fail_then_ok(httpx.ConnectError, times=1))
    with pytest.raises(ConnectionFailed) as ei:
        await write_tools(make_tools).execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    assert fmc.calls("POST", hosts_path()) == 1
    assert "outcome_uncertain" not in ei.value.to_dict()["error"]


async def test_write_5xx_not_retried_and_flagged_uncertain(make_tools, fmc):
    fmc.route("POST", hosts_path(), fail_then_ok(503, times=1))
    with pytest.raises(ServerError) as ei:
        await write_tools(make_tools).execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    assert fmc.calls("POST", hosts_path()) == 1
    assert ei.value.outcome_uncertain


async def test_read_503_retried(make_tools, fmc):
    fmc.route("GET", hosts_path(), fail_then_ok(503, times=1))
    out = await make_tools().execute_read("getAllHostObject")
    assert out["http_status"] == 200


def test_timeouts_come_from_configuration(make_client):
    client = make_client(make_settings(http__connect_timeout=3, http__read_timeout=17))
    t = client._http.timeout
    assert (t.connect, t.read) == (3, 17)
    assert client._http.follow_redirects is False


def test_tls_verification_is_on():
    import ssl

    ctx = build_ssl_context(None)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


async def test_tls_failure_mapped_and_not_retried(make_tools, fmc):
    def handler(req):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed", request=req)

    with pytest.raises(TLSError):
        await make_tools(handler=handler).client.auth.get_token()


# ----------------------------------------------------------------- response size
async def test_response_size_limit_streamed(make_tools, fmc):
    async def big_stream():
        for _ in range(100):
            yield b"x" * 1024

    fmc.route("GET", hosts_path(), lambda r: httpx.Response(200, content=big_stream()))
    tools = make_tools(make_settings(http__max_response_bytes=10_000))
    tools.client._version_checked = True
    with pytest.raises(ResponseTooLarge):
        await tools.execute_read("getAllHostObject")


async def test_response_size_limit_by_content_length(make_tools, fmc):
    fmc.route("GET", hosts_path(), lambda r: httpx.Response(200, headers={"Content-Length": "999999"}, content=b"{}"))
    tools = make_tools(make_settings(http__max_response_bytes=10_000))
    tools.client._version_checked = True
    with pytest.raises(ResponseTooLarge):
        await tools.execute_read("getAllHostObject")


# ----------------------------------------------------------------- error mapping
def fmc_error(status, desc="Something failed"):
    return lambda r: httpx.Response(
        status, json={"error": {"category": "VALIDATION", "severity": "ERROR", "messages": [{"description": desc}]}}
    )


@pytest.mark.parametrize(
    "status,cls,kind",
    [(400, BadRequest, "bad_request"), (403, PermissionDenied, "permission_denied"), (404, NotFound, "not_found"),
     (409, Conflict, "conflict"), (422, BadRequest, "bad_request"), (500, ServerError, "server_error"),
     (418, UnexpectedResponse, "unexpected_response")],
)
async def test_http_errors_map_to_structured_errors(make_tools, fmc, status, cls, kind):
    fmc.route("GET", hosts_path() + "/x", fmc_error(status, "Object x is invalid"))
    tools = make_tools(make_settings(http__read_retries=0))
    with pytest.raises(cls) as ei:
        await tools.execute_read("getHostObject", path_params={"objectId": "x"})
    err = ei.value.to_dict()["error"]
    assert err["kind"] == kind and err["http_status"] == status and err["operation_id"] == "getHostObject"
    assert err["details"]["fmc_messages"] == ["Object x is invalid"]
    assert err["details"]["fmc_category"] == "VALIDATION"


async def test_redirects_are_not_followed(make_tools, fmc):
    fmc.route("GET", hosts_path(), lambda r: httpx.Response(302, headers={"Location": "https://evil.invalid/"}))
    with pytest.raises(UnexpectedResponse):
        await make_tools().execute_read("getAllHostObject")
    assert all(r.url.host == "fmc.test.invalid" for r in fmc.requests)


async def test_binary_response_summarized_or_saved(make_tools, fmc, tmp_path):
    path = f"/api/fmc_config/v1/domain/{GLOBAL}/backup/downloadbackup/manager"
    fmc.route("GET", path, lambda r: httpx.Response(200, headers={"Content-Type": "application/zip"}, content=b"PK\x03\x04data"))
    out = await make_tools().execute_read("getDownloadBackup", path_params={"targetId": "manager"})
    assert out["data"]["size_bytes"] == 8 and "saved_to" not in out["data"]
    tools = make_tools(make_settings(permissions__download_dir=str(tmp_path)))
    out = await tools.execute_read("getDownloadBackup", path_params={"targetId": "manager"})
    assert open(out["data"]["saved_to"], "rb").read() == b"PK\x03\x04data"


async def test_unknown_domain_rejected(make_tools, fmc):
    from fmc_mcp.errors import ValidationError

    with pytest.raises(ValidationError) as ei:
        await make_tools().execute_read("getAllHostObject", path_params={"domainUUID": "Nope"})
    assert ei.value.details["available_domains"]


async def test_domain_name_resolved(make_tools, fmc):
    from .conftest import CHILD

    fmc.route("GET", hosts_path(CHILD), {"items": [], "paging": {"count": 0}})
    out = await make_tools().execute_read("getAllHostObject", path_params={"domainUUID": "Global/Child"})
    assert out["http_status"] == 200


# ----------------------------------------------------------------- version check
async def test_version_mismatch_enforced(make_tools, fmc):
    fmc.version = "7.4.2 (build 1)"
    fmc.route("GET", hosts_path(), {"items": []})
    with pytest.raises(VersionMismatch):
        await make_tools().execute_read("getAllHostObject")
    assert fmc.calls("GET", hosts_path()) == 0


async def test_version_mismatch_warn_mode(make_tools, fmc):
    fmc.version = "7.4.2"
    fmc.route("GET", hosts_path(), {"items": [], "paging": {}})
    out = await make_tools(make_settings(fmc__version_check="warn")).execute_read("getAllHostObject")
    assert out["http_status"] == 200


async def test_version_checked_once(make_tools, fmc):
    fmc.route("GET", hosts_path(), {"items": [], "paging": {}})
    tools = make_tools()
    for _ in range(3):
        await tools.execute_read("getAllHostObject")
    assert fmc.calls("GET", "/api/fmc_platform/v1/info/serverversion") == 1
    assert tools.client.server_version == "7.6.5"
