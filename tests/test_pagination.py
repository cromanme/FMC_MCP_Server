"""Pagination over FMC list operations and output-size limits."""

from __future__ import annotations

import httpx
import pytest

from fmc_mcp.errors import ValidationError

from .conftest import hosts_path, make_settings


def paged_hosts(total: int):
    def handler(req: httpx.Request) -> httpx.Response:
        offset = int(req.url.params.get("offset", 0))
        limit = int(req.url.params.get("limit", 25))
        items = [{"id": f"h{i}", "name": f"host{i}", "type": "Host"} for i in range(offset, min(total, offset + limit))]
        paging = {"offset": offset, "limit": limit, "count": total, "pages": -(-total // limit)}
        if offset + limit < total:
            paging["next"] = [f"https://elsewhere.invalid/next?offset={offset + limit}"]
        return httpx.Response(200, json={"items": items, "paging": paging})

    return handler


async def test_single_page_by_default(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(250))
    out = await make_tools().execute_read("getAllHostObject", query_params={"limit": 100})
    data = out["data"]
    assert len(data["items"]) == 100
    assert data["paging"] == {"offset": 0, "returned": 100, "total": 250, "pages_fetched": 1,
                              "complete": False, "next_offset": 100}


async def test_fetch_all_follows_offsets_not_server_urls(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(250))
    out = await make_tools().execute_read("getAllHostObject", query_params={"limit": 100}, fetch_all=True)
    data = out["data"]
    assert [i["id"] for i in data["items"]] == [f"h{i}" for i in range(250)]
    assert data["paging"]["complete"] is True and data["paging"]["pages_fetched"] == 3
    hosts = {r.url.host for r in fmc.requests}
    assert hosts == {"fmc.test.invalid"}  # the "next" link to another host was never followed
    offsets = [r.url.params["offset"] for r in fmc.requests if r.url.path == hosts_path()]
    assert offsets == ["0", "100", "200"]


async def test_fetch_all_respects_max_items(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(5000))
    out = await make_tools().execute_read("getAllHostObject", query_params={"limit": 100}, fetch_all=True, max_items=250)
    p = out["data"]["paging"]
    assert p["returned"] == 250 and p["complete"] is False
    assert p["next_offset"] == 250 and p["stopped_because"] == "max_items"
    limits = [r.url.params["limit"] for r in fmc.requests if r.url.path == hosts_path()]
    assert limits == ["100", "100", "50"]


async def test_server_caps_override_caller(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(5000))
    tools = make_tools(make_settings(pagination__max_items=300, pagination__max_page_size=200))
    out = await tools.execute_read("getAllHostObject", query_params={"limit": 1000}, fetch_all=True, max_items=99999)
    assert out["data"]["paging"]["returned"] == 300
    limits = [int(r.url.params["limit"]) for r in fmc.requests if r.url.path == hosts_path()]
    assert max(limits) == 200


async def test_max_pages_stops_paging(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(5000))
    tools = make_tools(make_settings(pagination__max_pages=2))
    out = await tools.execute_read("getAllHostObject", query_params={"limit": 10}, fetch_all=True)
    assert out["data"]["paging"]["stopped_because"] == "max_pages"
    assert out["data"]["paging"]["returned"] == 20


async def test_offset_continues_from_given_position(make_tools, fmc):
    fmc.route("GET", hosts_path(), paged_hosts(30))
    out = await make_tools().execute_read("getAllHostObject", query_params={"limit": 10, "offset": 25})
    assert [i["id"] for i in out["data"]["items"]] == ["h25", "h26", "h27", "h28", "h29"]
    assert out["data"]["paging"]["complete"] is True


async def test_negative_offset_rejected(make_tools, fmc):
    with pytest.raises(ValidationError):
        await make_tools().execute_read("getAllHostObject", query_params={"offset": -1})


async def test_fetch_all_on_non_list_operation_rejected(make_tools, fmc):
    with pytest.raises(ValidationError):
        await make_tools().execute_read("getHostObject", path_params={"objectId": "x"}, fetch_all=True)


async def test_large_output_is_trimmed_with_continuation(make_tools, fmc):
    def handler(req):
        items = [{"id": f"h{i}", "description": "x" * 500} for i in range(200)]
        return httpx.Response(200, json={"items": items, "paging": {"count": 200}})

    fmc.route("GET", hosts_path(), handler)
    tools = make_tools(make_settings(max_output_bytes=20_000))
    out = await tools.execute_read("getAllHostObject", query_params={"limit": 200})
    import json

    assert len(json.dumps(out)) <= 20_000
    p = out["data"]["paging"]
    assert p["truncated_to_fit_output"] is True and 0 < p["returned"] < 200
    assert p["next_offset"] == p["returned"]
