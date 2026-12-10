"""Read-only default, separately-enabled writes and deployments, allow/deny lists."""

from __future__ import annotations

import json

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from fmc_mcp.errors import OperationNotAllowed, ValidationError
from fmc_mcp.server import build_server

from .conftest import GLOBAL, hosts_path, make_settings

HOST_BODY = {"name": "a", "type": "Host", "value": "1.1.1.1"}
DEPLOY_PATH = f"/api/fmc_config/v1/domain/{GLOBAL}/deployment/deploymentrequests"
DEPLOY_BODY = {"type": "DeploymentRequest", "version": "1700000000000", "forceDeploy": False,
               "ignoreWarning": True, "deviceList": ["dev-1"]}


async def tool_names(settings, catalog, make_client):
    server = build_server(settings, catalog, make_client(settings))
    return {t.name for t in await server.list_tools()}, server


async def test_default_is_read_only_at_the_protocol_level(catalog, make_client):
    names, _ = await tool_names(make_settings(), catalog, make_client)
    assert names == {"fmc_server_info", "fmc_list_operations", "fmc_describe_operation",
                     "fmc_describe_schema", "fmc_execute_read"}


async def test_writes_and_deployments_enabled_separately(catalog, make_client):
    names, _ = await tool_names(make_settings(permissions__allow_writes=True), catalog, make_client)
    assert "fmc_execute_write" in names and "fmc_execute_deployment" not in names
    names, _ = await tool_names(make_settings(permissions__allow_deployments=True), catalog, make_client)
    assert "fmc_execute_deployment" in names and "fmc_execute_write" not in names


async def test_tool_annotations_mark_destructive_tools(catalog, make_client):
    s = make_settings(permissions__allow_writes=True, permissions__allow_deployments=True)
    server = build_server(s, catalog, make_client(s))
    tools = {t.name: t for t in await server.list_tools()}
    assert tools["fmc_execute_read"].annotations.readOnlyHint is True
    assert tools["fmc_execute_write"].annotations.destructiveHint is True
    assert tools["fmc_execute_deployment"].annotations.destructiveHint is True
    assert "createDeploymentRequest" in tools["fmc_execute_deployment"].description


async def test_read_tool_refuses_mutating_operations(make_tools, fmc):
    tools = make_tools(make_settings(permissions__allow_writes=True, permissions__allow_deployments=True))
    for oid in ("createMultipleHostObject", "deleteHostObject", "createDeploymentRequest"):
        with pytest.raises(OperationNotAllowed):
            await tools.execute_read(oid)
    assert not [r for r in fmc.requests if r.method != "GET"]


async def test_policy_rechecked_even_if_write_called_directly(make_tools, fmc):
    tools = make_tools()  # read-only
    fmc.route("POST", hosts_path(), lambda r: httpx.Response(201, json={}))
    with pytest.raises(OperationNotAllowed, match="read-only"):
        await tools.execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    with pytest.raises(OperationNotAllowed):
        await tools.execute_deployment("createDeploymentRequest", body=DEPLOY_BODY, confirm=True)
    assert fmc.calls("POST", hosts_path()) == 0


async def test_write_tool_cannot_run_deployments_or_reads(make_tools, fmc):
    tools = make_tools(make_settings(permissions__allow_writes=True))
    with pytest.raises(OperationNotAllowed, match="fmc_execute_deployment"):
        await tools.execute_write("createDeploymentRequest", body=DEPLOY_BODY, confirm=True)
    with pytest.raises(OperationNotAllowed, match="fmc_execute_read"):
        await tools.execute_write("getAllHostObject", confirm=True)
    assert fmc.calls("POST", DEPLOY_PATH) == 0


async def test_deployment_tool_cannot_run_ordinary_writes(make_tools, fmc):
    tools = make_tools(make_settings(permissions__allow_deployments=True))
    with pytest.raises(OperationNotAllowed, match="fmc_execute_write"):
        await tools.execute_deployment("createMultipleHostObject", body=HOST_BODY, confirm=True)


async def test_confirm_required_and_dry_run_sends_nothing(make_tools, fmc):
    fmc.route("POST", hosts_path(), lambda r: httpx.Response(201, json={"id": "1", **json.loads(r.content)}))
    tools = make_tools(make_settings(permissions__allow_writes=True))
    dry = await tools.execute_write("createMultipleHostObject", body=HOST_BODY, dry_run=True)
    assert dry["sent"] is False
    assert dry["would_send"]["method"] == "POST" and dry["would_send"]["path"] == hosts_path()
    assert dry["would_send"]["json_body"] == HOST_BODY
    assert "X-auth-access-token" not in json.dumps(dry)
    with pytest.raises(ValidationError, match="confirm=true"):
        await tools.execute_write("createMultipleHostObject", body=HOST_BODY)
    assert fmc.calls("POST", hosts_path()) == 0
    out = await tools.execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    assert out["http_status"] == 201 and fmc.calls("POST", hosts_path()) == 1


async def test_deployment_when_enabled(make_tools, fmc):
    fmc.route("POST", DEPLOY_PATH, lambda r: httpx.Response(202, json={"type": "DeploymentRequest"}))
    tools = make_tools(make_settings(permissions__allow_deployments=True))
    out = await tools.execute_deployment("createDeploymentRequest", body=DEPLOY_BODY, confirm=True)
    assert out["http_status"] == 202


async def test_write_allowlist(make_tools, fmc):
    fmc.route("POST", hosts_path(), lambda r: httpx.Response(201, json={}))
    tools = make_tools(make_settings(permissions__allow_writes=True,
                                     permissions__write_allowlist=("createMultipleHostObject",)))
    await tools.execute_write("createMultipleHostObject", body=HOST_BODY, confirm=True)
    with pytest.raises(OperationNotAllowed, match="write_allowlist"):
        await tools.execute_write("deleteHostObject", path_params={"objectId": "x"}, confirm=True)


async def test_deny_list_applies_to_reads_too(make_tools, fmc):
    tools = make_tools(make_settings(permissions__deny_operations=("getAllHostObject",)))
    with pytest.raises(OperationNotAllowed):
        await tools.execute_read("getAllHostObject")
    listing = tools.list_operations(search="getAllHostObject")
    assert listing["operations"][0]["enabled"] is False


def test_policy_lists_validated_against_catalog(make_tools):
    with pytest.raises(ValidationError):
        make_tools(make_settings(permissions__deny_operations=("notARealOperation",)))
    with pytest.raises(ValidationError):  # GET ops cannot be in the write allowlist
        make_tools(make_settings(permissions__write_allowlist=("getAllHostObject",)))
    with pytest.raises(ValidationError):  # deployments cannot be smuggled in via the write allowlist
        make_tools(make_settings(permissions__write_allowlist=("createDeploymentRequest",)))


def _payload(err: ToolError) -> dict:
    text = str(err)  # FastMCP prefixes "Error executing tool <name>: "
    return json.loads(text[text.index("{"):])


async def test_errors_surface_as_mcp_tool_errors_with_structure(catalog, make_client, fmc):
    s = make_settings()
    server = build_server(s, catalog, make_client(s))
    with pytest.raises(ToolError) as ei:
        await server.call_tool("fmc_execute_read", {"operation_id": "createMultipleHostObject"})
    assert _payload(ei.value)["error"]["kind"] == "operation_not_allowed"
    with pytest.raises(ToolError) as ei:
        await server.call_tool("fmc_execute_read", {"operation_id": "https://evil.invalid/api"})
    assert _payload(ei.value)["error"]["kind"] == "validation_error"
    # And a successful call through the protocol layer.
    fmc.route("GET", hosts_path(), {"items": [{"id": "1"}], "paging": {"count": 1}})
    result = await server.call_tool("fmc_execute_read", {"operation_id": "getAllHostObject"})
    assert "getAllHostObject" in json.dumps(result, default=str)


async def test_list_and_describe(make_tools):
    tools = make_tools()
    found = tools.list_operations(search="network objects", category="read")
    assert found["total"] > 0 and all(o["category"] == "read" for o in found["operations"])
    d = tools.describe_operation("createMultipleHostObject")
    assert d["tool"] == "fmc_execute_write" and d["enabled"] is False
    assert {p["name"] for p in d["query_params"]} == {"bulk"}
    assert d["request_body"]["example"]["type"] == "Host"
    assert tools.describe_schema("HostObject")["definition"]["schema"] == "HostObject"
